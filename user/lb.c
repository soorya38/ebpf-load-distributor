// SPDX-License-Identifier: GPL-2.0
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "lb.h"

const char *const lb_map_names[6] = {
	"services", "backends", "maglev", "conntrack", "stats", "backend_stats",
};

static int *map_slot(struct lb_maps *m, int i)
{
	int *slots[] = { &m->services, &m->backends, &m->maglev,
			 &m->conntrack, &m->stats, &m->backend_stats };
	return slots[i];
}

int lb_maps_from_obj(struct bpf_object *obj, struct lb_maps *m)
{
	for (int i = 0; i < 6; i++) {
		struct bpf_map *map = bpf_object__find_map_by_name(obj, lb_map_names[i]);

		if (!map)
			return -ENOENT;
		*map_slot(m, i) = bpf_map__fd(map);
	}
	return 0;
}

int lb_maps_from_pins(const char *pin_root, struct lb_maps *m)
{
	char path[512];

	for (int i = 0; i < 6; i++)
		*map_slot(m, i) = -1;
	for (int i = 0; i < 6; i++) {
		snprintf(path, sizeof(path), "%s/%s", pin_root, lb_map_names[i]);
		int fd = bpf_obj_get(path);
		if (fd < 0) {
			int err = -errno;
			lb_maps_close(m);
			return err;
		}
		*map_slot(m, i) = fd;
	}
	return 0;
}

void lb_maps_close(struct lb_maps *m)
{
	for (int i = 0; i < 6; i++) {
		int *fd = map_slot(m, i);
		if (*fd >= 0)
			close(*fd);
		*fd = -1;
	}
}

/* ------------------------------------------------------------------------- */
/* Maglev                                                                    */
/* ------------------------------------------------------------------------- */

static __u32 fmix32(__u32 h)
{
	h ^= h >> 16;
	h *= 0x85ebca6b;
	h ^= h >> 13;
	h *= 0xc2b2ae35;
	h ^= h >> 16;
	return h;
}

int lb_maglev_build(const __u32 *keys, const __u32 *ids, int n, __u32 *table)
{
	const __u32 M = LB_RING_SIZE;
	__u32 *offset, *skip, *next;
	int *entry;
	__u32 filled = 0;

	memset(table, 0, M * sizeof(*table));
	if (n <= 0)
		return 0;

	offset = calloc(n, sizeof(*offset));
	skip   = calloc(n, sizeof(*skip));
	next   = calloc(n, sizeof(*next));
	entry  = malloc(M * sizeof(*entry));
	if (!offset || !skip || !next || !entry) {
		free(offset); free(skip); free(next); free(entry);
		return -ENOMEM;
	}

	for (int i = 0; i < n; i++) {
		offset[i] = fmix32(keys[i] ^ 0x5bd1e995) % M;
		skip[i]   = fmix32(keys[i] ^ 0x27d4eb2f) % (M - 1) + 1;
	}
	for (__u32 j = 0; j < M; j++)
		entry[j] = -1;

	/* Each backend in turn claims its next preferred free slot. */
	while (filled < M) {
		for (int i = 0; i < n && filled < M; i++) {
			__u32 c;

			do {
				c = (__u32)(((__u64)offset[i] + (__u64)next[i] * skip[i]) % M);
				next[i]++;
			} while (entry[c] >= 0);
			entry[c] = i;
			filled++;
		}
	}

	for (__u32 j = 0; j < M; j++)
		table[j] = ids[entry[j]];

	free(offset); free(skip); free(next); free(entry);
	return 0;
}

/* ------------------------------------------------------------------------- */
/* Services / backends                                                       */
/* ------------------------------------------------------------------------- */

static void flush_conntrack(const struct lb_maps *m, __u32 svc_id);
static void clear_service_backends(const struct lb_maps *m, __u32 svc_id);

int lb_service_get(const struct lb_maps *m, const struct vip_key *vk, struct vip_meta *out)
{
	return bpf_map_lookup_elem(m->services, vk, out) ? -errno : 0;
}

int lb_service_add(const struct lb_maps *m, const struct vip_key *vk, __u32 *svc_id)
{
	bool used[LB_MAX_SERVICES] = {};
	struct vip_key cur, nxt;
	struct vip_meta meta;
	void *prev = NULL;

	if (lb_service_get(m, vk, &meta) == 0) {
		if (svc_id)
			*svc_id = meta.svc_id;
		return -EEXIST;
	}

	while (bpf_map_get_next_key(m->services, prev, &nxt) == 0) {
		if (bpf_map_lookup_elem(m->services, &nxt, &meta) == 0 &&
		    meta.svc_id < LB_MAX_SERVICES)
			used[meta.svc_id] = true;
		cur = nxt;
		prev = &cur;
	}

	for (__u32 id = 0; id < LB_MAX_SERVICES; id++) {
		if (used[id])
			continue;
		meta = (struct vip_meta){ .svc_id = id };
		/* Start from no leftover backends/flows and a clean ring. */
		clear_service_backends(m, id);
		flush_conntrack(m, id);
		int err = lb_ring_rebuild(m, id);
		if (err)
			return err;
		if (bpf_map_update_elem(m->services, vk, &meta, BPF_NOEXIST))
			return -errno;
		if (svc_id)
			*svc_id = id;
		return 0;
	}
	return -ENOSPC;
}

static void flush_conntrack(const struct lb_maps *m, __u32 svc_id)
{
	struct flow_key cur, nxt, *victims = NULL;
	size_t n = 0, cap = 0;
	struct ct_value v;
	void *prev = NULL;

	/* Collect first: deleting while walking a hash map restarts the walk. */
	while (bpf_map_get_next_key(m->conntrack, prev, &nxt) == 0) {
		cur = nxt;
		prev = &cur;
		if (bpf_map_lookup_elem(m->conntrack, &cur, &v) || v.svc_id != svc_id)
			continue;
		if (n == cap) {
			size_t ncap = cap ? cap * 2 : 256;
			struct flow_key *p = realloc(victims, ncap * sizeof(*p));
			if (!p)
				break;
			victims = p;
			cap = ncap;
		}
		victims[n++] = cur;
	}
	for (size_t i = 0; i < n; i++)
		bpf_map_delete_elem(m->conntrack, &victims[i]);
	free(victims);
}

static void clear_service_backends(const struct lb_maps *m, __u32 svc_id)
{
	struct backend b;

	for (__u32 id = 1; id < LB_MAX_BACKENDS; id++) {
		if (bpf_map_lookup_elem(m->backends, &id, &b) == 0 &&
		    (b.flags & BACKEND_F_ACTIVE) && b.svc_id == svc_id) {
			memset(&b, 0, sizeof(b));
			bpf_map_update_elem(m->backends, &id, &b, BPF_ANY);
		}
	}
}

int lb_service_del(const struct lb_maps *m, const struct vip_key *vk)
{
	struct vip_meta meta;
	int err;

	if ((err = lb_service_get(m, vk, &meta)))
		return err;
	/* Stop steering traffic first, then clean up. */
	if (bpf_map_delete_elem(m->services, vk))
		return -errno;
	clear_service_backends(m, meta.svc_id);
	flush_conntrack(m, meta.svc_id);
	return lb_ring_rebuild(m, meta.svc_id);
}

static int find_backend(const struct lb_maps *m, __u32 svc_id, __u32 addr,
			__u32 *found, __u32 *free_id)
{
	struct backend b;

	*found = 0;
	*free_id = 0;
	for (__u32 id = 1; id < LB_MAX_BACKENDS; id++) {
		if (bpf_map_lookup_elem(m->backends, &id, &b))
			return -errno;
		if (!(b.flags & BACKEND_F_ACTIVE)) {
			if (!*free_id)
				*free_id = id;
			continue;
		}
		if (b.svc_id == svc_id && b.addr == addr) {
			*found = id;
			return 0;
		}
	}
	return 0;
}

static int reset_counter(int map_fd, __u32 idx)
{
	int ncpus = libbpf_num_possible_cpus();
	struct lb_counter *zero;
	int err = 0;

	if (ncpus < 0)
		return ncpus;
	zero = calloc(ncpus, sizeof(*zero));
	if (!zero)
		return -ENOMEM;
	if (bpf_map_update_elem(map_fd, &idx, zero, BPF_ANY))
		err = -errno;
	free(zero);
	return err;
}

int lb_backend_add(const struct lb_maps *m, const struct vip_key *vk, __u32 addr,
		   const __u8 mac[6], __u32 *backend_id)
{
	struct vip_meta meta;
	struct backend b = {};
	__u32 found, free_id, id;
	int err;

	if ((err = lb_service_get(m, vk, &meta)))
		return err;
	if ((err = find_backend(m, meta.svc_id, addr, &found, &free_id)))
		return err;

	if (found) {
		id = found;               /* update MAC in place */
	} else if (free_id) {
		id = free_id;
		if ((err = reset_counter(m->backend_stats, id)))
			return err;
	} else {
		return -ENOSPC;
	}

	b.addr = addr;
	memcpy(b.mac, mac, 6);
	b.svc_id = meta.svc_id;
	b.flags = BACKEND_F_ACTIVE;
	if (bpf_map_update_elem(m->backends, &id, &b, BPF_ANY))
		return -errno;
	if (backend_id)
		*backend_id = id;
	return lb_ring_rebuild(m, meta.svc_id);
}

int lb_backend_del(const struct lb_maps *m, const struct vip_key *vk, __u32 addr)
{
	struct vip_meta meta;
	struct backend b = {};
	__u32 found, free_id;
	int err;

	if ((err = lb_service_get(m, vk, &meta)))
		return err;
	if ((err = find_backend(m, meta.svc_id, addr, &found, &free_id)))
		return err;
	if (!found)
		return -ENOENT;
	/*
	 * Remove from the ring first so no new flow picks it, then deactivate:
	 * established flows on it fail validation and are re-balanced.
	 */
	if (bpf_map_lookup_elem(m->backends, &found, &b))
		return -errno;
	b.flags &= ~BACKEND_F_ACTIVE;
	if (bpf_map_update_elem(m->backends, &found, &b, BPF_ANY))
		return -errno;
	err = lb_ring_rebuild(m, meta.svc_id);
	memset(&b, 0, sizeof(b));
	bpf_map_update_elem(m->backends, &found, &b, BPF_ANY);
	return err;
}

struct be_ref { __u32 addr; __u32 id; };

static int cmp_be(const void *a, const void *b)
{
	__u32 x = ntohl(((const struct be_ref *)a)->addr);
	__u32 y = ntohl(((const struct be_ref *)b)->addr);
	return x < y ? -1 : x > y;
}

int lb_ring_rebuild(const struct lb_maps *m, __u32 svc_id)
{
	static struct be_ref refs[LB_MAX_BACKENDS];
	static __u32 keys[LB_MAX_BACKENDS], ids[LB_MAX_BACKENDS];
	static __u32 table[LB_RING_SIZE], slots[LB_RING_SIZE];
	struct backend b;
	int n = 0, err;

	if (svc_id >= LB_MAX_SERVICES)
		return -EINVAL;

	for (__u32 id = 1; id < LB_MAX_BACKENDS; id++) {
		if (bpf_map_lookup_elem(m->backends, &id, &b) == 0 &&
		    (b.flags & BACKEND_F_ACTIVE) && b.svc_id == svc_id)
			refs[n++] = (struct be_ref){ .addr = b.addr, .id = id };
	}
	/* Deterministic order => same backend set always yields the same table. */
	qsort(refs, n, sizeof(refs[0]), cmp_be);
	for (int i = 0; i < n; i++) {
		keys[i] = ntohl(refs[i].addr);
		ids[i] = refs[i].id;
	}
	if ((err = lb_maglev_build(keys, ids, n, table)))
		return err;

	for (__u32 j = 0; j < LB_RING_SIZE; j++)
		slots[j] = svc_id * LB_RING_SIZE + j;

	__u32 count = LB_RING_SIZE;
	if (bpf_map_update_batch(m->maglev, slots, table, &count, NULL) == 0)
		return 0;
	/* Older kernels: no batch ops on arrays. */
	for (__u32 j = 0; j < LB_RING_SIZE; j++)
		if (bpf_map_update_elem(m->maglev, &slots[j], &table[j], BPF_ANY))
			return -errno;
	return 0;
}

int lb_counter_read(int map_fd, __u32 idx, struct lb_counter *sum)
{
	int ncpus = libbpf_num_possible_cpus();
	struct lb_counter *vals;
	int err = 0;

	memset(sum, 0, sizeof(*sum));
	if (ncpus < 0)
		return ncpus;
	vals = calloc(ncpus, sizeof(*vals));
	if (!vals)
		return -ENOMEM;
	if (bpf_map_lookup_elem(map_fd, &idx, vals)) {
		err = -errno;
	} else {
		for (int i = 0; i < ncpus; i++) {
			sum->packets += vals[i].packets;
			sum->bytes += vals[i].bytes;
		}
	}
	free(vals);
	return err;
}

/* ------------------------------------------------------------------------- */
/* Parsing helpers                                                           */
/* ------------------------------------------------------------------------- */

int lb_parse_vip(const char *s, struct vip_key *vk)
{
	char buf[64], *colon, *slash, *end;
	struct in_addr a;
	long port;

	if (strlen(s) >= sizeof(buf))
		return -EINVAL;
	strcpy(buf, s);
	memset(vk, 0, sizeof(*vk));
	vk->proto = IPPROTO_TCP;

	slash = strchr(buf, '/');
	if (slash) {
		*slash++ = '\0';
		if (!strcasecmp(slash, "tcp"))
			vk->proto = IPPROTO_TCP;
		else if (!strcasecmp(slash, "udp"))
			vk->proto = IPPROTO_UDP;
		else
			return -EINVAL;
	}
	colon = strchr(buf, ':');
	if (!colon)
		return -EINVAL;
	*colon++ = '\0';
	port = strtol(colon, &end, 10);
	if (*colon == '\0' || *end != '\0' || port < 1 || port > 65535)
		return -EINVAL;
	if (inet_pton(AF_INET, buf, &a) != 1)
		return -EINVAL;
	vk->addr = a.s_addr;
	vk->port = htons((__u16)port);
	return 0;
}

const char *lb_format_vip(const struct vip_key *vk, char *buf, size_t len)
{
	char ip[INET_ADDRSTRLEN];

	inet_ntop(AF_INET, &vk->addr, ip, sizeof(ip));
	snprintf(buf, len, "%s:%u/%s", ip, ntohs(vk->port),
		 vk->proto == IPPROTO_UDP ? "udp" : "tcp");
	return buf;
}

int lb_parse_mac(const char *s, __u8 mac[6])
{
	unsigned int v[6];
	char tail;

	if (sscanf(s, "%x:%x:%x:%x:%x:%x%c", &v[0], &v[1], &v[2], &v[3], &v[4],
		   &v[5], &tail) != 6)
		return -EINVAL;
	for (int i = 0; i < 6; i++) {
		if (v[i] > 0xff)
			return -EINVAL;
		mac[i] = (__u8)v[i];
	}
	return 0;
}
