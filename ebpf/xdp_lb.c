// SPDX-License-Identifier: GPL-2.0
/*
 * xdp_lb.c - XDP Layer-4 load balancer with direct server return (DSR).
 *
 * Packet path (all inside the NIC driver / XDP hook, before the kernel stack):
 *
 *   1. Parse Ethernet -> IPv4 -> TCP/UDP with full bounds checking.
 *   2. Look up (dst IP, dst port, proto) in the `services` map. Anything that
 *      is not addressed to a configured virtual service (VIP) is handed to the
 *      normal kernel stack untouched (XDP_PASS), so the host keeps working.
 *   3. Pick a backend:
 *        - existing flows: the `conntrack` LRU map keeps every connection on
 *          the backend it started on, even while backends are added/removed;
 *        - new flows: 5-tuple hash -> per-service Maglev consistent-hashing
 *          table (filled by user space), so a backend change only remaps the
 *          flows that have to move.
 *   4. Rewrite the Ethernet header only (dst MAC = backend, src MAC = this
 *      interface) and bounce the frame back out (XDP_TX). The IP header is
 *      untouched, so no checksum changes are needed: the backend owns the VIP
 *      on its loopback and answers the client directly (DSR).
 *
 * Maps are populated by user space (`lbctl`), see ../user/.
 * Build with -DLB_DEBUG to get per-packet bpf_printk() traces.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "lb_common.h"

#ifdef LB_DEBUG
#define dbg(fmt, ...) bpf_printk("xdp_lb: " fmt, ##__VA_ARGS__)
#else
#define dbg(fmt, ...) do { } while (0)
#endif

#define IP_MF     0x2000
#define IP_OFFSET 0x1FFF

/* VIP:port/proto -> service. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, LB_MAX_SERVICES);
	__type(key, struct vip_key);
	__type(value, struct vip_meta);
} services SEC(".maps");

/* Backend id -> backend. Id 0 is never used, so an all-zero ring slot = empty. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, LB_MAX_BACKENDS);
	__type(key, __u32);
	__type(value, struct backend);
} backends SEC(".maps");

/* Maglev lookup tables, LB_RING_SIZE slots per service, value = backend id. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, LB_MAX_SERVICES * LB_RING_SIZE);
	__type(key, __u32);
	__type(value, __u32);
} maglev SEC(".maps");

/* Connection tracking: flow -> backend, least-recently-used eviction. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, LB_CT_ENTRIES);
	__type(key, struct flow_key);
	__type(value, struct ct_value);
} conntrack SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, struct lb_counter);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, LB_MAX_BACKENDS);
	__type(key, __u32);
	__type(value, struct lb_counter);
} backend_stats SEC(".maps");

static __always_inline void count(void *map, __u32 idx, __u64 bytes)
{
	struct lb_counter *c = bpf_map_lookup_elem(map, &idx);

	if (c) {
		c->packets++;
		c->bytes += bytes;
	}
}

static __always_inline int verdict(__u32 stat, __u64 bytes, int action)
{
	count(&stats, stat, bytes);
	return action;
}

/* murmur3 finalizer: cheap, good avalanche, verifier friendly. */
static __always_inline __u32 mix32(__u32 h)
{
	h ^= h >> 16;
	h *= 0x85ebca6b;
	h ^= h >> 13;
	h *= 0xc2b2ae35;
	h ^= h >> 16;
	return h;
}

static __always_inline __u32 flow_hash(const struct flow_key *k)
{
	__u32 h = 0x9e3779b9;

	h = mix32(h ^ k->saddr);
	h = mix32(h ^ k->daddr);
	h = mix32(h ^ (((__u32)k->sport << 16) | k->dport));
	h = mix32(h ^ k->proto);
	return h;
}

/* Return the backend for @id if it is live and belongs to @svc_id. */
static __always_inline struct backend *get_backend(__u32 id, __u32 svc_id)
{
	struct backend *b;

	if (id == 0 || id >= LB_MAX_BACKENDS)
		return NULL;
	b = bpf_map_lookup_elem(&backends, &id);
	if (!b || !(b->flags & BACKEND_F_ACTIVE) || b->svc_id != svc_id)
		return NULL;
	return b;
}

SEC("xdp")
int xdp_load_balancer(struct xdp_md *ctx)
{
	void *data     = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u64 bytes    = data_end - data;
	struct ethhdr *eth = data;
	struct iphdr *iph;
	struct vip_key vk = {};
	struct vip_meta *svc;
	struct flow_key fk = {};
	struct ct_value *ct;
	struct backend *b = NULL;
	__u32 backend_id = 0, svc_id, slot, ihl_len;
	int is_syn = 0;

	count(&stats, STAT_RX, bytes);

	if ((void *)(eth + 1) > data_end)
		return verdict(STAT_PASS_MALFORMED, bytes, XDP_PASS);
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return verdict(STAT_PASS_NOT_VIP, bytes, XDP_PASS);

	iph = (void *)(eth + 1);
	if ((void *)(iph + 1) > data_end)
		return verdict(STAT_PASS_MALFORMED, bytes, XDP_PASS);
	ihl_len = iph->ihl * 4;
	if (iph->version != 4 || ihl_len < sizeof(*iph))
		return verdict(STAT_PASS_MALFORMED, bytes, XDP_PASS);
	if (iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP)
		return verdict(STAT_PASS_NOT_VIP, bytes, XDP_PASS);

	/* Fragments carry no (or only partial) L4 info: leave them to the stack. */
	if (iph->frag_off & bpf_htons(IP_MF | IP_OFFSET))
		return verdict(STAT_PASS_FRAG, bytes, XDP_PASS);

	fk.saddr = iph->saddr;
	fk.daddr = iph->daddr;
	fk.proto = iph->protocol;

	if (iph->protocol == IPPROTO_TCP) {
		struct tcphdr *th = (void *)iph + ihl_len;

		if ((void *)(th + 1) > data_end)
			return verdict(STAT_PASS_MALFORMED, bytes, XDP_PASS);
		fk.sport = th->source;
		fk.dport = th->dest;
		is_syn = th->syn && !th->ack;
	} else {
		struct udphdr *uh = (void *)iph + ihl_len;

		if ((void *)(uh + 1) > data_end)
			return verdict(STAT_PASS_MALFORMED, bytes, XDP_PASS);
		fk.sport = uh->source;
		fk.dport = uh->dest;
	}

	vk.addr  = fk.daddr;
	vk.port  = fk.dport;
	vk.proto = fk.proto;
	svc = bpf_map_lookup_elem(&services, &vk);
	if (!svc)
		return verdict(STAT_PASS_NOT_VIP, bytes, XDP_PASS);
	svc_id = svc->svc_id;
	if (svc_id >= LB_MAX_SERVICES)
		return verdict(STAT_DROP_NO_BACKEND, bytes, XDP_DROP);

	/*
	 * Existing connection? A new TCP connection (SYN) always takes a fresh
	 * decision so a reused 5-tuple follows the current backend set.
	 */
	if (!is_syn) {
		ct = bpf_map_lookup_elem(&conntrack, &fk);
		if (ct && ct->svc_id == svc_id) {
			b = get_backend(ct->backend_id, svc_id);
			if (b) {
				backend_id = ct->backend_id;
				count(&stats, STAT_CT_HIT, bytes);
			}
		}
	}

	if (!b) {
		__u32 *id;

		slot = svc_id * LB_RING_SIZE + flow_hash(&fk) % LB_RING_SIZE;
		id = bpf_map_lookup_elem(&maglev, &slot);
		if (id) {
			backend_id = *id;
			b = get_backend(backend_id, svc_id);
		}
		if (!b) {
			dbg("no backend for svc %u\n", svc_id);
			return verdict(STAT_DROP_NO_BACKEND, bytes, XDP_DROP);
		}
		count(&stats, STAT_CT_MISS, bytes);

		struct ct_value nv = { .backend_id = backend_id, .svc_id = svc_id };
		bpf_map_update_elem(&conntrack, &fk, &nv, BPF_ANY);
	}

	dbg("svc %u -> backend %u\n", svc_id, backend_id);

	/*
	 * DSR: frame was addressed to us, so our MAC becomes the source (keeps
	 * switch/bridge MAC learning correct) and the backend MAC the destination.
	 */
	__builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
	__builtin_memcpy(eth->h_dest, b->mac, ETH_ALEN);

	count(&backend_stats, backend_id, bytes);
	return verdict(STAT_TX, bytes, XDP_TX);
}

char LICENSE[] SEC("license") = "GPL";
