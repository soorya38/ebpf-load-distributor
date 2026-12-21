/* SPDX-License-Identifier: GPL-2.0 */
/*
 * lb.h - user-space control plane for the XDP load balancer.
 *
 * All state lives in the BPF maps themselves (no side files), so any process
 * holding the map fds - lbctl via pinned maps, or the tests via a freshly
 * loaded object - can manage services and backends.
 */
#ifndef LB_H
#define LB_H

#include <linux/types.h>
#include "../ebpf/lb_common.h"

struct bpf_object;

struct lb_maps {
	int services;
	int backends;
	int maglev;
	int conntrack;
	int stats;
	int backend_stats;
};

/* Names of the maps, in struct lb_maps order. */
extern const char *const lb_map_names[6];

int lb_maps_from_obj(struct bpf_object *obj, struct lb_maps *m);
int lb_maps_from_pins(const char *pin_root, struct lb_maps *m);
void lb_maps_close(struct lb_maps *m);

/*
 * Maglev consistent hashing (Eisenbud et al., NSDI'16).
 * Fill @table[LB_RING_SIZE] with values from @ids; @keys are stable backend
 * identities (e.g. IPs) that seed each backend's permutation. Callers should
 * pass backends in a deterministic order. n == 0 yields an all-zero table.
 */
int lb_maglev_build(const __u32 *keys, const __u32 *ids, int n, __u32 *table);

/* Services. Return 0 or -errno. */
int lb_service_add(const struct lb_maps *m, const struct vip_key *vk, __u32 *svc_id);
int lb_service_del(const struct lb_maps *m, const struct vip_key *vk);
int lb_service_get(const struct lb_maps *m, const struct vip_key *vk, struct vip_meta *out);

/* Backends (addresses in network order). Rebuild the service's ring. */
int lb_backend_add(const struct lb_maps *m, const struct vip_key *vk, __u32 addr,
		   const __u8 mac[6], __u32 *backend_id);
int lb_backend_del(const struct lb_maps *m, const struct vip_key *vk, __u32 addr);

/* Recompute and install the Maglev table of @svc_id from active backends. */
int lb_ring_rebuild(const struct lb_maps *m, __u32 svc_id);

/* Sum a per-CPU lb_counter entry over all CPUs. */
int lb_counter_read(int map_fd, __u32 idx, struct lb_counter *sum);

/* "10.0.0.1:80/tcp" (proto defaults to tcp) <-> vip_key. */
int lb_parse_vip(const char *s, struct vip_key *vk);
const char *lb_format_vip(const struct vip_key *vk, char *buf, size_t len);
int lb_parse_mac(const char *s, __u8 mac[6]);

#endif /* LB_H */
