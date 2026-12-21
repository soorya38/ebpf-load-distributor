/* SPDX-License-Identifier: GPL-2.0 */
/*
 * lb_common.h - definitions shared between the XDP program and user space.
 *
 * All multi-byte address/port fields are stored in NETWORK byte order so the
 * XDP program can compare them against packet headers without conversion.
 */
#ifndef LB_COMMON_H
#define LB_COMMON_H

#include <linux/types.h>

#define LB_MAX_SERVICES   32      /* virtual services (VIP:port/proto) */
#define LB_MAX_BACKENDS   256     /* backend slots; id 0 is reserved = "none" */
#define LB_RING_SIZE      4093    /* Maglev lookup table size per service (prime) */
#define LB_CT_ENTRIES     65536   /* connection tracking (LRU) entries */

/* Key of the services map: one virtual service. */
struct vip_key {
	__u32 addr;   /* VIP, network order */
	__u16 port;   /* L4 port, network order */
	__u8  proto;  /* IPPROTO_TCP / IPPROTO_UDP */
	__u8  pad;
};

/* Value of the services map. */
struct vip_meta {
	__u32 svc_id; /* index into the Maglev ring map: [svc_id * LB_RING_SIZE ...] */
	__u32 flags;
};

#define BACKEND_F_ACTIVE  (1U << 0)

/* Value of the backends array map, keyed by backend id (1..LB_MAX_BACKENDS-1). */
struct backend {
	__u32 addr;   /* backend real IP, network order (informational for DSR) */
	__u8  mac[6]; /* backend MAC: packets are forwarded here */
	__u16 svc_id; /* service this backend belongs to */
	__u32 flags;  /* BACKEND_F_* */
};

/* Key of the connection tracking LRU map. */
struct flow_key {
	__u32 saddr;
	__u32 daddr;
	__u16 sport;
	__u16 dport;
	__u8  proto;
	__u8  pad[3];
};

struct ct_value {
	__u32 backend_id;
	__u32 svc_id;
};

/* Per-CPU packet/byte counters. */
struct lb_counter {
	__u64 packets;
	__u64 bytes;
};

/* Indexes into the global stats map. */
enum lb_stat {
	STAT_RX = 0,        /* every packet seen by the program */
	STAT_PASS_NOT_VIP,  /* not for a configured service -> kernel stack */
	STAT_PASS_FRAG,     /* IPv4 fragment: no L4 ports, not balanced */
	STAT_PASS_MALFORMED,/* truncated / bad header -> kernel stack */
	STAT_DROP_NO_BACKEND,/* service exists but has no usable backend */
	STAT_TX,            /* forwarded to a backend */
	STAT_CT_HIT,        /* backend taken from the connection table */
	STAT_CT_MISS,       /* backend chosen from the Maglev table */
	STAT_MAX,
};

#endif /* LB_COMMON_H */
