// SPDX-License-Identifier: GPL-2.0
/*
 * Kernel-level tests: load xdp_lb.o into the running kernel (not attached to
 * any interface) and feed crafted packets through it with BPF_PROG_TEST_RUN,
 * checking the verdict and the rewritten frame. Needs root.
 *
 * usage: test_xdp <path/to/xdp_lb.o>
 */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/bpf.h>
#include <stdlib.h>
#include <string.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "../user/lb.h"
#include "test_util.h"

static const __u8 LB_MAC[6]     = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x0a };
static const __u8 CLIENT_MAC[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x02 };

#define VIP     "10.10.0.100"
#define NBE_MAX 4

static int prog_fd;
static struct lb_maps maps;
static __u32 vip;
static __u32 be_ip[NBE_MAX];
static __u8  be_mac[NBE_MAX][6];

struct pkt {
	struct ethhdr eth;
	struct iphdr  ip;
	union {
		struct tcphdr tcp;
		struct udphdr udp;
		__u8 raw[64];
	};
} __attribute__((packed));

struct out {
	int action;
	struct pkt p;
	__u32 len;
};

static const char *act_name(int a)
{
	switch (a) {
	case XDP_ABORTED: return "ABORTED";
	case XDP_DROP:    return "DROP";
	case XDP_PASS:    return "PASS";
	case XDP_TX:      return "TX";
	case XDP_REDIRECT:return "REDIRECT";
	}
	return "?";
}

static __u32 ip4(const char *s)
{
	struct in_addr a;
	inet_pton(AF_INET, s, &a);
	return a.s_addr;
}

/* Build an Ethernet/IPv4/TCP|UDP frame; returns its length. */
static __u32 mk(struct pkt *p, __u8 proto, __u32 saddr, __u32 daddr, __u16 sport,
		__u16 dport, int syn, int ack)
{
	memset(p, 0, sizeof(*p));
	memcpy(p->eth.h_dest, LB_MAC, 6);
	memcpy(p->eth.h_source, CLIENT_MAC, 6);
	p->eth.h_proto = htons(ETH_P_IP);
	p->ip.version = 4;
	p->ip.ihl = 5;
	p->ip.ttl = 64;
	p->ip.protocol = proto;
	p->ip.saddr = saddr;
	p->ip.daddr = daddr;
	if (proto == IPPROTO_TCP) {
		p->tcp.source = htons(sport);
		p->tcp.dest = htons(dport);
		p->tcp.doff = 5;
		p->tcp.syn = syn;
		p->tcp.ack = ack;
		p->ip.tot_len = htons(sizeof(struct iphdr) + sizeof(struct tcphdr));
		return sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr);
	}
	if (proto == IPPROTO_UDP) {
		p->udp.source = htons(sport);
		p->udp.dest = htons(dport);
		p->udp.len = htons(sizeof(struct udphdr));
		p->ip.tot_len = htons(sizeof(struct iphdr) + sizeof(struct udphdr));
		return sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr);
	}
	p->ip.tot_len = htons(sizeof(struct iphdr) + 8);
	return sizeof(struct ethhdr) + sizeof(struct iphdr) + 8;
}

static struct out run(const struct pkt *p, __u32 len)
{
	struct out o = {};
	LIBBPF_OPTS(bpf_test_run_opts, opts,
		    .data_in = p,
		    .data_size_in = len,
		    .data_out = &o.p,
		    .data_size_out = sizeof(o.p),
		    .repeat = 1);
	int err = bpf_prog_test_run_opts(prog_fd, &opts);

	if (err) {
		printf("  test_run failed: %s\n", strerror(-err));
		o.action = -1;
		return o;
	}
	o.action = opts.retval;
	o.len = opts.data_size_out;
	return o;
}

/* Which backend index did a TX frame go to? -1 if none matched. */
static int backend_of(const struct out *o)
{
	for (int i = 0; i < NBE_MAX; i++)
		if (!memcmp(o->p.eth.h_dest, be_mac[i], 6))
			return i;
	return -1;
}

static int send_tcp(__u32 saddr, __u16 sport, __u16 dport, int syn)
{
	struct pkt p;
	__u32 len = mk(&p, IPPROTO_TCP, saddr, vip, sport, dport, syn, !syn);
	struct out o = run(&p, len);

	if (o.action != XDP_TX)
		return -1 - o.action; /* negative: not forwarded */
	return backend_of(&o);
}

static __u64 stat(enum lb_stat s)
{
	struct lb_counter c;
	lb_counter_read(maps.stats, s, &c);
	return c.packets;
}

/* Distinct client flows: vary source IP and port. */
static __u32 flow_saddr(int i) { return htonl(0x0a140000 + (i % 251)); } /* 10.20.x.x */
static __u16 flow_sport(int i) { return 10000 + i; }

#define NFLOWS 3000

int main(int argc, char **argv)
{
	struct bpf_object *obj;
	struct bpf_program *prog;
	struct vip_key http, dns;
	struct pkt p;
	struct out o;
	__u32 len, svc;
	static int first[NFLOWS], after[NFLOWS];
	int hits[NBE_MAX];

	if (argc != 2) {
		fprintf(stderr, "usage: %s xdp_lb.o\n", argv[0]);
		return 2;
	}
	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
	obj = bpf_object__open_file(argv[1], NULL);
	if (!obj || bpf_object__load(obj)) {
		fprintf(stderr, "failed to load %s: %s\n", argv[1], strerror(errno));
		return 1;
	}
	prog = bpf_object__find_program_by_name(obj, "xdp_load_balancer");
	prog_fd = bpf_program__fd(prog);
	if (lb_maps_from_obj(obj, &maps)) {
		fprintf(stderr, "maps not found\n");
		return 1;
	}

	vip = ip4(VIP);
	for (int i = 0; i < NBE_MAX; i++) {
		be_ip[i] = htonl(0x0a0a000b + i); /* 10.10.0.11.. */
		__u8 mac[6] = { 0x02, 0xbe, 0, 0, 0, (__u8)(0x11 + i) };
		memcpy(be_mac[i], mac, 6);
	}
	lb_parse_vip(VIP ":80/tcp", &http);
	lb_parse_vip(VIP ":53/udp", &dns);

	TEST("program loads and passes the verifier");
	CHECK(prog_fd >= 0, "no prog fd");

	TEST("non-IPv4 traffic is passed to the stack");
	memset(&p, 0, sizeof(p));
	memcpy(p.eth.h_dest, LB_MAC, 6);
	p.eth.h_proto = htons(ETH_P_ARP);
	o = run(&p, 60);
	CHECK(o.action == XDP_PASS, "ARP got %s", act_name(o.action));

	TEST("truncated IPv4 header is passed, not touched");
	len = mk(&p, IPPROTO_TCP, ip4("10.20.0.1"), vip, 1234, 80, 1, 0);
	o = run(&p, sizeof(struct ethhdr) + 10);
	CHECK(o.action == XDP_PASS, "got %s", act_name(o.action));

	TEST("traffic is passed while no service is configured");
	len = mk(&p, IPPROTO_TCP, ip4("10.20.0.1"), vip, 1234, 80, 1, 0);
	o = run(&p, len);
	CHECK(o.action == XDP_PASS, "got %s", act_name(o.action));

	TEST("service with no backends drops its traffic");
	CHECK(lb_service_add(&maps, &http, &svc) == 0, "service add");
	o = run(&p, len);
	CHECK(o.action == XDP_DROP, "got %s", act_name(o.action));
	CHECK(stat(STAT_DROP_NO_BACKEND) == 1, "drop counter %llu",
	      (unsigned long long)stat(STAT_DROP_NO_BACKEND));

	for (int i = 0; i < 3; i++)
		CHECK(lb_backend_add(&maps, &http, be_ip[i], be_mac[i], NULL) == 0, "backend add %d", i);

	TEST("non-service traffic is still passed (other IP, other port, ICMP)");
	len = mk(&p, IPPROTO_TCP, ip4("10.20.0.1"), ip4("10.10.0.10"), 1234, 80, 1, 0);
	CHECK(run(&p, len).action == XDP_PASS, "other dst IP");
	len = mk(&p, IPPROTO_TCP, ip4("10.20.0.1"), vip, 1234, 22, 1, 0);
	CHECK(run(&p, len).action == XDP_PASS, "other port");
	len = mk(&p, IPPROTO_UDP, ip4("10.20.0.1"), vip, 1234, 80, 0, 0);
	CHECK(run(&p, len).action == XDP_PASS, "udp to tcp service port");
	len = mk(&p, IPPROTO_ICMP, ip4("10.20.0.1"), vip, 0, 0, 0, 0);
	CHECK(run(&p, len).action == XDP_PASS, "icmp to VIP");

	TEST("VIP traffic is forwarded with only the Ethernet header rewritten");
	len = mk(&p, IPPROTO_TCP, ip4("10.20.0.1"), vip, 1234, 80, 1, 0);
	o = run(&p, len);
	CHECK(o.action == XDP_TX, "got %s", act_name(o.action));
	CHECK(o.len == len, "length changed %u -> %u", len, o.len);
	CHECK(backend_of(&o) >= 0 && backend_of(&o) < 3, "dst MAC is not a backend");
	CHECK(!memcmp(o.p.eth.h_source, LB_MAC, 6), "src MAC must be the LB's MAC");
	CHECK(!memcmp(&o.p.ip, &p.ip, len - sizeof(struct ethhdr)),
	      "IP/TCP headers must be untouched (DSR)");

	TEST("IPv4 with options is parsed correctly");
	{
		struct pkt q;
		__u32 qlen = mk(&q, IPPROTO_TCP, ip4("10.20.0.9"), vip, 1, 80, 1, 0);
		/* shift TCP header by 4 bytes and add a NOP option word */
		memmove(q.raw + 4, q.raw, sizeof(struct tcphdr));
		memset(q.raw, 1 /* IPOPT_NOOP */, 4);
		q.ip.ihl = 6;
		qlen += 4;
		CHECK(run(&q, qlen).action == XDP_TX, "ihl=6 not forwarded");
	}

	TEST("IP fragments are passed (no L4 header to hash)");
	len = mk(&p, IPPROTO_TCP, ip4("10.20.0.1"), vip, 1234, 80, 1, 0);
	p.ip.frag_off = htons(0x2000); /* MF */
	CHECK(run(&p, len).action == XDP_PASS, "MF fragment");
	p.ip.frag_off = htons(100);
	CHECK(run(&p, len).action == XDP_PASS, "non-first fragment");

	TEST("new flows are spread evenly across backends");
	memset(hits, 0, sizeof(hits));
	for (int i = 0; i < NFLOWS; i++) {
		first[i] = send_tcp(flow_saddr(i), flow_sport(i), 80, 1);
		if (first[i] >= 0)
			hits[first[i]]++;
	}
	printf("         3 backends: %d / %d / %d\n", hits[0], hits[1], hits[2]);
	for (int i = 0; i < 3; i++)
		CHECK(hits[i] > NFLOWS * 28 / 100 && hits[i] < NFLOWS * 39 / 100,
		      "backend %d got %d of %d", i, hits[i], NFLOWS);
	CHECK(hits[0] + hits[1] + hits[2] == NFLOWS, "some flows not forwarded");

	TEST("packets of a flow always reach the same backend");
	int consistent = 1;
	for (int i = 0; i < NFLOWS; i++)
		for (int k = 0; k < 2; k++)
			if (send_tcp(flow_saddr(i), flow_sport(i), 80, 0) != first[i])
				consistent = 0;
	CHECK(consistent, "a flow switched backend");

	TEST("adding a backend keeps established flows, new flows use it");
	__u64 ct_hits_before = stat(STAT_CT_HIT);
	CHECK(lb_backend_add(&maps, &http, be_ip[3], be_mac[3], NULL) == 0, "backend add 3");
	int kept = 0;
	for (int i = 0; i < NFLOWS; i++)
		kept += send_tcp(flow_saddr(i), flow_sport(i), 80, 0) == first[i];
	CHECK(kept == NFLOWS, "only %d/%d established flows kept their backend", kept, NFLOWS);
	CHECK(stat(STAT_CT_HIT) - ct_hits_before == NFLOWS, "expected conntrack hits");

	memset(hits, 0, sizeof(hits));
	int moved_elsewhere = 0;
	for (int i = 0; i < NFLOWS; i++) {
		/* Same 5-tuples reopened (SYN): fresh Maglev decision. */
		after[i] = send_tcp(flow_saddr(i), flow_sport(i), 80, 1);
		if (after[i] >= 0)
			hits[after[i]]++;
		if (after[i] != first[i] && after[i] != 3)
			moved_elsewhere++;
	}
	printf("         4 backends: %d / %d / %d / %d, %d flows moved between old backends\n",
	       hits[0], hits[1], hits[2], hits[3], moved_elsewhere);
	CHECK(hits[3] > NFLOWS * 18 / 100 && hits[3] < NFLOWS * 32 / 100,
	      "new backend got %d of %d new flows", hits[3], NFLOWS);
	CHECK(moved_elsewhere < NFLOWS / 20, "consistent hashing: %d flows reshuffled", moved_elsewhere);

	TEST("removing a backend re-balances only its flows");
	CHECK(lb_backend_del(&maps, &http, be_ip[1]) == 0, "backend del 1");
	int on_removed = 0, survivors_kept = 1, all_fwd = 1;
	for (int i = 0; i < NFLOWS; i++) {
		int b = send_tcp(flow_saddr(i), flow_sport(i), 80, 0);
		if (b < 0) all_fwd = 0;
		if (b == 1) on_removed++;
		if (after[i] != 1 && b != after[i]) survivors_kept = 0;
	}
	CHECK(all_fwd, "some flows dropped after backend removal");
	CHECK(on_removed == 0, "%d flows still sent to removed backend", on_removed);
	CHECK(survivors_kept, "flows on remaining backends were moved");
	CHECK(lb_backend_del(&maps, &http, be_ip[1]) == -ENOENT, "double delete must fail");

	TEST("UDP service is balanced independently");
	CHECK(lb_service_add(&maps, &dns, NULL) == 0, "udp service add");
	CHECK(lb_backend_add(&maps, &dns, be_ip[2], be_mac[2], NULL) == 0, "udp backend add");
	len = mk(&p, IPPROTO_UDP, ip4("10.20.0.1"), vip, 5353, 53, 0, 0);
	o = run(&p, len);
	CHECK(o.action == XDP_TX && backend_of(&o) == 2, "udp got %s to %d",
	      act_name(o.action), backend_of(&o));

	TEST("counters add up");
	__u64 rx = stat(STAT_RX), tx = stat(STAT_TX);
	__u64 rest = stat(STAT_PASS_NOT_VIP) + stat(STAT_PASS_FRAG) +
		     stat(STAT_PASS_MALFORMED) + stat(STAT_DROP_NO_BACKEND);
	CHECK(rx == tx + rest, "rx %llu != tx %llu + others %llu", (unsigned long long)rx,
	      (unsigned long long)tx, (unsigned long long)rest);
	CHECK(stat(STAT_CT_HIT) + stat(STAT_CT_MISS) == tx, "ct hit+miss != tx");

	TEST("deleting a service returns its traffic to the stack");
	CHECK(lb_service_del(&maps, &http) == 0, "service del");
	len = mk(&p, IPPROTO_TCP, ip4("10.20.0.1"), vip, 1234, 80, 0, 1);
	CHECK(run(&p, len).action == XDP_PASS, "still balanced after delete");
	len = mk(&p, IPPROTO_UDP, ip4("10.20.0.1"), vip, 5353, 53, 0, 0);
	CHECK(run(&p, len).action == XDP_TX, "other service affected");

	bpf_object__close(obj);
	return test_summary("test_xdp");
}
