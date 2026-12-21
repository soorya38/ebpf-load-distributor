// SPDX-License-Identifier: GPL-2.0
/*
 * Trivial XDP_PASS program. Used by tests/e2e.sh in native mode: a veth only
 * delivers natively XDP_TX'ed frames to its peer if the peer runs XDP too.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int xdp_pass(struct xdp_md *ctx)
{
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
