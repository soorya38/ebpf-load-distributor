// SPDX-License-Identifier: GPL-2.0
/* Unit tests for the Maglev table builder (no kernel / root needed). */
#include <string.h>
#include <stdlib.h>

#include "../user/lb.h"
#include "test_util.h"

#define M LB_RING_SIZE

static __u32 t1[M], t2[M];

static void build(int n, const __u32 *keys, __u32 *table)
{
	__u32 ids[64];

	for (int i = 0; i < n; i++)
		ids[i] = keys[i]; /* use key as id: makes comparisons easy */
	CHECK(lb_maglev_build(keys, ids, n, table) == 0, "build n=%d", n);
}

static int count_of(const __u32 *table, __u32 id)
{
	int c = 0;
	for (int j = 0; j < M; j++)
		c += table[j] == id;
	return c;
}

int main(void)
{
	__u32 keys[64];

	for (int i = 0; i < 64; i++)
		keys[i] = 0x0a000001 + i; /* 10.0.0.1, 10.0.0.2, ... */

	TEST("empty backend set gives empty table");
	build(0, keys, t1);
	CHECK(count_of(t1, 0) == M, "all slots must be 0");

	TEST("single backend owns every slot");
	build(1, keys, t1);
	CHECK(count_of(t1, keys[0]) == M, "got %d", count_of(t1, keys[0]));

	TEST("every slot is filled and load is balanced");
	for (int n = 2; n <= 32; n *= 2) {
		build(n, keys, t1);
		int total = 0, min = M, max = 0;
		for (int i = 0; i < n; i++) {
			int c = count_of(t1, keys[i]);
			total += c;
			min = c < min ? c : min;
			max = c > max ? c : max;
		}
		CHECK(total == M, "n=%d: %d slots filled", n, total);
		/* Maglev: each backend gets floor/ceil of M/n slots (+-1). */
		CHECK(max - min <= 1, "n=%d: min %d max %d", n, min, max);
	}

	TEST("deterministic");
	build(8, keys, t1);
	build(8, keys, t2);
	CHECK(memcmp(t1, t2, sizeof(t1)) == 0, "same input must give same table");

	TEST("removing a backend moves only its own slots (mostly)");
	build(8, keys, t1);
	build(7, keys, t2); /* drop keys[7] */
	int moved_other = 0, owned = 0;
	for (int j = 0; j < M; j++) {
		if (t1[j] == keys[7]) {
			owned++;
			CHECK(t2[j] != keys[7], "removed backend still referenced");
		} else if (t1[j] != t2[j]) {
			moved_other++;
		}
	}
	printf("         removed backend owned %d slots, %d other slots moved (%.2f%%)\n",
	       owned, moved_other, 100.0 * moved_other / M);
	/* Ideal is 0; Maglev trades a little disruption for perfect balance. */
	CHECK(moved_other < M / 20, "too much disruption: %d", moved_other);

	TEST("adding a backend takes ~1/n of slots, little other churn");
	build(7, keys, t1);
	build(8, keys, t2);
	int to_new = count_of(t2, keys[7]), churn = 0;
	for (int j = 0; j < M; j++)
		if (t2[j] != keys[7] && t1[j] != t2[j])
			churn++;
	printf("         new backend took %d slots, %d other slots changed (%.2f%%)\n",
	       to_new, churn, 100.0 * churn / M);
	CHECK(to_new >= M / 8 - 1 && to_new <= M / 8 + 1, "new backend got %d", to_new);
	CHECK(churn < M / 20, "too much churn: %d", churn);

	return test_summary("test_maglev");
}
