/* SPDX-License-Identifier: GPL-2.0 */
#ifndef TEST_UTIL_H
#define TEST_UTIL_H

#include <stdio.h>

static int t_failures, t_checks;

#define CHECK(cond, ...)                                                    \
	do {                                                                \
		t_checks++;                                                 \
		if (!(cond)) {                                              \
			t_failures++;                                       \
			printf("  FAIL %s:%d: %s: ", __FILE__, __LINE__, #cond); \
			printf(__VA_ARGS__);                                \
			printf("\n");                                       \
		}                                                           \
	} while (0)

#define TEST(name) printf("[ RUN  ] %s\n", name)

static inline int test_summary(const char *suite)
{
	printf("%s: %d checks, %d failures -> %s\n", suite, t_checks, t_failures,
	       t_failures ? "FAILED" : "PASSED");
	return t_failures ? 1 : 0;
}

#endif
