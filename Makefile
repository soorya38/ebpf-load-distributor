# Build the XDP program, the lbctl control tool and the tests.
#
#   make              build/xdp_lb.o + build/lbctl
#   make debug        same, with per-packet bpf_printk() tracing
#   make test         unit + kernel + end-to-end tests (needs root, Linux)
#   make install      install to $(PREFIX)

CLANG   ?= clang
CC      ?= gcc
PREFIX  ?= /usr/local
BUILD   := build

MULTIARCH := $(shell $(CC) -dumpmachine 2>/dev/null)
BPF_CFLAGS := -O2 -g -target bpf -Wall -Werror -I/usr/include/$(MULTIARCH) $(EXTRA_BPF_CFLAGS)
CFLAGS  ?= -O2 -g
CFLAGS  += -Wall -Wextra -Werror -Wno-missing-field-initializers -std=gnu11
LDLIBS  := -lbpf -lelf -lz

LIB_SRC := user/lb.c
HDRS    := ebpf/lb_common.h user/lb.h

.PHONY: all debug tests test test-unit test-kernel test-e2e install clean

all: $(BUILD)/xdp_lb.o $(BUILD)/lbctl

debug:
	$(MAKE) clean
	$(MAKE) all EXTRA_BPF_CFLAGS=-DLB_DEBUG

$(BUILD):
	mkdir -p $@

$(BUILD)/xdp_lb.o: ebpf/xdp_lb.c ebpf/lb_common.h | $(BUILD)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(BUILD)/lbctl: user/lbctl.c $(LIB_SRC) $(HDRS) | $(BUILD)
	$(CC) $(CFLAGS) -o $@ user/lbctl.c $(LIB_SRC) $(LDLIBS)

$(BUILD)/test_maglev: tests/test_maglev.c tests/test_util.h $(LIB_SRC) $(HDRS) | $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_maglev.c $(LIB_SRC) $(LDLIBS)

$(BUILD)/test_xdp: tests/test_xdp.c tests/test_util.h $(LIB_SRC) $(HDRS) | $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_xdp.c $(LIB_SRC) $(LDLIBS)

$(BUILD)/xdp_pass.o: tests/xdp_pass.c | $(BUILD)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

tests: all $(BUILD)/test_maglev $(BUILD)/test_xdp $(BUILD)/xdp_pass.o

test-unit: $(BUILD)/test_maglev
	$(BUILD)/test_maglev

test-kernel: $(BUILD)/xdp_lb.o $(BUILD)/test_xdp
	$(BUILD)/test_xdp $(BUILD)/xdp_lb.o

test-e2e: all $(BUILD)/xdp_pass.o
	tests/e2e.sh generic
	tests/e2e.sh native

test: tests test-unit test-kernel test-e2e

install: all
	install -D -m 0755 $(BUILD)/lbctl $(DESTDIR)$(PREFIX)/bin/lbctl
	install -D -m 0644 $(BUILD)/xdp_lb.o $(DESTDIR)$(PREFIX)/lib/xdp_lb/xdp_lb.o

clean:
	rm -rf $(BUILD)
