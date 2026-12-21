// SPDX-License-Identifier: GPL-2.0
/*
 * lbctl - load, configure and observe the XDP load balancer.
 *
 *   lbctl attach  <ifname> [--mode auto|native|generic] [--obj FILE]
 *   lbctl detach  <ifname> [--purge]
 *   lbctl service add|del <vip:port[/tcp|udp]>
 *   lbctl backend add <vip:port[/proto]> <ip> [--mac MAC]
 *   lbctl backend del <vip:port[/proto]> <ip>
 *   lbctl list
 *   lbctl stats
 *
 * Global option: --pin-root DIR (default /sys/fs/bpf/xdp_lb, or $LB_PIN_ROOT).
 * Maps are pinned there, so configuration survives lbctl exiting and is
 * preserved when the program is re-attached.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <libgen.h>
#include <limits.h>
#include <linux/ethtool.h>
#include <linux/if_link.h>
#include <linux/magic.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "lb.h"

#define DEFAULT_PIN_ROOT "/sys/fs/bpf/xdp_lb"
#define INSTALLED_OBJ    "/usr/local/lib/xdp_lb/xdp_lb.o"

static const char *pin_root = DEFAULT_PIN_ROOT;

static void usage(FILE *f)
{
	fprintf(f,
"usage: lbctl [--pin-root DIR] <command> ...\n"
"\n"
"  attach  <ifname> [--mode auto|native|generic] [--obj FILE]\n"
"              load the XDP program on <ifname> (maps are pinned/reused)\n"
"  detach  <ifname> [--purge]   remove it; --purge also deletes all state\n"
"  service add <vip:port[/tcp|udp]>\n"
"  service del <vip:port[/tcp|udp]>\n"
"  backend add <vip:port[/proto]> <ip> [--mac aa:bb:cc:dd:ee:ff]\n"
"              without --mac the MAC is resolved via ARP\n"
"  backend del <vip:port[/proto]> <ip>\n"
"  list        show services and backends\n"
"  stats       show packet counters\n");
}

static int fail(int err, const char *what)
{
	fprintf(stderr, "lbctl: %s: %s\n", what, strerror(err < 0 ? -err : err));
	return 1;
}

static int open_maps(struct lb_maps *m)
{
	int err = lb_maps_from_pins(pin_root, m);

	if (err)
		fprintf(stderr, "lbctl: cannot open maps in %s (%s). Run 'lbctl attach <ifname>' first.\n",
			pin_root, strerror(-err));
	return err;
}

/* ------------------------------------------------------------------------- */
/* attach / detach                                                           */
/* ------------------------------------------------------------------------- */

static int iface_driver(const char *ifname, char *drv, size_t len)
{
	struct ethtool_drvinfo info = { .cmd = ETHTOOL_GDRVINFO };
	struct ifreq ifr = {};
	int fd, err = 0;

	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
	ifr.ifr_data = (void *)&info;
	if (ioctl(fd, SIOCETHTOOL, &ifr) < 0)
		err = -errno;
	else
		snprintf(drv, len, "%s", info.driver);
	close(fd);
	return err;
}

static int find_obj(const char *override, char *out, size_t len)
{
	char exe[PATH_MAX];
	ssize_t n;
	const char *env = getenv("LB_OBJ");

	if (override || env) {
		snprintf(out, len, "%s", override ? override : env);
		return access(out, R_OK) ? -errno : 0;
	}
	n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
	if (n > 0) {
		exe[n] = '\0';
		snprintf(out, len, "%s/xdp_lb.o", dirname(exe));
		if (access(out, R_OK) == 0)
			return 0;
	}
	snprintf(out, len, "%s", INSTALLED_OBJ);
	return access(out, R_OK) ? -ENOENT : 0;
}

static int ensure_pin_root(void)
{
	char parent[PATH_MAX];
	struct statfs st;

	/* The pin directory must live on a bpf filesystem (usually /sys/fs/bpf). */
	snprintf(parent, sizeof(parent), "%s", pin_root);
	dirname(parent);
	if (statfs(parent, &st) || st.f_type != BPF_FS_MAGIC) {
		fprintf(stderr, "lbctl: %s is not a bpf filesystem. Mount one with:\n"
				"  mount -t bpf bpf %s\n", parent, parent);
		return -EINVAL;
	}
	if (mkdir(pin_root, 0700) && errno != EEXIST)
		return -errno;
	return 0;
}

static int cmd_attach(int argc, char **argv)
{
	static const struct option opts[] = {
		{ "mode", required_argument, NULL, 'm' },
		{ "obj",  required_argument, NULL, 'o' },
		{}
	};
	const char *mode = "auto", *obj_override = NULL;
	char obj_path[PATH_MAX], path[PATH_MAX], drv[64] = "";
	struct bpf_object *obj;
	struct bpf_program *prog;
	struct bpf_map *map;
	unsigned int ifindex;
	__u32 flags;
	int c, err;

	optind = 1;
	while ((c = getopt_long(argc, argv, "m:o:", opts, NULL)) != -1) {
		switch (c) {
		case 'm': mode = optarg; break;
		case 'o': obj_override = optarg; break;
		default: usage(stderr); return 2;
		}
	}
	if (optind != argc - 1) {
		usage(stderr);
		return 2;
	}
	const char *ifname = argv[optind];

	ifindex = if_nametoindex(ifname);
	if (!ifindex)
		return fail(errno, ifname);
	if ((err = find_obj(obj_override, obj_path, sizeof(obj_path))))
		return fail(err, "cannot find xdp_lb.o (use --obj or $LB_OBJ)");
	if ((err = ensure_pin_root()))
		return err == -EINVAL ? 1 : fail(err, pin_root);

	obj = bpf_object__open_file(obj_path, NULL);
	if (!obj)
		return fail(errno, obj_path);
	/* Pin every map; existing pins are reused so state survives re-attach. */
	bpf_object__for_each_map(map, obj) {
		const char *name = bpf_map__name(map);
		if (name[0] == '.')
			continue;
		snprintf(path, sizeof(path), "%s/%s", pin_root, name);
		bpf_map__set_pin_path(map, path);
	}
	if ((err = bpf_object__load(obj))) {
		fprintf(stderr, "lbctl: loading %s failed: %s\n"
				"  (if the map layout changed, run 'lbctl detach %s --purge' first)\n",
			obj_path, strerror(-err), ifname);
		bpf_object__close(obj);
		return 1;
	}
	prog = bpf_object__find_program_by_name(obj, "xdp_load_balancer");
	if (!prog) {
		bpf_object__close(obj);
		return fail(ENOENT, "program xdp_load_balancer");
	}

	if (!strcmp(mode, "auto")) {
		/*
		 * veth only delivers natively XDP_TX'ed frames if its peer also
		 * runs an XDP program, which we usually cannot control (e.g. the
		 * host side of a container). Generic mode always works.
		 */
		iface_driver(ifname, drv, sizeof(drv));
		mode = !strcmp(drv, "veth") ? "generic" : "native";
		err = bpf_xdp_attach(ifindex, bpf_program__fd(prog),
				     !strcmp(mode, "native") ? XDP_FLAGS_DRV_MODE : XDP_FLAGS_SKB_MODE,
				     NULL);
		if (err && !strcmp(mode, "native")) {
			fprintf(stderr, "lbctl: native XDP unavailable on %s (%s), using generic\n",
				ifname, strerror(-err));
			mode = "generic";
			err = bpf_xdp_attach(ifindex, bpf_program__fd(prog), XDP_FLAGS_SKB_MODE, NULL);
		}
	} else if (!strcmp(mode, "native") || !strcmp(mode, "generic")) {
		flags = !strcmp(mode, "native") ? XDP_FLAGS_DRV_MODE : XDP_FLAGS_SKB_MODE;
		err = bpf_xdp_attach(ifindex, bpf_program__fd(prog), flags, NULL);
	} else {
		bpf_object__close(obj);
		usage(stderr);
		return 2;
	}
	if (err) {
		bpf_object__close(obj);
		return fail(err, "attach");
	}

	printf("attached xdp_load_balancer to %s (ifindex %u, %s mode), maps in %s\n",
	       ifname, ifindex, mode, pin_root);
	bpf_object__close(obj); /* the attachment and pinned maps keep it alive */
	return 0;
}

static int cmd_detach(int argc, char **argv)
{
	static const struct option opts[] = {
		{ "purge", no_argument, NULL, 'p' },
		{}
	};
	LIBBPF_OPTS(bpf_xdp_query_opts, q);
	char path[PATH_MAX];
	unsigned int ifindex;
	int c, purge = 0, err;
	__u32 flags = 0;

	optind = 1;
	while ((c = getopt_long(argc, argv, "p", opts, NULL)) != -1) {
		if (c != 'p') { usage(stderr); return 2; }
		purge = 1;
	}
	if (optind != argc - 1) {
		usage(stderr);
		return 2;
	}
	ifindex = if_nametoindex(argv[optind]);
	if (!ifindex)
		return fail(errno, argv[optind]);

	if ((err = bpf_xdp_query(ifindex, 0, &q)))
		return fail(err, "query");
	switch (q.attach_mode) {
	case XDP_ATTACHED_NONE: break;
	case XDP_ATTACHED_SKB: flags = XDP_FLAGS_SKB_MODE; break;
	case XDP_ATTACHED_HW:  flags = XDP_FLAGS_HW_MODE; break;
	default:               flags = XDP_FLAGS_DRV_MODE; break;
	}
	if (q.attach_mode != XDP_ATTACHED_NONE) {
		if ((err = bpf_xdp_detach(ifindex, flags, NULL)))
			return fail(err, "detach");
		printf("detached XDP program from %s\n", argv[optind]);
	} else {
		printf("no XDP program attached to %s\n", argv[optind]);
	}

	if (purge) {
		for (int i = 0; i < 6; i++) {
			snprintf(path, sizeof(path), "%s/%s", pin_root, lb_map_names[i]);
			unlink(path);
		}
		rmdir(pin_root);
		printf("removed pinned state in %s\n", pin_root);
	}
	return 0;
}

/* ------------------------------------------------------------------------- */
/* service / backend                                                         */
/* ------------------------------------------------------------------------- */

static int arp_lookup(__u32 addr, __u8 mac[6])
{
	char line[256], ip[64], hw[64], mask[64], dev[64];
	unsigned int type, flags;
	struct in_addr a = { .s_addr = addr };
	int found = 0;
	FILE *f = fopen("/proc/net/arp", "r");

	if (!f)
		return 0;
	if (!fgets(line, sizeof(line), f)) { /* header */
		fclose(f);
		return 0;
	}
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%63s 0x%x 0x%x %63s %63s %63s", ip, &type, &flags, hw,
			   mask, dev) != 6)
			continue;
		if (strcmp(ip, inet_ntoa(a)) || !(flags & 0x2 /* ATF_COM */))
			continue;
		if (lb_parse_mac(hw, mac) == 0) {
			found = 1;
			break;
		}
	}
	fclose(f);
	return found;
}

/* Resolve a backend MAC through the kernel neighbour table, probing if needed. */
static int resolve_mac(__u32 addr, __u8 mac[6])
{
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = addr };

	if (arp_lookup(addr, mac))
		return 0;
	/* A datagram to the discard port makes the kernel ARP for the address. */
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd >= 0) {
		sendto(fd, "", 0, 0, (struct sockaddr *)&sa, sizeof(sa));
		close(fd);
	}
	for (int i = 0; i < 30; i++) {
		struct timespec ts = { 0, 100 * 1000 * 1000 };
		nanosleep(&ts, NULL);
		if (arp_lookup(addr, mac))
			return 0;
	}
	return -EHOSTUNREACH;
}

static int parse_vip_arg(const char *s, struct vip_key *vk)
{
	if (lb_parse_vip(s, vk)) {
		fprintf(stderr, "lbctl: bad service '%s' (expected IP:PORT[/tcp|udp])\n", s);
		return -EINVAL;
	}
	return 0;
}

static int cmd_service(int argc, char **argv)
{
	struct lb_maps m;
	struct vip_key vk;
	char buf[64];
	__u32 id;
	int err;

	if (argc != 3 || (strcmp(argv[1], "add") && strcmp(argv[1], "del"))) {
		usage(stderr);
		return 2;
	}
	if (parse_vip_arg(argv[2], &vk))
		return 2;
	if (open_maps(&m))
		return 1;

	if (!strcmp(argv[1], "add")) {
		err = lb_service_add(&m, &vk, &id);
		if (err == -EEXIST) {
			printf("service %s already exists (id %u)\n", lb_format_vip(&vk, buf, sizeof(buf)), id);
			err = 0;
		} else if (!err) {
			printf("added service %s (id %u)\n", lb_format_vip(&vk, buf, sizeof(buf)), id);
		}
	} else {
		err = lb_service_del(&m, &vk);
		if (!err)
			printf("deleted service %s\n", lb_format_vip(&vk, buf, sizeof(buf)));
	}
	lb_maps_close(&m);
	if (err == -ENOENT) {
		fprintf(stderr, "lbctl: no such service %s\n", argv[2]);
		return 1;
	}
	return err ? fail(err, argv[2]) : 0;
}

static int cmd_backend(int argc, char **argv)
{
	static const struct option opts[] = {
		{ "mac", required_argument, NULL, 'M' },
		{}
	};
	const char *mac_str = NULL;
	struct lb_maps m;
	struct vip_key vk;
	struct in_addr ip;
	__u8 mac[6];
	char vbuf[64];
	__u32 id;
	int c, err;

	if (argc < 2 || (strcmp(argv[1], "add") && strcmp(argv[1], "del"))) {
		usage(stderr);
		return 2;
	}
	int is_add = !strcmp(argv[1], "add");

	optind = 2;
	while ((c = getopt_long(argc, argv, "", opts, NULL)) != -1) {
		if (c != 'M' || !is_add) { usage(stderr); return 2; }
		mac_str = optarg;
	}
	if (argc - optind != 2) {
		usage(stderr);
		return 2;
	}
	if (parse_vip_arg(argv[optind], &vk))
		return 2;
	if (inet_pton(AF_INET, argv[optind + 1], &ip) != 1) {
		fprintf(stderr, "lbctl: bad backend IP '%s'\n", argv[optind + 1]);
		return 2;
	}
	if (mac_str && lb_parse_mac(mac_str, mac)) {
		fprintf(stderr, "lbctl: bad MAC '%s'\n", mac_str);
		return 2;
	}
	if (open_maps(&m))
		return 1;

	if (is_add) {
		if (!mac_str && (err = resolve_mac(ip.s_addr, mac))) {
			lb_maps_close(&m);
			fprintf(stderr, "lbctl: could not resolve MAC of %s; pass --mac\n", argv[optind + 1]);
			return 1;
		}
		err = lb_backend_add(&m, &vk, ip.s_addr, mac, &id);
		if (!err)
			printf("backend %s (%02x:%02x:%02x:%02x:%02x:%02x) -> service %s, id %u\n",
			       argv[optind + 1], mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
			       lb_format_vip(&vk, vbuf, sizeof(vbuf)), id);
	} else {
		err = lb_backend_del(&m, &vk, ip.s_addr);
		if (!err)
			printf("removed backend %s from service %s\n", argv[optind + 1],
			       lb_format_vip(&vk, vbuf, sizeof(vbuf)));
	}
	lb_maps_close(&m);
	if (err == -ENOENT) {
		fprintf(stderr, "lbctl: no such %s\n", is_add ? "service" : "service/backend");
		return 1;
	}
	return err ? fail(err, "backend") : 0;
}

/* ------------------------------------------------------------------------- */
/* list / stats                                                              */
/* ------------------------------------------------------------------------- */

static void print_backends(const struct lb_maps *m, __u32 svc_id)
{
	static __u32 ring[LB_RING_SIZE];
	unsigned int share[LB_MAX_BACKENDS] = {};
	char ip[INET_ADDRSTRLEN];
	struct backend b;
	int any = 0;

	for (__u32 j = 0; j < LB_RING_SIZE; j++) {
		__u32 key = svc_id * LB_RING_SIZE + j;
		if (bpf_map_lookup_elem(m->maglev, &key, &ring[j]) == 0 && ring[j] < LB_MAX_BACKENDS)
			share[ring[j]]++;
	}
	for (__u32 id = 1; id < LB_MAX_BACKENDS; id++) {
		struct lb_counter ctr;

		if (bpf_map_lookup_elem(m->backends, &id, &b) || !(b.flags & BACKEND_F_ACTIVE) ||
		    b.svc_id != svc_id)
			continue;
		lb_counter_read(m->backend_stats, id, &ctr);
		inet_ntop(AF_INET, &b.addr, ip, sizeof(ip));
		printf("    backend %-3u %-15s %02x:%02x:%02x:%02x:%02x:%02x  ring %5.1f%%  %llu pkts\n",
		       id, ip, b.mac[0], b.mac[1], b.mac[2], b.mac[3], b.mac[4], b.mac[5],
		       100.0 * share[id] / LB_RING_SIZE, (unsigned long long)ctr.packets);
		any = 1;
	}
	if (!any)
		printf("    (no backends: traffic to this service is dropped)\n");
}

static int cmd_list(void)
{
	struct vip_key cur, nxt;
	struct vip_meta meta;
	struct lb_maps m;
	void *prev = NULL;
	char buf[64];
	int n = 0;

	if (open_maps(&m))
		return 1;
	while (bpf_map_get_next_key(m.services, prev, &nxt) == 0) {
		cur = nxt;
		prev = &cur;
		if (bpf_map_lookup_elem(m.services, &cur, &meta))
			continue;
		printf("service %s (id %u)\n", lb_format_vip(&cur, buf, sizeof(buf)), meta.svc_id);
		print_backends(&m, meta.svc_id);
		n++;
	}
	if (!n)
		printf("no services configured\n");
	lb_maps_close(&m);
	return 0;
}

static int cmd_stats(void)
{
	static const char *const names[STAT_MAX] = {
		[STAT_RX]              = "rx (all packets)",
		[STAT_PASS_NOT_VIP]    = "pass: not a service",
		[STAT_PASS_FRAG]       = "pass: ip fragment",
		[STAT_PASS_MALFORMED]  = "pass: malformed",
		[STAT_DROP_NO_BACKEND] = "drop: no backend",
		[STAT_TX]              = "tx: forwarded",
		[STAT_CT_HIT]          = "conntrack hit",
		[STAT_CT_MISS]         = "conntrack miss (new flow)",
	};
	struct lb_maps m;
	struct lb_counter ctr;

	if (open_maps(&m))
		return 1;
	printf("%-28s %12s %14s\n", "counter", "packets", "bytes");
	for (__u32 i = 0; i < STAT_MAX; i++) {
		lb_counter_read(m.stats, i, &ctr);
		printf("%-28s %12llu %14llu\n", names[i], (unsigned long long)ctr.packets,
		       (unsigned long long)ctr.bytes);
	}
	lb_maps_close(&m);
	return 0;
}

int main(int argc, char **argv)
{
	const char *env = getenv("LB_PIN_ROOT");
	int i = 1;

	if (env && *env)
		pin_root = env;
	while (i < argc && !strncmp(argv[i], "--", 2)) {
		if (!strcmp(argv[i], "--pin-root") && i + 1 < argc) {
			pin_root = argv[i + 1];
			i += 2;
		} else if (!strcmp(argv[i], "--help")) {
			usage(stdout);
			return 0;
		} else {
			usage(stderr);
			return 2;
		}
	}
	if (i >= argc) {
		usage(stderr);
		return 2;
	}
	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

	argc -= i;
	argv += i;
	if (!strcmp(argv[0], "attach"))  return cmd_attach(argc, argv);
	if (!strcmp(argv[0], "detach"))  return cmd_detach(argc, argv);
	if (!strcmp(argv[0], "service")) return cmd_service(argc, argv);
	if (!strcmp(argv[0], "backend")) return cmd_backend(argc, argv);
	if (!strcmp(argv[0], "list"))    return cmd_list();
	if (!strcmp(argv[0], "stats"))   return cmd_stats();
	if (!strcmp(argv[0], "help"))    { usage(stdout); return 0; }
	usage(stderr);
	return 2;
}
