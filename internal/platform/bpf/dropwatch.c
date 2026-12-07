// SPDX-License-Identifier: GPL-3.0-or-later
//
// dropwatch reports kernel drops of one flow. It attaches to the
// skb:kfree_skb tracepoint, which the kernel hits for every packet it
// frees because of an error or a drop decision, with the reason (5.17+).
// Packets to or from the configured address (and port, for TCP and UDP)
// in the configured network namespace are sent to user space through a
// ring buffer. The tracepoint is global, so without the namespace filter
// drops on a router namespace or a container would look like drops here.

#include "bpf_min.h"

char LICENSE[] SEC("license") = "GPL";

// Only the fields poke reads; CO-RE finds their offsets in kernel BTF.
struct ns_common {
	unsigned int inum;
} __attribute__((preserve_access_index));

struct net {
	struct ns_common ns;
} __attribute__((preserve_access_index));

typedef struct {
	struct net *net;
} possible_net_t;

struct net_device {
	int ifindex;
	possible_net_t nd_net;
} __attribute__((preserve_access_index));

struct sock_common {
	possible_net_t skc_net;
} __attribute__((preserve_access_index));

struct sock {
	struct sock_common __sk_common;
} __attribute__((preserve_access_index));

struct sk_buff {
	unsigned char *head;
	__u16 transport_header;
	__u16 network_header;
	struct net_device *dev;
	struct sock *sk;
} __attribute__((preserve_access_index));

struct config {
	__u8 family; // 4 or 6
	__u8 proto;  // IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP or IPPROTO_ICMPV6
	__u16 port;  // network byte order, 0 to match any port
	__u8 addr[16];
	__u32 netns; // inode of the network namespace, 0 to match any
	__u8 listen; // match any address of either family, port either way
	__u8 pad[3];
};

struct event {
	__u8 family;
	__u8 proto;
	__u8 icmp_type;
	__u8 pad;
	__u32 reason;
	__u64 location;
	__u8 saddr[16];
	__u8 daddr[16];
	__u16 sport; // network byte order
	__u16 dport; // network byte order
	__s32 ifindex;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 16);
} events SEC(".maps");

static __attribute__((always_inline)) int eq(const __u8 *a, const __u8 *b, int n) {
#pragma clang loop unroll(full)
	for (int i = 0; i < 16; i++) {
		if (i < n && a[i] != b[i])
			return 0;
	}
	return 1;
}

SEC("tp_btf/kfree_skb")
int poke_kfree_skb(__u64 *ctx) {
	struct sk_buff *skb = (struct sk_buff *)ctx[0];
	__u64 location = ctx[1];
	__u32 reason = (__u32)ctx[2];

	__u32 zero = 0;
	struct config *cfg = bpf_map_lookup_elem(&config, &zero);
	if (!cfg || cfg->family == 0)
		return 0;

	unsigned char *head = 0;
	__u16 nh = 0, th = 0;
	CORE_READ(head, skb->head);
	CORE_READ(nh, skb->network_header);
	CORE_READ(th, skb->transport_header);
	if (!head)
		return 0;

	__u8 hdr[40] = {};
	if (bpf_probe_read_kernel(hdr, (cfg->family == 4 && !cfg->listen) ? 20 : 40, head + nh) < 0)
		return 0;

	__u8 family = cfg->listen ? (hdr[0] >> 4) : cfg->family;
	struct event ev = {};
	int alen;
	__u32 l4off;
	if (family == 4) {
		if ((hdr[0] >> 4) != 4)
			return 0;
		ev.proto = hdr[9];
		alen = 4;
		__builtin_memcpy(ev.saddr, hdr + 12, 4);
		__builtin_memcpy(ev.daddr, hdr + 16, 4);
		l4off = nh + (hdr[0] & 0x0f) * 4;
	} else {
		if ((hdr[0] >> 4) != 6)
			return 0;
		ev.proto = hdr[6];
		alen = 16;
		__builtin_memcpy(ev.saddr, hdr + 8, 16);
		__builtin_memcpy(ev.daddr, hdr + 24, 16);
		l4off = nh + 40;
	}
	int to = 1, from = 1;
	if (cfg->listen) {
		if (cfg->proto ? ev.proto != cfg->proto : (ev.proto != 1 && ev.proto != 58))
			return 0;
	} else {
		if (ev.proto != cfg->proto)
			return 0;
		to = eq(ev.daddr, cfg->addr, alen);
		from = eq(ev.saddr, cfg->addr, alen);
		if (!to && !from)
			return 0;
	}

	// The transport header offset is set once the stack parsed it; before
	// that it is ~0, so fall back to just after the network header.
	if (th != 0xffff && th > nh)
		l4off = th;
	__u8 l4[4] = {};
	bpf_probe_read_kernel(l4, sizeof(l4), head + l4off);
	if (ev.proto == 6 || ev.proto == 17) {
		__builtin_memcpy(&ev.sport, l4, 2);
		__builtin_memcpy(&ev.dport, l4 + 2, 2);
		if (cfg->port && !((to && ev.dport == cfg->port) || (from && ev.sport == cfg->port)))
			return 0;
	} else {
		ev.icmp_type = l4[0];
	}

	struct net_device *dev = 0;
	CORE_READ(dev, skb->dev);
	struct net *net = 0;
	if (dev)
		CORE_READ(net, dev->nd_net.net);
	if (!net) {
		struct sock *sk = 0;
		CORE_READ(sk, skb->sk);
		if (sk)
			CORE_READ(net, sk->__sk_common.skc_net.net);
	}
	__u32 inum = 0;
	if (net)
		CORE_READ(inum, net->ns.inum);
	// A packet with neither device nor socket can't be placed; keep it.
	if (cfg->netns && inum && inum != cfg->netns)
		return 0;

	ev.ifindex = 0;
	if (dev)
		CORE_READ(ev.ifindex, dev->ifindex);
	ev.family = family;
	ev.reason = reason;
	ev.location = location;

	struct event *out = bpf_ringbuf_reserve(&events, sizeof(ev), 0);
	if (!out)
		return 0;
	__builtin_memcpy(out, &ev, sizeof(ev));
	bpf_ringbuf_submit(out, 0);
	return 0;
}
