// SPDX-License-Identifier: MIT
// Listen-only OSPF TopoViz tc-BPF egress announcement filter.
// Supports both L2 (Ethernet, including up to 2 VLAN/QinQ tags) and L3 (GRE/TUN/IPIP)
// interfaces. Allows non-LSUpdate OSPFv2 packets (Hello/DBD/LSR/LSAck) and drops any
// malformed, fragmented, non-self-originated, non-empty, or multi-LSA LSUpdate.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>

#if defined(__has_include) && __has_include(<bpf/bpf_helpers.h>)
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#else
#ifndef SEC
#define SEC(NAME) __attribute__((section(NAME), used))
#endif
#ifndef __always_inline
#define __always_inline __inline __attribute__((__always_inline__))
#endif
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define bpf_htons(x) (x)
#define bpf_ntohs(x) (x)
#else
#define bpf_htons(x) __builtin_bswap16((__u16)(x))
#define bpf_ntohs(x) __builtin_bswap16((__u16)(x))
#endif
static int (*bpf_skb_pull_data)(struct __sk_buff *skb, __u32 len) =
    (void *)BPF_FUNC_skb_pull_data;
#endif

#ifndef IPPROTO_OSPF
#define IPPROTO_OSPF 89
#endif
#ifndef ETH_P_8021Q
#define ETH_P_8021Q 0x8100
#endif
#ifndef ETH_P_8021AD
#define ETH_P_8021AD 0x88A8
#endif

#define OSPF_VERSION_2 2
#define OSPF_TYPE_HELLO 1
#define OSPF_TYPE_DBD 2
#define OSPF_TYPE_LSR 3
#define OSPF_TYPE_LSUPDATE 4
#define OSPF_TYPE_LSACK 5
#define OSPF_HDR_LEN 24
#define OSPF_LSU_MIN_SELF_EMPTY_LEN 52 /* 24 hdr + 4 count + 20 LSA hdr + 4 Router-LSA body */

struct vlan_hdr {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

static __always_inline __u32 read_be32(const __u8 *p) {
    return ((__u32)p[0] << 24) | ((__u32)p[1] << 16) | ((__u32)p[2] << 8) | (__u32)p[3];
}

static __always_inline __u16 read_be16(const __u8 *p) {
    return ((__u16)p[0] << 8) | (__u16)p[1];
}

static __always_inline int pull_up_to(struct __sk_buff *skb, __u32 wanted) {
    __u32 target = wanted > skb->len ? skb->len : wanted;
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if ((__u8 *)data + target <= (__u8 *)data_end)
        return 0;
    return bpf_skb_pull_data(skb, target);
}

static __always_inline int ospf_filter_ipv4(struct __sk_buff *skb, __u32 ip_off) {
    if (ip_off > 22)
        return TC_ACT_SHOT;

    if (pull_up_to(skb, ip_off + sizeof(struct iphdr)) < 0)
        return TC_ACT_SHOT;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    __u8 *base = (__u8 *)data;
    if (base + ip_off + sizeof(struct iphdr) > (__u8 *)data_end)
        return TC_ACT_SHOT;

    struct iphdr *ip = (struct iphdr *)(base + ip_off);
    if (ip->protocol != IPPROTO_OSPF)
        return TC_ACT_OK;

    /* Known OSPF (IP protocol 89): fail closed on every malformed/fragmented packet. */
    if ((ip->frag_off & bpf_htons(0x3FFF)) != 0)
        return TC_ACT_SHOT;

    __u32 ihl = (__u32)ip->ihl * 4;
    if (ihl < 20 || ihl > 60)
        return TC_ACT_SHOT;

    __u32 ospf_off = ip_off + ihl;
    if (pull_up_to(skb, ospf_off + OSPF_LSU_MIN_SELF_EMPTY_LEN) < 0)
        return TC_ACT_SHOT;

    data = (void *)(long)skb->data;
    data_end = (void *)(long)skb->data_end;
    if ((__u8 *)data + ospf_off + OSPF_HDR_LEN > (__u8 *)data_end)
        return TC_ACT_SHOT;

    __u8 *ospf_hdr = (__u8 *)data + ospf_off;
    if (ospf_hdr[0] != OSPF_VERSION_2)
        return TC_ACT_SHOT;

    __u8 ospf_type = ospf_hdr[1];
    if (ospf_type == OSPF_TYPE_HELLO || ospf_type == OSPF_TYPE_DBD ||
        ospf_type == OSPF_TYPE_LSR || ospf_type == OSPF_TYPE_LSACK) {
        return TC_ACT_OK;
    }
    if (ospf_type != OSPF_TYPE_LSUPDATE)
        return TC_ACT_SHOT;

    if ((__u8 *)data + ospf_off + OSPF_HDR_LEN + 4 > (__u8 *)data_end)
        return TC_ACT_SHOT;

    __u32 num_lsas = read_be32(ospf_hdr + OSPF_HDR_LEN);
    if (num_lsas == 0)
        return TC_ACT_OK;
    if (num_lsas != 1)
        return TC_ACT_SHOT;

    /* Enforce listen-only safety: single self-originated empty Type 1 Router-LSA only. */
    if ((__u8 *)data + ospf_off + OSPF_LSU_MIN_SELF_EMPTY_LEN > (__u8 *)data_end)
        return TC_ACT_SHOT;

    __u8 *lsa_hdr = ospf_hdr + OSPF_HDR_LEN + 4;
    if (lsa_hdr[3] != 1)
        return TC_ACT_SHOT;

    __u32 sender_rid = read_be32(ospf_hdr + 4);
    __u32 ls_id = read_be32(lsa_hdr + 4);
    __u32 adv_router = read_be32(lsa_hdr + 8);
    if (sender_rid != adv_router || ls_id != adv_router)
        return TC_ACT_SHOT;

    __u16 num_links = read_be16(lsa_hdr + 22);
    if (num_links != 0)
        return TC_ACT_SHOT;

    return TC_ACT_OK;
}

SEC("classifier/l3")
int ospf_listen_only_egress_l3(struct __sk_buff *skb) {
    if (skb->protocol != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;
    return ospf_filter_ipv4(skb, 0);
}

SEC("classifier/l2")
int ospf_listen_only_egress_l2(struct __sk_buff *skb) {
    if (pull_up_to(skb, sizeof(struct ethhdr) + 2 * sizeof(struct vlan_hdr)) < 0)
        return TC_ACT_SHOT;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return (skb->protocol == bpf_htons(ETH_P_IP) ||
                skb->protocol == bpf_htons(ETH_P_8021Q) ||
                skb->protocol == bpf_htons(ETH_P_8021AD))
                   ? TC_ACT_SHOT
                   : TC_ACT_OK;
    }

    __be16 proto = eth->h_proto;
    __u32 l3_off = sizeof(struct ethhdr);

    if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
        struct vlan_hdr *vh = (void *)((__u8 *)data + l3_off);
        if ((void *)(vh + 1) > data_end)
            return TC_ACT_SHOT;
        proto = vh->h_vlan_encapsulated_proto;
        l3_off += sizeof(struct vlan_hdr);
    }

    if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
        struct vlan_hdr *vh = (void *)((__u8 *)data + l3_off);
        if ((void *)(vh + 1) > data_end)
            return TC_ACT_SHOT;
        proto = vh->h_vlan_encapsulated_proto;
        l3_off += sizeof(struct vlan_hdr);
    }

    if (proto != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;

    return ospf_filter_ipv4(skb, l3_off);
}

SEC("classifier")
int ospf_listen_only_egress(struct __sk_buff *skb) {
    return ospf_listen_only_egress_l2(skb);
}

char _license[] SEC("license") = "MIT";
