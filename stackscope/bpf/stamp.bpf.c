// Records the time at which each TCP data segment passes a TC hook.
// It returns TC_ACT_UNSPEC so that the packet carries on to the next filter on the same hook
// (the fault injector's drop filter) and is passed normally when there is none.
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct stamp_key {
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u32 seq;
    __u32 point;   /* ifindex * 2 + direction (0 ingress, 1 egress) */
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1 << 20);
    __type(key, struct stamp_key);
    __type(value, __u64);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} stamps SEC(".maps");

static __always_inline int record(struct __sk_buff *skb, __u32 dir)
{
    void *data = (void *)(long)skb->data;
    void *end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_UNSPEC;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > end || ip->protocol != IPPROTO_TCP)
        return TC_ACT_UNSPEC;
    __u32 ihl = ip->ihl * 4;
    struct tcphdr *tcp = (void *)ip + ihl;
    if ((void *)(tcp + 1) > end)
        return TC_ACT_UNSPEC;
    __u32 payload = bpf_ntohs(ip->tot_len) - ihl - tcp->doff * 4;
    if (payload == 0)
        return TC_ACT_UNSPEC;              /* only data segments carry requests and replies */
    struct stamp_key k = {
        .saddr = ip->saddr, .daddr = ip->daddr,
        .sport = bpf_ntohs(tcp->source), .dport = bpf_ntohs(tcp->dest),
        .seq = bpf_ntohl(tcp->seq), .point = skb->ifindex * 2 + dir,
    };
    __u64 now = bpf_ktime_get_ns();
    bpf_map_update_elem(&stamps, &k, &now, BPF_NOEXIST);  /* keep first sighting, ignore retransmits */
    return TC_ACT_UNSPEC;
}

SEC("tc_ingress")
int stamp_ingress(struct __sk_buff *skb) { return record(skb, 0); }

SEC("tc_egress")
int stamp_egress(struct __sk_buff *skb) { return record(skb, 1); }

char LICENSE[] SEC("license") = "GPL";
