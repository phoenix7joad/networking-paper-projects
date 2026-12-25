// Fault injector: drops a chosen share of TCP data segments on the hook it is attached to.
// It is attached after the stamp program, so the dropped copy has already been timestamped.
// TCP then retransmits the segment, and the retransmitted copy is the first one seen at the
// next hook, so the time lost to the drop shows up in the segment between those two hooks.
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);            /* drop probability in parts per 10,000 */
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} drop_cfg SEC(".maps");

SEC("tc_drop")
int drop_data(struct __sk_buff *skb)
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
    if (bpf_ntohs(ip->tot_len) - ihl - tcp->doff * 4 == 0)
        return TC_ACT_UNSPEC;
    __u32 zero = 0;
    __u32 *p = bpf_map_lookup_elem(&drop_cfg, &zero);
    if (p && bpf_get_prandom_u32() % 10000 < *p)
        return TC_ACT_SHOT;
    return TC_ACT_UNSPEC;
}

char LICENSE[] SEC("license") = "GPL";
