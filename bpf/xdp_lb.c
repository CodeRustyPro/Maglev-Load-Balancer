#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define TABLE_SIZE 251
#define VIP 0x0a4d00c8
#define PORT 8080

struct flow_key {
    __u32 src_ip, dst_ip;
    __u16 src_port, dst_port;
};
struct mac_pair { __u8 dst[6], src[6]; };

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct flow_key);
    __type(value, __u32);
} connections SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, TABLE_SIZE);
    __type(key, __u32);
    __type(value, __u32);
} maglev SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16);
    __type(key, __u32);
    __type(value, struct mac_pair);
} backends SEC(".maps");

#define MAX_BACKENDS 3
enum { POLICY_MAGLEV = 0, POLICY_LEAST = 1, POLICY_TWO = 2, POLICY_OVERFLOW = 3 };

struct load {
    __u64 measured_ns;
    __u32 work;
    __u32 waiting;
    __u32 workers;
    __u32 overloaded;
};
struct routing_config {
    __u64 ttl_ns;
    __u32 policy;
    __u32 eligible;
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_BACKENDS + 1);
    __type(key, __u32);
    __type(value, struct load);
} loads SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct routing_config);
} routing SEC(".maps");

enum { STAT_NEW = 0,  STAT_OVERRIDE = 4,
       STAT_STALE = 5, STAT_MAX = 8 };
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

static __always_inline void count(__u32 index)
{
    __u64 *c = bpf_map_lookup_elem(&stats, &index);
    if (c)
        __sync_fetch_and_add(c, 1);
}

static __always_inline __u32 eligible_count(__u32 mask)
{
    __u32 n = 0;
    for (__u32 id = 1; id <= MAX_BACKENDS; id++)
        n += (mask >> id) & 1;
    return n;
}

static __always_inline __u32 nth_eligible(__u32 mask, __u32 k)
{
    for (__u32 id = 1; id <= MAX_BACKENDS; id++) {
        if (!(mask & (1U << id)))
            continue;
        if (k == 0)
            return id;
        k--;
    }
    return 0;
}

static __always_inline struct load *load_of(__u32 id)
{
    __u32 key = id;
    return bpf_map_lookup_elem(&loads, &key);
}

static __always_inline __u32 work_of(__u32 id)
{
    struct load *l = load_of(id);
    return l ? l->work : 0xffffffff;
}

static __always_inline __u32 select_backend(__u32 preferred)
{
    __u32 zero = 0;
    struct routing_config *cfg = bpf_map_lookup_elem(&routing, &zero);
    if (!cfg || cfg->policy == POLICY_MAGLEV)
        return preferred;

    __u32 mask = cfg->eligible;
    __u32 n = eligible_count(mask);
    if (n == 0 || preferred > MAX_BACKENDS)
        return preferred;

    __u64 now = bpf_ktime_get_ns();
    for (__u32 id = 1; id <= MAX_BACKENDS; id++) {
        if (!(mask & (1U << id)))
            continue;
        struct load *l = load_of(id);
        if (!l || !l->workers || l->measured_ns > now ||
            now - l->measured_ns > cfg->ttl_ns) {
            count(STAT_STALE);
            return preferred;
        }
    }

    if (cfg->policy == POLICY_TWO) {

        if (n < 2)
            return nth_eligible(mask, 0);
        __u32 a = bpf_get_prandom_u32() % n;
        __u32 b = (a + 1 + bpf_get_prandom_u32() % (n - 1)) % n;
        __u32 first = nth_eligible(mask, a), second = nth_eligible(mask, b);
        if (!first || !second)
            return preferred;
        return work_of(second) < work_of(first) ? second : first;
    }

    struct load *pref = load_of(preferred);
    int pref_ok = pref && (mask & (1U << preferred));

    int overflow = cfg->policy == POLICY_OVERFLOW;

    if (overflow && pref_ok && !pref->overloaded)
        return preferred;

    __u32 best = 0, best_work = 0xffffffff;
    if (!overflow && pref_ok) {
        best = preferred;
        best_work = pref->work;
    }
    for (__u32 id = 1; id <= MAX_BACKENDS; id++) {
        if (!(mask & (1U << id)))
            continue;
        struct load *l = load_of(id);
        if (!l)
            continue;
        if (overflow && (id == preferred || l->overloaded))
            continue;
        if (l->work < best_work) {
            best = id;
            best_work = l->work;
        }
    }

    return best ? best : preferred;
}

SEC("xdp")
int load_balance(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end)
        return XDP_DROP;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > end || ip->version != 4 || ip->ihl < 5)
        return XDP_DROP;
    if (ip->daddr != bpf_htonl(VIP) || ip->protocol != IPPROTO_TCP)
        return XDP_PASS;

    if (ip->frag_off & bpf_htons(0x3fff))
        return XDP_DROP;
    __u32 ihl = ip->ihl * 4;
    __u32 total = bpf_ntohs(ip->tot_len);
    if (total < ihl + sizeof(struct tcphdr) || total > (__u64)(end - (void *)ip))
        return XDP_DROP;
    struct tcphdr *tcp = (void *)ip + ihl;
    if ((void *)(tcp + 1) > end)
        return XDP_DROP;
    if (tcp->dest != bpf_htons(PORT))
        return XDP_PASS;
    if (tcp->doff < 5 || total < ihl + tcp->doff * 4 ||
        (void *)tcp + tcp->doff * 4 > end)
        return XDP_DROP;

    struct flow_key key = { ip->saddr, ip->daddr, tcp->source, tcp->dest };
    __u32 backend;
    __u32 *saved = bpf_map_lookup_elem(&connections, &key);
    if (saved) {
        backend = *saved;
    } else {
        if (!tcp->syn || tcp->ack || tcp->rst || tcp->fin)
            return XDP_DROP;
        __u32 hash = bpf_ntohl(ip->saddr) ^ bpf_ntohl(ip->daddr);
        hash ^= ((__u32)bpf_ntohs(tcp->source) << 16) | bpf_ntohs(tcp->dest);
        hash ^= hash >> 16;
        hash *= 0x7feb352dU;
        hash ^= hash >> 15;
        hash *= 0x846ca68bU;
        hash ^= hash >> 16;
        __u32 slot = hash % TABLE_SIZE;
        __u32 *choice = bpf_map_lookup_elem(&maglev, &slot);
        if (!choice || !*choice)
            return XDP_DROP;
        __u32 preferred = *choice;
        backend = select_backend(preferred);
        if (!bpf_map_lookup_elem(&backends, &backend))
            return XDP_DROP;
        long result = bpf_map_update_elem(&connections, &key, &backend, BPF_NOEXIST);
        if (!result) {

            count(STAT_NEW);
            if (backend <= MAX_BACKENDS)
                count(backend);
            if (backend != preferred)
                count(STAT_OVERRIDE);
        }
        if (result) {

            saved = bpf_map_lookup_elem(&connections, &key);
            if (!saved)
                return XDP_DROP;
            backend = *saved;
        }
    }
    struct mac_pair *mac = bpf_map_lookup_elem(&backends, &backend);
    if (!mac)
        return XDP_DROP;
    __builtin_memcpy(eth->h_dest, mac->dst, ETH_ALEN);
    __builtin_memcpy(eth->h_source, mac->src, ETH_ALEN);
    return XDP_TX;
}
char program_license[] SEC("license") = "GPL";
