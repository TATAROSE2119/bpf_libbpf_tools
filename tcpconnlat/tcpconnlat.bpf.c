/*  tcpconnlat 追踪TCP连接建立的延迟
*   测量从发起connent()调用到收到SYN-ACK的时间
*   也就是TCP状态机从SYN_SENT到ESTABLISHED的时间
*/ */


#include <vmlinux.h>
#include "tcpconnlat.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define AF_INET 2
#define AF_INET6 10

const volatile __u64 targ_min_us=0;
const volatile pid_t targ_tpid=0;

struct piddata {
    u64 ts;
    char comm[TASK_COMM_LEN];
    u32 tgid;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct sock *);
    __type(value, struct piddata);
    __uint(max_entries, 4096);
} start SEC(".maps");   // key: sock *, value: piddata

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} events SEC(".maps");// key: cpu, value: perf event fd

static int trace_connect(struct sock *sk){
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    struct piddata piddata = {};    // initialize piddata to zero
    if (targ_tpid && targ_tpid != tgid) {
        return 0;
    bpd_get_current_comm(&piddata.comm, sizeof(piddata.comm));
    piddata.ts = bpf_ktime_get_ns();
    piddata.tgid = tgid;
    bpf_map_update_elem(&start, &sk, &piddata, BPF_ANY);
    return 0;
}

// 追踪TCP状态机的变化，过滤出从SYN_SENT到ESTABLISHED的过程
static int trace_tcp_rcv_state_process(void *ctx,struct sock *sk){
    struct piddata *piddatap;
    u64 ts;
    struct event event = {};
    u64 delta;// 1. filter by tpid

    if(BPF_CORE_READ(sk, __sk_common.skc_family)!=TCP_SYN_SENT){
        return 0;
    }
    piddatap = bpf_map_lookup_elem(&start, &sk);
    if(!piddatap){
        return 0;
    }

    ts=bpf_ktime_get_ns();
    delta=(u64)(ts-piddatap->ts);
    if(delta<0){
        goto cleanup;
    }
    event.delta_us=delta/1000U;
    if(event.delta_us<targ_min_us && targ_min_us){
        goto cleanup;
    }

    __builtin_memcpy(&event.comm, piddatap->comm, sizeof(event.comm));// 2. copy comm from piddata to event

cleanup:
    bpf_map_delete_elem(&start, &sk);
    return 0;
}