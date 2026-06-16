# tcpconnlat 程序：需求说明书 & 实现指南

## 目录

- [一、程序概览](#一程序概览)
- [二、功能需求](#二功能需求)
- [三、架构设计](#三架构设计)
- [四、分步实现指南](#四分步实现指南)
  - [第 1 步：共享头文件 `tcpconnlat.h`](#第-1-步共享头文件-tcpconnlath)
  - [第 2 步：BPF 内核态 `tcpconnlat.bpf.c`](#第-2-步bpf-内核态-tcpconnlatbpfc)
  - [第 3 步：用户态程序 `tcpconnlat.c`](#第-3-步用户态程序-tcpconnlatc)
  - [第 4 步：Makefile](#第-4-步makefile)
- [五、关键函数详解](#五关键函数详解)
- [六、常见问题 FAQ](#六常见问题-faq)
- [七、检查清单](#七检查清单)

---

## 一、程序概览

**tcpconnlat** 追踪 TCP 主动连接的**建连延迟（Connection Latency）**。测量从发起 `connect()` 系统调用到收到 SYN-ACK（TCP 状态机从 `SYN_SENT` 切换走）之间的时间。

### 输出示例

```
PID   COMM         IP SADDR            DADDR            DPORT LAT(ms)
10890 wget         4  10.0.2.15        93.184.216.34    80    12.34
10890 curl         6  ::1              ::1              8080  0.15
10901 ssh          4  192.168.1.5      10.0.0.1         22    45.67
```

### 学什么

| 知识 | 说明 |
|------|------|
| **kprobe vs fentry** | 两种内核函数追踪方式，及如何运行时自动选择 |
| **`struct sock *` 作为 Map Key** | 用内核 socket 指针做 map key 的配对技巧 |
| **BPF Perf Event Array** | `bpf_perf_event_output` / `perf_buffer__new` / `perf_buffer__poll` |
| **CO-RE 深入** | `BPF_CORE_READ` vs `BPF_CORE_READ_INTO` 的区别 |
| **IPv4/IPv6 统一处理** | union 存放 IP 地址，`inet_ntop` 格式化 |
| **网络字节序** | `ntohs` 转换，`skc_num` vs `skc_dport` 的字节序差异 |
| **BTF fentry 探测** | 运行时检测内核是否支持 fentry，回退到 kprobe |
| **`bpf_program__set_autoload`** | 动态启用/禁用某个 BPF 程序 |

---

## 二、功能需求

| 编号 | 需求 | 详细说明 |
|:---:|------|------|
| **R1** | 追踪 TCP 连接发起 | 挂载 `tcp_v4_connect` / `tcp_v6_connect`，记录 connect 的时间戳和进程信息 |
| **R2** | 追踪 TCP 状态变更 | 挂载 `tcp_rcv_state_process`，在 `SYN_SENT → 下一状态` 时计算延迟 |
| **R3** | 输出连接信息 | PID、进程名、IP 版本、源 IP、目的 IP、目的端口、延迟(ms) |
| **R4** | IPv4/IPv6 双栈 | 分别挂载 v4 和 v6 的 connect，统一在状态变更时处理 |
| **R5** | 最小时延过滤 | 位置参数 `tcpconnlat 1` 表示只显示 ≥1ms 的连接 |
| **R6** | PID 过滤 | 支持 `-p PID` 只追踪指定进程 |
| **R7** | 可选时间戳 | `-t` 显示相对时间戳 |
| **R8** | 可选本地端口 | `-L` 同时显示本地端口 |
| **R9** | 自动 fentry 回退 | 优先使用 fentry（更低开销），不可用时自动回退到 kprobe |
| **R10** | 优雅退出 | SIGINT/SIGTERM 时正确清理 |

---

## 三、架构设计

### 整体架构图

```
用户态                               内核态
  │                                    │
  │  connect(fd, {AF_INET, 1.2.3.4, 80})
  │  ──────────────────────────────────►│ tcp_v4_connect(sk)
  │                                    │   ├── 填充 piddata{comm, ts, tgid}
  │                                    │   └── start[sk] = piddata  ← HASH map
  │                                    │
  │                                    │ 发送 SYN ─────────► 服务端
  │                                    │
  │                                    │ 收到 SYN-ACK ◄────── 服务端
  │                                    │ tcp_rcv_state_process(sk)
  │                                    │   ├── sk->state == SYN_SENT? 是!
  │                                    │   ├── piddata = start[sk]  查 HASH map
  │                                    │   ├── delta = now - piddata.ts
  │                                    │   ├── 读取 sk 中的 IP 地址和端口 (CO-RE)
  │                                    │   ├── perf_event_output() ───┐
  │                                    │   └── delete start[sk]      │
  │                                    │                              │
  │  perf_buffer__poll() ◄─────────────┘                              │
  │    │                                                              │
  │    └── handle_event()                                             │
  │          ├── inet_ntop() 格式化 IP                                │
  │          ├── ntohs() 转换端口字节序                                │
  │          └── printf("10890 wget 4 10.0.2.15 93.184.216.34 80 12.34ms")
```

### 为什么用 `struct sock *` 做 Map Key？

这是本程序最关键的设计。内核中每个 socket 对应一个唯一的 `struct sock` 对象。`tcp_v4_connect(sk)` 和 `tcp_rcv_state_process(sk)` 操作的**是同一个 `sk`**：

```
connect(fd, ...)
    → 内核分配 struct sock *sk
    → tcp_v4_connect(sk)           ← 这个 sk
    → [三次握手...]
    → tcp_rcv_state_process(sk)    ← 还是这个 sk!
```

所以用 `sk` 指针做 map key，天然保证了 enter/exit 的正确配对。即使同一个进程同时发起多个连接（多个 fd），每个连接的 `sk` 也不同，不会混淆。

### 数据流

```
时间线 ───────────────────────────────────────────────────►

连接 #1:
  wget ──connect("google.com:80")──► tcp_v4_connect(sk1)
  start[sk1] = {comm="wget", ts=t1, tgid=10890}

  ...三次握手... (12ms)

  ◄──SYN-ACK── tcp_rcv_state_process(sk1)
  sk1 状态: SYN_SENT → ESTABLISHED
  delta = t2 - t1 = 12ms
  → perf_event_output({wget, 10.0.2.15, 93.184.216.34, 80, 12.34ms})
  → delete start[sk1]

连接 #2 (同一个 wget, 不同连接):
  wget ──connect("github.com:443")──► tcp_v4_connect(sk2)
  start[sk2] = {comm="wget", ts=t3, tgid=10890}
  // sk2 ≠ sk1, 不会覆盖
```

---

## 四、分步实现指南

### 第 1 步：共享头文件 `tcpconnlat.h`

```c
#ifndef __TCPCONNLAT_H
#define __TCPCONNLAT_H

// 注意：这个头文件在 BPF 侧(vmlinux.h)和用户态侧(<stdint.h>)都会被包含
// 所以只能用 typedef（不能用 #include <stdint.h> 因为 vmlinux.h 已定义这些类型）
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define TASK_COMM_LEN 16

struct event {
    // IP 地址：用 union 同时支持 IPv4 和 IPv6
    // IPv4: saddr_v4 = 32 位整数
    // IPv6: saddr_v6 = 16 字节数组
    union {
        __u32 saddr_v4;
        __u8  saddr_v6[16];
    };
    union {
        __u32 daddr_v4;
        __u8  daddr_v6[16];
    };
    char comm[TASK_COMM_LEN];   // 进程名（最多 16 字节）
    __u64 delta_us;             // 建连延迟（微秒）
    __u64 ts_us;                // 事件时间戳（微秒，自系统启动）
    __u32 tgid;                 // PID
    int af;                     // 地址族：AF_INET=2, AF_INET6=10
    __u16 lport;                // 本地端口
    __u16 dport;                // 目的端口（网络字节序! 需要用 ntohs）
};

#endif /* __TCPCONNLAT_H_ */
```

**设计要点**：
- `union` 让同一个字段在不同 af 下有不同的解释方式
- `dport` 是**网络字节序**（大端），打印时要用 `ntohs()` 转换
- `lport` 来自 `skc_num`，已经是**主机字节序**

---

### 第 2 步：BPF 内核态 `tcpconnlat.bpf.c`

#### 2.1 头文件和常量

```c
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "tcpconnlat.h"

#define AF_INET    2    // IPv4 地址族常量
#define AF_INET6   10   // IPv6 地址族常量
```

#### 2.2 rodata 参数

```c
// 用户态可配置参数（rodata 机制）
const volatile __u64 targ_min_us = 0;    // 最小时延过滤（微秒）
const volatile pid_t targ_tgid = 0;      // 目标 PID（0=不过滤）
```

#### 2.3 BPF Maps

```c
// Map 1: 记录 connect 发起时的进程信息和时间戳
// Key: struct sock * （socket 内核对象指针，唯一标识一个连接）
// Value: struct piddata
//
// 为什么用 HASH？ socket 指针的值不可预测，不能直接用做 ARRAY 索引
struct piddata {
    char comm[TASK_COMM_LEN];  // 进程名
    u64 ts;                    // connect 发起时的时间戳（纳秒）
    u32 tgid;                  // PID
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);    // 最多追踪 4096 个并发连接
    __type(key, struct sock *);   // Key = socket 指针
    __type(value, struct piddata);
} start SEC(".maps");

// Map 2: Perf Event Array，用于向用户态推送事件
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} events SEC(".maps");
```

#### 2.4 `trace_connect` — TCP 连接发起入口

```c
// 被 tcp_v4_connect / tcp_v6_connect 的 kprobe/fentry 调用
static int trace_connect(struct sock *sk)
{
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    struct piddata piddata = {};

    // PID 过滤：如果指定了 targ_tgid 且不匹配，跳过
    if (targ_tgid && targ_tgid != tgid)
        return 0;

    // 保存进程名、时间戳、PID
    bpf_get_current_comm(&piddata.comm, sizeof(piddata.comm));
    piddata.ts = bpf_ktime_get_ns();
    piddata.tgid = tgid;

    // 用 sk 指针做 key 存入 map
    // 注意：&sk 是传递 sk 指针变量的地址
    // 4 个参数：map指针、key指针、value指针、flags
    bpf_map_update_elem(&start, &sk, &piddata, 0);
    return 0;
}
```

> **注意 `&sk` vs `sk`**：
> ```c
> bpf_map_update_elem(&start, &sk, &piddata, 0);
> //                          ^^^
> // 这里的 &sk 是取参数 sk 变量的地址（即 sock 指针的指针）
> // map 内部会使用 sk 这个指针的"值"作为 key
> ```

#### 2.5 `handle_tcp_rcv_state_process` — TCP 状态变更出口

```c
static int handle_tcp_rcv_state_process(void *ctx, struct sock *sk)
{
    struct piddata *piddatap;
    struct event event = {};
    s64 delta;
    u64 ts;

    /* ── 第 1 步：只处理从 SYN_SENT 状态切换的连接 ── */
    // 如果不是 SYN_SENT，说明不是主动 connect 引发的状态变更
    // 可能是被动连接（listen）或其他 TCP 状态迁移
    if (BPF_CORE_READ(sk, __sk_common.skc_state) != TCP_SYN_SENT)
        return 0;

    /* ── 第 2 步：查找 connect 时记录的 piddata ── */
    piddatap = bpf_map_lookup_elem(&start, &sk);
    if (!piddatap)
        return 0;  // 没记录（可能没启用追踪时就连了）

    /* ── 第 3 步：计算延迟 ── */
    ts = bpf_ktime_get_ns();
    delta = (s64)(ts - piddatap->ts);   // 有符号减法，防止时间倒流
    if (delta < 0)
        goto cleanup;  // 时间倒流（极小概率），丢弃

    event.delta_us = delta / 1000U;     // 纳秒转微秒
    if (targ_min_us && event.delta_us < targ_min_us)
        goto cleanup;  // 时延过滤：太快的连接不报告

    /* ── 第 4 步：填充 event ── */
    __builtin_memcpy(&event.comm, piddatap->comm, sizeof(event.comm));
    event.ts_us = ts / 1000;            // 时间戳（微秒）
    event.tgid = piddatap->tgid;

    // 读取网络信息：全部通过 BPF_CORE_READ 安全访问
    event.lport = BPF_CORE_READ(sk, __sk_common.skc_num);      // 本地端口（主机序）
    event.dport = BPF_CORE_READ(sk, __sk_common.skc_dport);    // 目的端口（网络序）
    event.af = BPF_CORE_READ(sk, __sk_common.skc_family);      // AF_INET 或 AF_INET6

    if (event.af == AF_INET) {
        // IPv4: 地址都是 32 位整数
        event.saddr_v4 = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        event.daddr_v4 = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    } else {
        // IPv6: 地址是 16 字节，需要用 BPF_CORE_READ_INTO 批量读取
        // 注意：这里用 skc_v6_rcv_saddr.in6_u.u6_addr32 逐个 u32 字段读取
        // 因为 CO-RE 不能直接复制整个 struct in6_addr
        BPF_CORE_READ_INTO(&event.saddr_v6, sk,
                           __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
        BPF_CORE_READ_INTO(&event.daddr_v6, sk,
                           __sk_common.skc_v6_daddr.in6_u.u6_addr32);
    }

    /* ── 第 5 步：推送事件到用户态 ── */
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));
    // 参数1：ctx（tracepoint/fentry 的 ctx）
    // 参数2：perf event map
    // 参数3：BPF_F_CURRENT_CPU 表示发到当前 CPU 的 buffer
    // 参数4：数据指针
    // 参数5：数据大小

cleanup:
    bpf_map_delete_elem(&start, &sk);  // 清理 map（避免内存泄漏）
    return 0;
}
```

#### 2.6 挂载点：kprobe 版本

```c
// kprobe：挂载到内核函数入口点
// BPF_KPROBE 宏自动从 CPU 寄存器中提取参数（如 struct sock *sk）
// 注意：函数名就是挂载的函数名！

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(tcp_v4_connect, struct sock *sk)
{
    return trace_connect(sk);
}

SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(tcp_v6_connect, struct sock *sk)
{
    return trace_connect(sk);
}

SEC("kprobe/tcp_rcv_state_process")
int BPF_KPROBE(tcp_rcv_state_process, struct sock *sk)
{
    return handle_tcp_rcv_state_process(ctx, sk);
}
```

> **`BPF_KPROBE` 宏做了什么？**
> ```c
> // BPF_KPROBE(tcp_v4_connect, struct sock *sk) 展开为：
> SEC("kprobe/tcp_v4_connect")
> int tcp_v4_connect(struct pt_regs *ctx) {
>     struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
>     // 从 CPU 寄存器中读取第一个参数
>     ...
> }
> ```

#### 2.7 挂载点：fentry 版本

```c
// fentry：利用 BTF 直接访问内核函数参数（更高性能）
// BPF_PROG 宏声明了函数签名，内核直接按签名传递参数
// 注意：函数名是自定义的（不一定要和内核函数同名）

SEC("fentry/tcp_v4_connect")
int BPF_PROG(fentry_tcp_v4_connect, struct sock *sk)
{
    return trace_connect(sk);
}

SEC("fentry/tcp_v6_connect")
int BPF_PROG(fentry_tcp_v6_connect, struct sock *sk)
{
    return trace_connect(sk);
}

SEC("fentry/tcp_rcv_state_process")
int BPF_PROG(fentry_tcp_rcv_state_process, struct sock *sk)
{
    return handle_tcp_rcv_state_process(ctx, sk);
}
```

> **kprobe vs fentry 对比**：
>
> | | kprobe | fentry |
> |------|:---:|:---:|
> | 原理 | int3 断点，修改内核代码 | trampoline，不修改内核代码 |
> | 开销 | ~100ns | ~10ns |
> | 参数获取 | 解析 `pt_regs`（CPU 寄存器） | BTF 直接传参 |
> | 内核版本 | 很早就有 | 5.5+ |
> | 稳定性 | 高（稳定 API） | 依赖内核内部函数签名 |
> | 可用场景 | 任何内核函数 | 仅 BTF 中有符号的函数 |

#### 2.8 License

```c
char LICENSE[] SEC("license") = "GPL";
```

---

### 第 3 步：用户态程序 `tcpconnlat.c`

#### 3.1 命令行参数

```c
static struct env {
    __u64 min_us;      // 位置参数：最小时延（微秒）
    pid_t pid;         // -p：过滤 PID
    bool timestamp;    // -t：显示时间戳
    bool lport;        // -L：显示本地端口
    bool verbose;      // -v：详细输出
} env;

// 用法示例：
// tcpconnlat          → 追踪所有连接
// tcpconnlat 1        → 只显示 ≥1000us 的连接
// tcpconnlat -p 185   → 只追踪 PID 185
// tcpconnlat -t -L    → 带时间戳和本地端口
```

#### 3.2 fentry 探测逻辑

这是本程序用户态最复杂的部分。运行时检测内核是否支持 fentry：

```c
static bool fentry_can_attach(const char *name, const char *mod)
{
    struct btf *btf, *vmlinux_btf;
    int id;

    // 1. 加载内核 BTF 信息
    vmlinux_btf = btf__load_vmlinux_btf();
    if (libbpf_get_error(vmlinux_btf))
        return false;

    btf = vmlinux_btf;

    // 2. 在内核 BTF 中查找函数 "tcp_v4_connect" 的 ID
    //    BTF_KIND_FUNC 表示查找函数类型
    id = btf__find_by_name_kind(btf, name, BTF_KIND_FUNC);

    // 3. 用找到的 BTF ID 尝试 attach fentry
    //    fentry_try_attach() 加载一个最小的 fentry 程序并尝试挂载
    bool ok = id > 0 && fentry_try_attach(id);

    btf__free(vmlinux_btf);
    return ok;
}

static bool fentry_try_attach(int id)
{
    // 构造一个最小的 BPF 程序：return 0
    struct bpf_insn insns[] = {
        BPF_MOV64_IMM(BPF_REG_0, 0),
        BPF_EXIT_INSN(),
    };

    // 以 BPF_TRACE_FENTRY 类型加载
    LIBBPF_OPTS(bpf_prog_load_opts, opts,
        .expected_attach_type = BPF_TRACE_FENTRY,
        .attach_btf_id = id);

    int prog_fd = bpf_prog_load(BPF_PROG_TYPE_TRACING, "test", "GPL",
                                 insns, 2, &opts);
    if (prog_fd < 0)
        return false;

    // 尝试 attach（不挂载到具体 tracepoint，只验证是否支持）
    int link_fd = bpf_raw_tracepoint_open(NULL, prog_fd);
    if (link_fd >= 0)
        close(link_fd);

    close(prog_fd);
    return link_fd >= 0;
}
```

#### 3.3 main() — 双模式自选

```c
int main(int argc, char** argv)
{
    struct perf_buffer* pb = NULL;
    struct tcpconnlat_bpf* obj;
    int err;

    /* ── 步骤 1-2：解析参数、设置日志 ── */
    err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);  // 启用严格模式
    libbpf_set_print(libbpf_print_fn);

    /* ── 步骤 3：Skeleton 打开 ── */
    obj = tcpconnlat_bpf__open();

    /* ── 步骤 4：设置 rodata 参数 ── */
    obj->rodata->targ_min_us = env.min_us;
    obj->rodata->targ_tgid = env.pid;

    /* ── 步骤 5：fentry 探测 & 选择挂载方式 ── */
    if (fentry_can_attach("tcp_v4_connect", NULL)) {
        // 内核支持 fentry → 启用 fentry 版本
        bpf_program__set_attach_target(obj->progs.fentry_tcp_v4_connect, 0,
                                       "tcp_v4_connect");
        bpf_program__set_attach_target(obj->progs.fentry_tcp_v6_connect, 0,
                                       "tcp_v6_connect");
        bpf_program__set_attach_target(obj->progs.fentry_tcp_rcv_state_process,
                                       0, "tcp_rcv_state_process");
        // 禁用 kprobe 版本
        bpf_program__set_autoload(obj->progs.tcp_v4_connect, false);
        bpf_program__set_autoload(obj->progs.tcp_v6_connect, false);
        bpf_program__set_autoload(obj->progs.tcp_rcv_state_process, false);
    } else {
        // 不支持 fentry → 用 kprobe 版本
        bpf_program__set_autoload(obj->progs.fentry_tcp_v4_connect, false);
        bpf_program__set_autoload(obj->progs.fentry_tcp_v6_connect, false);
        bpf_program__set_autoload(obj->progs.fentry_tcp_rcv_state_process, false);
    }

    /* ── 步骤 6-7：load + attach ── */
    err = tcpconnlat_bpf__load(obj);
    err = tcpconnlat_bpf__attach(obj);

    /* ── 步骤 8：创建 Perf Buffer ── */
    // 参数：map_fd, page_count(每 CPU), event_cb, lost_events_cb
    pb = perf_buffer__new(bpf_map__fd(obj->maps.events),
                          16,  // PERF_BUFFER_PAGES（每 CPU 16 页 = 64KB）
                          handle_event, handle_lost_events, NULL, NULL);

    /* ── 步骤 9：打印表头 & 事件循环 ── */
    if (env.timestamp)
        printf("%-9s ", "TIME(s)");
    if (env.lport)
        printf("%-6s %-12s %-2s %-16s %-6s %-16s %-5s %s\n",
               "PID", "COMM", "IP", "SADDR", "LPORT", "DADDR", "DPORT", "LAT(ms)");
    else
        printf("%-6s %-12s %-2s %-16s %-16s %-5s %s\n",
               "PID", "COMM", "IP", "SADDR", "DADDR", "DPORT", "LAT(ms)");

    signal(SIGINT, sig_int);
    while (!exiting) {
        // poll 与 ring_buffer__poll 类似，超时 100ms
        err = perf_buffer__poll(pb, 100);
        ...
    }

    /* ── 步骤 10：清理 ── */
    perf_buffer__free(pb);
    tcpconnlat_bpf__destroy(obj);
}
```

#### 3.4 handle_event 回调

```c
void handle_event(void* ctx, int cpu, void* data, __u32 data_sz)
{
    const struct event* e = data;
    char src[INET6_ADDRSTRLEN];  // IPv6 地址字符串最大长度
    char dst[INET6_ADDRSTRLEN];
    union {
        struct in_addr x4;       // IPv4: 4 字节
        struct in6_addr x6;      // IPv6: 16 字节
    } s, d;

    // 根据 af 来判断 IPv4 还是 IPv6
    if (e->af == AF_INET) {
        s.x4.s_addr = e->saddr_v4;
        d.x4.s_addr = e->daddr_v4;
    } else if (e->af == AF_INET6) {
        memcpy(&s.x6.s6_addr, e->saddr_v6, sizeof(s.x6.s6_addr));
        memcpy(&d.x6.s6_addr, e->daddr_v6, sizeof(d.x6.s6_addr));
    } else {
        return;  // 异常事件
    }

    // inet_ntop: 将二进制 IP 转为可读字符串 "10.0.2.15" 或 "::1"
    // ntohs: 将网络字节序（大端）端口转为主机字节序
    printf("%-6d %-12s %-2d %-16s %-16s %-5d %.2f\n",
           e->tgid, e->comm,
           e->af == AF_INET ? 4 : 6,
           inet_ntop(e->af, &s, src, sizeof(src)),
           inet_ntop(e->af, &d, dst, sizeof(dst)),
           ntohs(e->dport),             // 网络序 → 主机序
           e->delta_us / 1000.0);       // 微秒 → 毫秒
}
```

#### 3.5 handle_lost_events 回调

```c
// Perf Buffer 满了导致丢事件时触发
void handle_lost_events(void* ctx, int cpu, __u64 lost_cnt)
{
    fprintf(stderr, "lost %llu events on CPU #%d\n", lost_cnt, cpu);
}
```

---

### 第 4 步：Makefile

与 bootstrap 类似的 Makefile，只需改 `APPS` 变量：

```makefile
APPS = tcpconnlat
```

**注意**：这个 Makefile 的 `LIBBPF_SRC` 使用的是相对路径 `$(abspath ../third_party/libbpf/src)`，确保 `src/third_party/libbpf/` 目录存在（git submodule）。

---

## 五、关键函数详解

### 5.1 `BPF_CORE_READ` vs `BPF_CORE_READ_INTO`

```c
// BPF_CORE_READ: 读取单个字段，返回字段的值
u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);

// BPF_CORE_READ_INTO: 批量读取多个字节到目标缓冲区
BPF_CORE_READ_INTO(&event.saddr_v6, sk,
                   __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
```

**为什么 IPv6 地址要用 `_INTO`？** IPv6 地址是 16 字节（128 位），而 `BPF_CORE_READ` 每次最多读取 8 字节（64 位寄存器限制）。`BPF_CORE_READ_INTO` 可以分多次读取并拼接，最终填充 16 字节的目标。

### 5.2 `bpf_perf_event_output`

```c
long bpf_perf_event_output(void *ctx, struct bpf_map *map, u64 flags,
                           void *data, u64 size);
```

| 参数 | 说明 |
|------|------|
| `ctx` | tracepoint/kprobe/fentry 传入的 ctx（必须是原始 ctx） |
| `map` | `BPF_MAP_TYPE_PERF_EVENT_ARRAY` 类型的 map |
| `flags` | `BPF_F_CURRENT_CPU`（发到当前 CPU 的 buffer）|
| | `BPF_F_CTXLEN_MASK`（发到特定 CPU 的 buffer） |
| `data` | 要发送的数据指针 |
| `size` | 数据大小 |

**与 `bpf_ringbuf_output` 对比**：

| | `perf_event_output` | `bpf_ringbuf_output` |
|------|:---:|:---:|
| API 风格 | 一次调用完成 | 两阶段（reserve + submit） |
| 内存布局 | 每 CPU 独立 ring | 多 CPU 共享 ring |
| 内核版本 | 4.x+ | 5.8+ |
| 是否需要 ctx | 是 | 否 |

### 5.3 `perf_buffer__new` vs `ring_buffer__new`

```c
// Perf Buffer
struct perf_buffer *perf_buffer__new(int map_fd, size_t page_cnt,
                                     perf_buffer_sample_fn sample_cb,
                                     perf_buffer_lost_fn lost_cb,
                                     void *ctx, const struct perf_buffer_opts *opts);

// Ring Buffer
struct ring_buffer *ring_buffer__new(int map_fd,
                                     ring_buffer_sample_fn sample_cb,
                                     void *ctx, const struct ring_buffer_opts *opts);
```

**关键差异**：
- Perf Buffer 有 `lost_cb`（丢事件回调），Ring Buffer 没有（内存效率高，不容易丢）
- Perf Buffer 需要指定 `page_cnt`（每 CPU 的页数），Ring Buffer 按 map 大小自动管理
- Ring Buffer 的回调签名有 `data_sz` 参数（`size_t`），Perf Buffer 是 `__u32`

### 5.4 `bpf_program__set_autoload`

```c
int bpf_program__set_autoload(struct bpf_program *prog, bool autoload);
```

控制 skeleton `__load()` 时是否加载某个 BPF 程序。

**使用场景**：在 tcpconnlat 中，BPF ELF 里同时包含 kprobe 和 fentry 两套程序。运行时根据内核能力，只加载其中一套：

```c
// fentry 可用 → 禁用 kprobe
bpf_program__set_autoload(obj->progs.tcp_v4_connect, false);

// fentry 不可用 → 禁用 fentry
bpf_program__set_autoload(obj->progs.fentry_tcp_v4_connect, false);
```

### 5.5 `bpf_program__set_attach_target`

```c
int bpf_program__set_attach_target(struct bpf_program *prog,
                                   int attach_prog_fd,
                                   const char *attach_func_name);
```

对 fentry 程序，指定要挂载的内核函数名：

```c
// 将 fentry_tcp_v4_connect 挂载到内核的 tcp_v4_connect 函数
bpf_program__set_attach_target(obj->progs.fentry_tcp_v4_connect,
                               0, "tcp_v4_connect");
```

### 5.6 `inet_ntop` / `ntohs`

```c
// 将二进制 IP 地址转为字符串
const char *inet_ntop(int af, const void *src, char *dst, socklen_t size);
// af=AF_INET:  src=struct in_addr*,  dst="10.0.2.15"
// af=AF_INET6: src=struct in6_addr*, dst="::1"

// 将 16 位整数从网络字节序转为主机字节序
uint16_t ntohs(uint16_t netshort);
// 例如: 0x5000 (网络序，port 80) → 0x0050 (主机序, port 80)
```

**字节序说明**：
- `skc_num`（lport 来源）：主机字节序，不需要转换
- `skc_dport`（dport 来源）：网络字节序（大端），需要 `ntohs()` 转换
- IP 地址：网络字节序，但 `inet_ntop` 会自动处理

---

## 六、常见问题 FAQ

### Q1: 为什么 `tcp_rcv_state_process` 要检查 `skc_state == TCP_SYN_SENT`？

A: 因为 `tcp_rcv_state_process` 在 TCP 的多种状态变迁中都会被调用，包括被动连接（LISTEN → SYN_RECV）、数据传输等。我们只关心主动 `connect()` 后的 `SYN_SENT → 下一状态`。不加过滤会把所有 TCP 状态变更都当成 connect 延迟来统计。

### Q2: `skc_num` 和 `skc_dport` 字节序为什么不同？

A: `skc_num` 是本地端口（主机在 bind/connect 时赋值的本地数），存的是主机字节序。`skc_dport` 来自网络数据包，是**网络字节序**（大端）。这是内核的历史设计，没有统一的原因。

### Q3: fentry 探测的原理是什么？

A: 
1. 从内核 BTF 中找到目标函数（如 `tcp_v4_connect`）的 BTF ID
2. 用这个 BTF ID 加载一个最小的空 fentry 程序
3. 如果能成功 attach → fentry 可用，否则回退 kprobe

### Q4: 为什么两个版本的函数名不同？

A:
- kprobe 版本：`SEC("kprobe/tcp_v4_connect")` 中的名字就是内核函数名
- fentry 版本：`SEC("fentry/tcp_v4_connect")` 只是 ELF section 名，函数名可以自定义
- 如果 kprobe 和 fentry 的函数名相同，编译时会冲突（两个同名全局函数）

### Q5: tcpconnlat 为什么用 Perf Buffer 而不是 Ring Buffer？

A: 历史原因。这个程序写于 2020 年，当时 Ring Buffer 还未广泛支持（需要 5.8+ 内核）。如果你要写新程序，**建议用 Ring Buffer**——API 更简洁（虽然在 BPF 端需要两阶段提交），内存效率更高。

### Q6: 一次 `connect()` 失败（如目标不可达）会怎样？

A: `tcp_rcv_state_process` 仍会触发（SYN_SENT → 某种错误状态），程序会正常计算延迟并上报。延迟就是 SYN 发出到收到 RST/超时的时间。

---

## 七、检查清单

- [ ] 为什么用 `struct sock *` 而不是 PID 做 map key？
- [ ] `skc_state == TCP_SYN_SENT` 检查的作用？
- [ ] `BPF_CORE_READ` vs `BPF_CORE_READ_INTO` 的选择依据？
- [ ] `skc_num` vs `skc_dport` 字节序差异？
- [ ] fentry vs kprobe 的探测逻辑和 `autoload` 机制？
- [ ] `bpf_perf_event_output` 和 `bpf_ringbuf_reserve/submit` 的 API 区别？
- [ ] `inet_ntop` / `ntohs` 的用法？
- [ ] `perf_buffer__new` 和 `ring_buffer__new` 的 API 差异？
- [ ] BPF_KPROBE 和 BPF_PROG 宏的区别？
- [ ] TCP 三次握手中 `tcp_v4_connect` 和 `tcp_rcv_state_process` 的调用时序？
