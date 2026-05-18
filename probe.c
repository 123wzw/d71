#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>

char LICENSE[] SEC("license") = "GPL";

struct data_t {
    u32 pid;
    u32 ppid;
    char comm[TASK_COMM_LEN];
    char filename[512];
    u64 timestamp;
    u32 type;
};

BPF_PERF_OUTPUT(events);

static __always_inline void safe_read_str(char *dst, const char *src, int size) {
    __builtin_memset(dst, 0, size);
    bpf_probe_read_user_str(dst, size - 1, src);
    dst[size - 1] = '\0';
}

static __always_inline u32 get_current_ppid(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    u32 ppid = 0;
    bpf_probe_read_kernel(&ppid, sizeof(ppid), &task->real_parent->pid);
    return ppid;
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    struct data_t data = {};
    data.pid = bpf_get_current_pid_tgid() >> 32;
    data.ppid = get_current_ppid();
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    safe_read_str(data.filename, (const char *)args->filename, sizeof(data.filename));
    data.timestamp = bpf_ktime_get_ns();
    data.type = 0;
    events.perf_submit(args, &data, sizeof(data));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    struct data_t data = {};
    data.pid = bpf_get_current_pid_tgid() >> 32;
    data.ppid = get_current_ppid();
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    safe_read_str(data.filename, (const char *)args->filename, sizeof(data.filename));
    data.timestamp = bpf_ktime_get_ns();
    data.type = 1;
    events.perf_submit(args, &data, sizeof(data));
    return 0;
}
