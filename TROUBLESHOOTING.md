# 故障排除指南

## "Permission Denied" 错误 (Kernel 5.15+)

### 问题描述
在 Linux Kernel 5.15 及以上版本运行 `sudo python3 monitor.py` 时出现：
```
bpf: Failed to load program: Permission denied
```

### 修复方案

#### 1. 检查内核配置
确保内核开启了必要的 eBPF 配置：
```bash
zcat /proc/config.gz | grep -E "BPF|BPF_SYSCALL|BPF_JIT|KPROBES|TRACEPOINTS"
```

需要开启的选项：
- CONFIG_BPF=y
- CONFIG_BPF_SYSCALL=y
- CONFIG_BPF_JIT=y
- CONFIG_HAVE_EBPF_JIT=y
- CONFIG_KPROBES=y
- CONFIG_TRACEPOINTS=y

#### 2. 禁用内核锁定机制
临时禁用（重启后失效）：
```bash
sudo sysctl -w kernel.unprivileged_bpf_disabled=0
sudo sysctl -w kernel.bpf_stats_enabled=1
```

永久禁用（编辑 `/etc/sysctl.conf`）：
```
kernel.unprivileged_bpf_disabled = 0
kernel.bpf_stats_enabled = 1
```

#### 3. 检查 Secure Boot
如果启用了 Secure Boot，可能会限制 eBPF 程序加载。可以在 BIOS 中禁用 Secure Boot。

#### 4. 检查 AppArmor / SELinux
临时设置为 permissive 模式测试：
```bash
# AppArmor (Debian/Ubuntu)
sudo aa-status
sudo aa-complain /etc/apparmor.d/usr.bin.python3

# SELinux (RHEL/CentOS)
sudo setenforce 0
```

#### 5. 安装正确的内核头文件
```bash
sudo apt update
sudo apt install linux-headers-$(uname -r)
sudo apt install linux-tools-common linux-tools-generic
```

#### 6. 使用 bpftool 检查
```bash
sudo bpftool prog list
sudo bpftool feature probe
```

#### 7. 降低内核限制
```bash
# 提升 perf_event_paranoid 级别
sudo sysctl -w kernel.perf_event_paranoid=-1

# 提升 kptr_restrict
sudo sysctl -w kernel.kptr_restrict=0
```

---

## 数据截断 / 乱码问题

### 问题描述
日志中长文件路径显示为乱码或被截断。

### 修复方案
已在代码中修复：
1. **探针端 (`probe.c`)**:
   - filename 缓冲区从 256 字节增加到 512 字节
   - 添加 `safe_read_str` 函数，确保字符串正确零终止
   - 使用 `__builtin_memset` 预先清零缓冲区

2. **用户态 (`monitor.py`)**:
   - 结构体中 filename 大小匹配 C 代码 (512 字节)
   - 添加 `safe_decode` 函数，正确处理 null 终止符
   - 使用 `errors='replace'` 替代 `errors='ignore'`
   - 增加 UDP 发送缓冲区到 65535 字节

3. **服务端 (`log_server.py`)**:
   - 增加接收缓冲区到 65535 字节
   - 添加长路径自动换行显示
   - 改进错误处理和调试信息

---

## 其他常见问题

### 1. "ModuleNotFoundError: No module named 'bcc'"
```bash
# Ubuntu/Debian
sudo apt install python3-bcc

# 或者使用 pip
pip install bcc
```

### 2. 没有事件捕获
- 确认使用 root 权限运行
- 确认 tracepoints 可用：`ls /sys/kernel/debug/tracing/events/syscalls/`
- 检查是否有其他 eBPF 工具冲突

### 3. 性能问题
如果监控导致系统变慢：
- 减少 perf buffer 的 page_cnt
- 考虑使用抽样而不是全量捕获
- 增加 poll 的 timeout 值

---

## 调试技巧

### 1. 查看内核日志
```bash
dmesg | grep -i bpf
dmesg | tail -50
```

### 2. 使用 bcc 自带工具测试
```bash
sudo opensnoop
sudo execsnoop
```

### 3. 检查 BPF JIT 是否启用
```bash
cat /proc/sys/net/core/bpf_jit_enable
# 1 = enabled, 2 = enabled for all
```
