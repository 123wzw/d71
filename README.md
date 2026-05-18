# eBPF System Monitor

基于eBPF技术的系统监控工具，用于监控进程打开文件和执行程序的系统调用，当检测到敏感操作时通过UDP协议上报日志。

## 功能特性

- 挂载 `sys_enter_openat` 钩子监控文件打开操作
- 挂载 `sys_enter_execve` 钩子监控程序执行操作
- 检测敏感文件访问（如 `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`）
- 检测敏感命令执行（如 `rm`, `mkfs`, `dd` 等）
- 通过UDP协议将安全审计日志发送到远程服务器

## 文件说明

- `probe.c` - eBPF C语言探针程序
- `monitor.py` - Python用户态程序，加载探针并处理数据
- `log_server.py` - UDP日志服务端，接收并打印日志

## 环境要求

- Linux kernel 4.15+
- Python 3
- bcc (BPF Compiler Collection)

## 安装依赖

```bash
# Ubuntu/Debian
sudo apt-get install bcc python3-bcc

# CentOS/RHEL
sudo yum install bcc python3-bcc
```

## 使用方法

### 1. 启动日志服务端

```bash
python3 log_server.py
```

服务端将在 `0.0.0.0:9000` 监听UDP数据包。

### 2. 启动监控程序

```bash
sudo python3 monitor.py
```

需要root权限才能加载eBPF探针。

### 3. 测试敏感操作

在另一个终端执行以下命令来测试：

```bash
# 测试访问敏感文件
cat /etc/passwd

# 测试执行敏感命令
rm test.txt
```

## 监控输出示例

### 监控程序输出：
```
eBPF System Monitor - Starting...
Monitoring sensitive operations - Log server: ('localhost', 9000)
Monitoring started. Press Ctrl+C to exit.
[ALERT] OPEN - PID: 12345, Process: cat, File: /etc/passwd
```

### 日志服务端输出：
```
UDP Log Server started on 0.0.0.0:9000
Waiting for security audit logs...

--------------------------------------------------------------------------------
[2024-01-15T10:30:45.123456]
  Source: 127.0.0.1:54321
  Type: OPEN
  PID: 12345
  Process: cat
  File/Command: /etc/passwd
--------------------------------------------------------------------------------
```

## 配置说明

### 修改敏感文件列表

在 `monitor.py` 中修改 `SENSITIVE_FILES` 数组：

```python
SENSITIVE_FILES = ["/etc/passwd", "/etc/shadow", "/etc/sudoers", "/your/custom/file"]
```

### 修改敏感命令列表

在 `monitor.py` 中修改 `SENSITIVE_COMMANDS` 数组：

```python
SENSITIVE_COMMANDS = ["rm", "rmdir", "mkfs", "dd", "your_command"]
```

### 修改日志服务器地址

在 `monitor.py` 中修改 `LOG_SERVER` 元组：

```python
LOG_SERVER = ("your-server-ip", 9000)
```

## 注意事项

1. 本工具仅用于安全审计和学习目的
2. 需要root权限运行监控程序
3. eBPF需要Linux内核支持
4. UDP协议不保证数据传输可靠性
