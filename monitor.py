#!/usr/bin/env python3
from bcc import BPF
import ctypes
import socket
import json
import os
import sys
from datetime import datetime

LOG_SERVER = ("localhost", 9000)

SENSITIVE_FILES = ["/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/group"]
SENSITIVE_COMMANDS = ["rm", "rmdir", "mkfs", "dd", "chmod", "chown", "su", "sudo"]

class Data(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16),
        ("filename", ctypes.c_char * 512),
        ("timestamp", ctypes.c_uint64),
        ("type", ctypes.c_uint32),
    ]

def get_process_info(pid):
    try:
        with open(f'/proc/{pid}/status', 'r') as f:
            content = f.read()
        
        info = {'pid': pid, 'name': '', 'ppid': 0}
        
        for line in content.split('\n'):
            if line.startswith('Name:'):
                info['name'] = line.split('\t')[1].strip()
            elif line.startswith('PPid:'):
                info['ppid'] = int(line.split('\t')[1].strip())
        
        return info
    except (IOError, OSError, ValueError):
        return None

def build_process_tree(start_pid, max_depth=10):
    chain = []
    pid = start_pid
    depth = 0
    
    while pid > 0 and depth < max_depth:
        info = get_process_info(pid)
        if info is None:
            break
        
        chain.append({
            'pid': pid,
            'name': info['name']
        })
        
        if info['ppid'] == pid or info['ppid'] == 0:
            break
        
        pid = info['ppid']
        depth += 1
    
    return list(reversed(chain))

def send_udp_log(data):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65535)
        message = json.dumps(data, ensure_ascii=False).encode('utf-8')
        sock.sendto(message, LOG_SERVER)
        sock.close()
    except Exception as e:
        print(f"[ERROR] Failed to send UDP log: {e}")

def safe_decode(data):
    try:
        if isinstance(data, bytes):
            null_pos = data.find(b'\x00')
            if null_pos != -1:
                data = data[:null_pos]
            return data.decode('utf-8', errors='replace')
        return str(data)
    except:
        return ""

def is_sensitive(filename, comm):
    filename_lower = filename.lower()
    comm_lower = comm.lower()
    
    for sf in SENSITIVE_FILES:
        if sf in filename:
            return True
    
    for sc in SENSITIVE_COMMANDS:
        if sc in comm_lower or sc in filename_lower:
            return True
    
    return False

def format_process_chain(chain):
    if not chain:
        return ""
    return " -> ".join([f"{p['name']}({p['pid']})" for p in chain])

def handle_event(cpu, data, size):
    event = ctypes.cast(data, ctypes.POINTER(Data)).contents
    filename = safe_decode(event.filename)
    comm = safe_decode(event.comm)
    
    if is_sensitive(filename, comm):
        process_chain = build_process_tree(event.pid)
        
        log_data = {
            "timestamp": datetime.now().isoformat(),
            "pid": event.pid,
            "ppid": event.ppid,
            "process_name": comm,
            "filename": filename,
            "type": "open" if event.type == 0 else "exec",
            "process_chain": process_chain
        }
        
        chain_str = format_process_chain(process_chain)
        print(f"[ALERT] {log_data['type'].upper():4} - PID: {event.pid:5}")
        print(f"        Process: {comm}")
        print(f"        File:    {filename}")
        print(f"        Chain:   {chain_str}")
        print("-" * 100)
        
        send_udp_log(log_data)

def main():
    if os.geteuid() != 0:
        print("Error: This program requires root privileges to run.")
        print("Please run with: sudo python3 monitor.py")
        sys.exit(1)
    
    print("eBPF System Monitor - Starting...")
    print(f"Monitoring sensitive operations - Log server: {LOG_SERVER}")
    print("=" * 100)
    
    try:
        with open('probe.c', 'r') as f:
            bpf_text = f.read()
        
        b = BPF(text=bpf_text)
        b["events"].open_perf_buffer(handle_event, page_cnt=8)
        
        print("Monitoring started. Press Ctrl+C to exit.")
        print("-" * 100)
        
        while True:
            try:
                b.perf_buffer_poll(timeout=1000)
            except KeyboardInterrupt:
                print("\n\nStopping monitor...")
                break
            except Exception as e:
                print(f"[ERROR] Poll error: {e}")
                continue
                
    except Exception as e:
        print(f"\n[ERROR] Failed to load eBPF program: {e}")
        print("\nPossible solutions:")
        print("1. Ensure you have kernel headers installed: sudo apt install linux-headers-$(uname -r)")
        print("2. Ensure bcc is properly installed: sudo apt install bcc python3-bcc")
        print("3. Check kernel version (needs 4.15+): uname -r")
        print("4. Try running with additional privileges")
        sys.exit(1)

if __name__ == "__main__":
    main()
