#!/usr/bin/env python3
import socket
import json
import textwrap
from datetime import datetime

HOST = '0.0.0.0'
PORT = 9000
BUFFER_SIZE = 65535

def format_process_tree(chain):
    if not chain or len(chain) == 0:
        return "  Process Tree: (unavailable)"
    
    lines = []
    for i, proc in enumerate(chain):
        pid = proc.get('pid', '?')
        name = proc.get('name', 'unknown')
        
        if i == len(chain) - 1:
            prefix = "    └── "
        else:
            prefix = "    ├── "
        
        lines.append(f"  Process Tree: {prefix}{name} ({pid})")
    
    return '\n'.join(lines)

def format_process_chain_inline(chain):
    if not chain or len(chain) == 0:
        return "(unavailable)"
    return " → ".join([f"{p.get('name', 'unknown')}({p.get('pid', '?')})" for p in chain])

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, BUFFER_SIZE)
    sock.bind((HOST, PORT))
    
    print(f"UDP Log Server started on {HOST}:{PORT}")
    print(f"Buffer size: {BUFFER_SIZE} bytes")
    print("Waiting for security audit logs...")
    print("=" * 120)
    
    while True:
        try:
            data, addr = sock.recvfrom(BUFFER_SIZE)
            try:
                log_entry = json.loads(data.decode('utf-8', errors='replace'))
                
                print(f"\n  ⚠️  SECURITY ALERT [{log_entry['timestamp']}]")
                print(f"  {'-' * 118}")
                print(f"  Source:       {addr[0]}:{addr[1]}")
                print(f"  Event Type:   {log_entry['type'].upper()}")
                print(f"  PID:          {log_entry['pid']}")
                print(f"  PPID:         {log_entry.get('ppid', 'N/A')}")
                print(f"  Process:      {log_entry['process_name']}")
                
                filename = log_entry['filename']
                if len(filename) > 70:
                    wrapped = textwrap.wrap(filename, width=70)
                    print(f"  File/Cmd:     {wrapped[0]}")
                    for line in wrapped[1:]:
                        print(f"                {line}")
                else:
                    print(f"  File/Cmd:     {filename}")
                
                chain = log_entry.get('process_chain', [])
                if chain:
                    print(f"  Call Chain:   {format_process_chain_inline(chain)}")
                    print(f"  {'-' * 118}")
                    print(format_process_tree(chain))
                
                print(f"  {'=' * 120}")
                
            except json.JSONDecodeError as e:
                print(f"\n  [INVALID JSON from {addr}]")
                print(f"  Error: {e}")
                print(f"  Raw data (truncated): {data[:200]}")
                print(f"  {'=' * 120}")
            except Exception as e:
                print(f"\n  [ERROR processing log from {addr}]: {e}")
                print(f"  {'=' * 120}")
                
        except KeyboardInterrupt:
            print("\n\nStopping log server...")
            break
        except Exception as e:
            print(f"\n  [SERVER ERROR]: {e}")
            continue
    
    sock.close()

if __name__ == "__main__":
    main()
