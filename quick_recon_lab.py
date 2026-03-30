#!/usr/bin/env python3
"""
===========================================
  QUICK RECON LAB - 15 Minute Practice
  For: Dennis Saint | SOC Analyst Portfolio
===========================================
  Practice network reconnaissance in Kali
  Run with: sudo python3 quick_recon_lab.py
===========================================
"""

import subprocess
import socket
import os
import sys
from datetime import datetime

# --- COLORS FOR TERMINAL OUTPUT ---
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

def banner():
    print(f"""
{CYAN}{BOLD}
  ╔══════════════════════════════════════════╗
  ║     🔍  QUICK RECON LAB  🔍             ║
  ║     15-Minute Kali Practice             ║
  ╚══════════════════════════════════════════╝
{RESET}""")

def check_root():
    """Some scans need root privileges."""
    if os.geteuid() != 0:
        print(f"{RED}[!] Run this script as root: sudo python3 quick_recon_lab.py{RESET}")
        sys.exit(1)

def get_local_ip():
    """Grab your local IP address."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

# ─────────────────────────────────────────
# LAB TASK 1: Host Discovery (ARP Scan)
# ─────────────────────────────────────────
def task_1_host_discovery(subnet):
    print(f"\n{BOLD}{CYAN}═══ TASK 1: HOST DISCOVERY (ARP SCAN) ═══{RESET}")
    print(f"{YELLOW}[*] Scanning subnet: {subnet}{RESET}")
    print(f"{YELLOW}[*] This finds all live devices on your network...{RESET}\n")

    try:
        result = subprocess.run(
            ["arp-scan", "--localnet"],
            capture_output=True, text=True, timeout=30
        )
        lines = result.stdout.strip().split("\n")
        host_count = 0
        for line in lines:
            # ARP-scan output lines with IPs start with a number
            if line and line[0].isdigit():
                host_count += 1
                print(f"  {GREEN}[+] FOUND: {line}{RESET}")

        print(f"\n  {BOLD}{GREEN}>> {host_count} live host(s) discovered{RESET}")
    except FileNotFoundError:
        print(f"  {RED}[!] arp-scan not installed. Install: sudo apt install arp-scan{RESET}")
    except subprocess.TimeoutExpired:
        print(f"  {RED}[!] Scan timed out{RESET}")

# ─────────────────────────────────────────
# LAB TASK 2: Quick Port Scan (Top 20 Ports)
# ─────────────────────────────────────────
def task_2_port_scan(target_ip):
    print(f"\n{BOLD}{CYAN}═══ TASK 2: QUICK PORT SCAN (TOP 20) ═══{RESET}")
    print(f"{YELLOW}[*] Target: {target_ip}{RESET}")
    print(f"{YELLOW}[*] Scanning the 20 most common ports...{RESET}\n")

    common_ports = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
        53: "DNS", 80: "HTTP", 110: "POP3", 111: "RPCbind",
        135: "MSRPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS",
        445: "SMB", 993: "IMAPS", 995: "POP3S", 1723: "PPTP",
        3306: "MySQL", 3389: "RDP", 5900: "VNC", 8080: "HTTP-Proxy"
    }

    open_ports = []
    for port, service in common_ports.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            result = sock.connect_ex((target_ip, port))
            if result == 0:
                open_ports.append((port, service))
                print(f"  {GREEN}[+] Port {port:>5} OPEN  →  {service}{RESET}")
            sock.close()
        except Exception:
            pass

    if not open_ports:
        print(f"  {YELLOW}[-] No open ports found in top 20{RESET}")
    else:
        print(f"\n  {BOLD}{GREEN}>> {len(open_ports)} open port(s) found{RESET}")

    return open_ports

# ─────────────────────────────────────────
# LAB TASK 3: Service Banner Grabbing
# ─────────────────────────────────────────
def task_3_banner_grab(target_ip, open_ports):
    print(f"\n{BOLD}{CYAN}═══ TASK 3: BANNER GRABBING ═══{RESET}")
    print(f"{YELLOW}[*] Attempting to grab service banners...{RESET}\n")

    if not open_ports:
        print(f"  {YELLOW}[-] No open ports to grab banners from{RESET}")
        return

    for port, service in open_ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect((target_ip, port))
            sock.send(b"HEAD / HTTP/1.1\r\nHost: target\r\n\r\n")
            banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            sock.close()
            if banner:
                # Show just the first line to keep it clean
                first_line = banner.split("\n")[0]
                print(f"  {GREEN}[+] Port {port} ({service}): {first_line}{RESET}")
            else:
                print(f"  {YELLOW}[-] Port {port} ({service}): No banner{RESET}")
        except Exception:
            print(f"  {YELLOW}[-] Port {port} ({service}): Connection failed{RESET}")

# ─────────────────────────────────────────
# LAB TASK 4: Quick Vulnerability Flags
# ─────────────────────────────────────────
def task_4_vuln_flags(open_ports):
    print(f"\n{BOLD}{CYAN}═══ TASK 4: VULNERABILITY FLAGS ═══{RESET}")
    print(f"{YELLOW}[*] Checking open ports for known risk indicators...{RESET}\n")

    risky = {
        21:   ("FTP",     "HIGH",   "Cleartext protocol - credentials sent unencrypted"),
        23:   ("Telnet",  "HIGH",   "Cleartext protocol - replace with SSH"),
        445:  ("SMB",     "MEDIUM", "Check for EternalBlue (MS17-010) / SMBv1"),
        3389: ("RDP",     "MEDIUM", "Brute-force target - enable NLA + MFA"),
        3306: ("MySQL",   "MEDIUM", "Database exposed - restrict to localhost"),
        5900: ("VNC",     "HIGH",   "Often weak/no authentication"),
    }

    findings = []
    for port, service in open_ports:
        if port in risky:
            name, severity, note = risky[port]
            color = RED if severity == "HIGH" else YELLOW
            findings.append((port, name, severity, note))
            print(f"  {color}[⚠] Port {port} ({name}) - {severity} RISK{RESET}")
            print(f"      └─ {note}")

    if not findings:
        print(f"  {GREEN}[✓] No high-risk ports detected in scan{RESET}")
    else:
        print(f"\n  {BOLD}{RED}>> {len(findings)} risk indicator(s) flagged{RESET}")

    # MITRE ATT&CK mapping
    print(f"\n{BOLD}{CYAN}═══ MITRE ATT&CK MAPPING ═══{RESET}")
    print(f"  T1046  → Network Service Discovery  (port scan)")
    print(f"  T1018  → Remote System Discovery     (host discovery)")
    print(f"  T1082  → System Information Discovery (banner grab)")

# ─────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────
def main():
    banner()
    check_root()

    local_ip = get_local_ip()
    # Build subnet (e.g., 192.168.1.0/24)
    parts = local_ip.split(".")
    subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"

    print(f"  {BOLD}Your IP   : {GREEN}{local_ip}{RESET}")
    print(f"  {BOLD}Subnet    : {GREEN}{subnet}{RESET}")
    print(f"  {BOLD}Timestamp : {GREEN}{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{RESET}")

    # Default scan target is your own machine (safe for practice)
    target = local_ip

    # --- RUN ALL 4 TASKS ---
    task_1_host_discovery(subnet)
    open_ports = task_2_port_scan(target)
    task_3_banner_grab(target, open_ports)
    task_4_vuln_flags(open_ports)

    # --- SUMMARY ---
    print(f"\n{CYAN}{BOLD}")
    print(f"  ╔══════════════════════════════════════════╗")
    print(f"  ║          ✅  LAB COMPLETE!               ║")
    print(f"  ╠══════════════════════════════════════════╣")
    print(f"  ║  NEXT STEPS FOR YOUR PORTFOLIO:          ║")
    print(f"  ║  1. Screenshot this terminal output      ║")
    print(f"  ║  2. Add to GitHub (DSaint96)             ║")
    print(f"  ║  3. Write a README with findings         ║")
    print(f"  ║  4. Map findings to MITRE ATT&CK        ║")
    print(f"  ╚══════════════════════════════════════════╝")
    print(f"{RESET}")

if __name__ == "__main__":
    main()
