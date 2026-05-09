#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════╗
║              NetScout - Network Scanner                   ║
║         by Alcatord | github.com/Alcatord                 ║
║    No external dependencies — pure Python stdlib only     ║
╚═══════════════════════════════════════════════════════════╝
"""

import socket
import struct
import os
import sys
import time
import threading
import subprocess
import platform
import ipaddress
import concurrent.futures
from datetime import datetime

# ─────────────────────────────────────────────
#  COLORS
# ─────────────────────────────────────────────
R  = "\033[91m"
G  = "\033[92m"
Y  = "\033[93m"
B  = "\033[94m"
M  = "\033[95m"
C  = "\033[96m"
W  = "\033[97m"
DIM= "\033[2m"
BOLD="\033[1m"
RST= "\033[0m"

# ─────────────────────────────────────────────
#  BANNER
# ─────────────────────────────────────────────
def banner():
    print(f"""
{C}{BOLD}
 ███╗   ██╗███████╗████████╗███████╗ ██████╗ ██████╗ ██╗   ██╗████████╗
 ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔═══██╗██║   ██║╚══██╔══╝
 ██╔██╗ ██║█████╗     ██║   ███████╗██║     ██║   ██║██║   ██║   ██║   
 ██║╚██╗██║██╔══╝     ██║   ╚════██║██║     ██║   ██║██║   ██║   ██║   
 ██║ ╚████║███████╗   ██║   ███████║╚██████╗╚██████╔╝╚██████╔╝   ██║   
 ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝ ╚═════╝ ╚═════╝  ╚═════╝    ╚═╝   
{RST}
{DIM}           Network Scanner — Pure Python | by Alcatord{RST}
{Y}═══════════════════════════════════════════════════════════════════════{RST}
""")

# ─────────────────────────────────────────────
#  KNOWN PORTS & SERVICES
# ─────────────────────────────────────────────
WELL_KNOWN_PORTS = {
    21:   ("FTP",        "File Transfer Protocol"),
    22:   ("SSH",        "Secure Shell"),
    23:   ("Telnet",     "Telnet — unencrypted remote login"),
    25:   ("SMTP",       "Simple Mail Transfer Protocol"),
    53:   ("DNS",        "Domain Name System"),
    67:   ("DHCP",       "Dynamic Host Config (server)"),
    68:   ("DHCP",       "Dynamic Host Config (client)"),
    69:   ("TFTP",       "Trivial File Transfer Protocol"),
    80:   ("HTTP",       "HyperText Transfer Protocol"),
    110:  ("POP3",       "Post Office Protocol v3"),
    111:  ("RPC",        "Remote Procedure Call"),
    119:  ("NNTP",       "Network News Transfer Protocol"),
    123:  ("NTP",        "Network Time Protocol"),
    135:  ("MSRPC",      "Microsoft RPC"),
    137:  ("NetBIOS-NS", "NetBIOS Name Service"),
    138:  ("NetBIOS-DG", "NetBIOS Datagram"),
    139:  ("NetBIOS-SS", "NetBIOS Session / SMB"),
    143:  ("IMAP",       "Internet Message Access Protocol"),
    161:  ("SNMP",       "Simple Network Management Protocol"),
    162:  ("SNMP-trap",  "SNMP Trap"),
    179:  ("BGP",        "Border Gateway Protocol"),
    194:  ("IRC",        "Internet Relay Chat"),
    389:  ("LDAP",       "Lightweight Directory Access Protocol"),
    443:  ("HTTPS",      "HTTP over TLS/SSL"),
    445:  ("SMB",        "Server Message Block / Windows Shares"),
    465:  ("SMTPS",      "SMTP over SSL"),
    500:  ("ISAKMP",     "IPSec / IKE VPN"),
    514:  ("Syslog",     "System Logging"),
    515:  ("LPD",        "Line Printer Daemon"),
    554:  ("RTSP",       "Real Time Streaming Protocol"),
    587:  ("SMTP-sub",   "SMTP Submission"),
    631:  ("IPP",        "Internet Printing Protocol / CUPS"),
    636:  ("LDAPS",      "LDAP over SSL"),
    873:  ("rsync",      "Remote Sync"),
    993:  ("IMAPS",      "IMAP over SSL"),
    995:  ("POP3S",      "POP3 over SSL"),
    1080: ("SOCKS",      "SOCKS Proxy"),
    1194: ("OpenVPN",    "OpenVPN"),
    1433: ("MSSQL",      "Microsoft SQL Server"),
    1521: ("OracleDB",   "Oracle Database"),
    1723: ("PPTP",       "Point-to-Point Tunneling Protocol"),
    1883: ("MQTT",       "IoT Message Queue (unencrypted)"),
    2049: ("NFS",        "Network File System"),
    2181: ("ZooKeeper",  "Apache ZooKeeper"),
    2375: ("Docker",     "Docker daemon (UNSECURED)"),
    2376: ("Docker-TLS", "Docker daemon (TLS)"),
    3000: ("Dev-Server", "Common dev server (Node/React/etc)"),
    3306: ("MySQL",      "MySQL / MariaDB Database"),
    3389: ("RDP",        "Remote Desktop Protocol (Windows)"),
    3690: ("SVN",        "Subversion Version Control"),
    4443: ("Alt-HTTPS",  "Alternate HTTPS"),
    4444: ("Metasploit", "Metasploit default listener ⚠️"),
    5000: ("Flask/API",  "Common Python Flask / REST API"),
    5432: ("PostgreSQL", "PostgreSQL Database"),
    5900: ("VNC",        "Virtual Network Computing"),
    5901: ("VNC-1",      "VNC display :1"),
    6379: ("Redis",      "Redis in-memory store"),
    6443: ("K8s-API",    "Kubernetes API Server"),
    7474: ("Neo4j",      "Neo4j Graph Database"),
    8000: ("HTTP-alt",   "Alternate HTTP / Django dev"),
    8008: ("HTTP-alt2",  "Alternate HTTP"),
    8080: ("HTTP-proxy", "HTTP Proxy / Tomcat / Alt HTTP"),
    8443: ("HTTPS-alt",  "Alternate HTTPS"),
    8888: ("Jupyter",    "Jupyter Notebook"),
    9000: ("SonarQube",  "SonarQube / PHP-FPM"),
    9090: ("Prometheus", "Prometheus Metrics"),
    9200: ("Elastic",    "Elasticsearch"),
    9300: ("Elastic-cl", "Elasticsearch Cluster"),
    27017:("MongoDB",    "MongoDB Database"),
    27018:("MongoDB-sh", "MongoDB Shard"),
    32400:("Plex",       "Plex Media Server"),
    51820:("WireGuard",  "WireGuard VPN"),
}

DANGER_PORTS = {2375, 4444, 23, 69, 161}

# ─────────────────────────────────────────────
#  UTILITIES
# ─────────────────────────────────────────────
def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

def get_default_gateway():
    try:
        if platform.system() == "Windows":
            out = subprocess.check_output("ipconfig", shell=True).decode(errors="ignore")
            for line in out.splitlines():
                if "Default Gateway" in line and line.strip().split(":")[-1].strip():
                    return line.strip().split(":")[-1].strip()
        else:
            out = subprocess.check_output("ip route 2>/dev/null || route -n 2>/dev/null", shell=True).decode(errors="ignore")
            for line in out.splitlines():
                if "default" in line or "0.0.0.0" in line:
                    parts = line.split()
                    for i, p in enumerate(parts):
                        if p in ("via", "UG") and i+1 < len(parts):
                            return parts[i+1]
    except Exception:
        pass
    return None

def ping_host(ip, timeout=1):
    """Returns True if host responds to ping."""
    system = platform.system()
    try:
        if system == "Windows":
            cmd = ["ping", "-n", "1", "-w", str(timeout*1000), str(ip)]
        else:
            cmd = ["ping", "-c", "1", "-W", str(timeout), str(ip)]
        result = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return result.returncode == 0
    except Exception:
        return False

def resolve_hostname(ip):
    try:
        return socket.gethostbyaddr(str(ip))[0]
    except Exception:
        return None

def get_mac_vendor(mac):
    """Basic OUI lookup from system ARP cache — no internet needed."""
    oui_map = {
        "00:50:56": "VMware",      "00:0c:29": "VMware",
        "00:1a:11": "Google",      "b8:27:eb": "Raspberry Pi",
        "dc:a6:32": "Raspberry Pi","e4:5f:01": "Raspberry Pi",
        "00:1b:21": "Intel",       "00:1e:64": "Intel",
        "00:1f:3b": "Intel",       "8c:ec:4b": "Apple",
        "a4:c3:f0": "Apple",       "f0:18:98": "Apple",
        "00:11:22": "Cimsys",      "00:50:ba": "D-Link",
        "1c:bd:b9": "D-Link",      "00:1c:f0": "Cisco",
        "00:1d:45": "Cisco",       "fc:fb:fb": "Cisco",
        "18:31:bf": "TP-Link",     "50:3e:aa": "TP-Link",
        "00:0f:de": "TP-Link",
    }
    if not mac or mac == "N/A":
        return "Unknown"
    prefix = mac[:8].lower()
    for oui, vendor in oui_map.items():
        if prefix == oui.lower():
            return vendor
    return "Unknown"

def get_arp_table():
    """Returns dict of {ip: mac} from ARP cache."""
    arp = {}
    try:
        if platform.system() == "Windows":
            out = subprocess.check_output("arp -a", shell=True).decode(errors="ignore")
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].count(".") == 3:
                    arp[parts[0]] = parts[1].replace("-", ":")
        else:
            out = subprocess.check_output("arp -n 2>/dev/null || arp -a 2>/dev/null", shell=True).decode(errors="ignore")
            for line in out.splitlines():
                parts = line.split()
                for i, p in enumerate(parts):
                    if p.count(":") == 5:  # MAC
                        # find IP nearby
                        for q in parts:
                            if q.count(".") == 3:
                                try:
                                    ipaddress.ip_address(q.strip("()"))
                                    arp[q.strip("()")] = p
                                except Exception:
                                    pass
                        break
    except Exception:
        pass
    return arp

def grab_banner(ip, port, timeout=2):
    """Try to grab service banner."""
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((str(ip), port))
        # Send probe for HTTP
        if port in (80, 8080, 8000, 8008, 3000, 5000):
            s.send(b"HEAD / HTTP/1.0\r\nHost: " + str(ip).encode() + b"\r\n\r\n")
        elif port == 21:
            pass  # FTP sends banner on connect
        elif port == 22:
            pass  # SSH sends banner on connect
        elif port == 25:
            s.send(b"EHLO test\r\n")
        else:
            s.send(b"\r\n")
        banner_raw = s.recv(1024).decode(errors="ignore").strip()
        s.close()
        # Clean up
        lines = [l.strip() for l in banner_raw.splitlines() if l.strip()]
        return lines[0][:80] if lines else None
    except Exception:
        return None

def scan_port(ip, port, timeout=1):
    """Returns True if port is open."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((str(ip), port))
        s.close()
        return result == 0
    except Exception:
        return False

# ─────────────────────────────────────────────
#  CORE SCAN FUNCTIONS
# ─────────────────────────────────────────────
def discover_hosts(network, timeout=1, max_workers=100):
    """Ping sweep to find live hosts."""
    live = []
    net = ipaddress.ip_network(network, strict=False)
    hosts = list(net.hosts())

    print(f"\n{Y}[*]{RST} Scanning {C}{network}{RST} — {len(hosts)} hosts...\n")

    lock = threading.Lock()
    done = [0]

    def check(ip):
        alive = ping_host(ip, timeout)
        with lock:
            done[0] += 1
            pct = done[0] * 100 // len(hosts)
            bar = "█" * (pct // 5) + "░" * (20 - pct // 5)
            print(f"\r  {B}[{bar}]{RST} {pct:3d}%  Found: {G}{len(live)}{RST}", end="", flush=True)
            if alive:
                live.append(str(ip))

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        ex.map(check, hosts)

    print()
    return sorted(live, key=lambda x: [int(n) for n in x.split(".")])

def scan_ports(ip, ports, timeout=1, max_workers=200):
    """Scan a list of ports on one host."""
    open_ports = []
    lock = threading.Lock()

    def check(port):
        if scan_port(ip, port, timeout):
            with lock:
                open_ports.append(port)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        ex.map(check, ports)

    return sorted(open_ports)

def get_port_details(ip, port):
    """Return (short_name, description, banner, danger)."""
    info = WELL_KNOWN_PORTS.get(port, (f"port-{port}", "Unknown service"))
    short, desc = info
    banner_str = grab_banner(ip, port)
    danger = port in DANGER_PORTS
    return short, desc, banner_str, danger

# ─────────────────────────────────────────────
#  PRINT HELPERS
# ─────────────────────────────────────────────
def print_host_report(ip, hostname, mac, vendor, open_ports):
    line = f"{Y}{'═'*68}{RST}"
    print(f"\n{line}")
    print(f"  {BOLD}{G}▶  {ip}{RST}", end="")
    if hostname:
        print(f"  {DIM}({hostname}){RST}", end="")
    print()
    print(f"  {DIM}MAC   :{RST} {C}{mac}{RST}  {DIM}Vendor:{RST} {M}{vendor}{RST}")
    print(f"{line}")

    if not open_ports:
        print(f"  {DIM}No open ports found.{RST}")
        return

    print(f"  {'PORT':<7} {'SERVICE':<14} {'STATUS':<8} DESCRIPTION")
    print(f"  {DIM}{'─'*64}{RST}")

    for port in open_ports:
        short, desc, banner_txt, danger = get_port_details(ip, port)
        status_col = f"{R}⚠ DANGER{RST}" if danger else f"{G}OPEN{RST}"
        port_col   = f"{R}{port:<7}{RST}" if danger else f"{G}{port:<7}{RST}"
        print(f"  {port_col} {M}{short:<14}{RST} {status_col:<8} {DIM}{desc}{RST}")
        if banner_txt:
            print(f"  {' '*7} {B}↳ banner:{RST} {DIM}{banner_txt[:60]}{RST}")

def print_summary(results):
    print(f"\n\n{Y}{'═'*68}{RST}")
    print(f"  {BOLD}{C}SCAN SUMMARY{RST}")
    print(f"{Y}{'═'*68}{RST}")
    total_ports = sum(len(r["ports"]) for r in results)
    danger_count = sum(
        sum(1 for p in r["ports"] if p in DANGER_PORTS)
        for r in results
    )
    print(f"  {DIM}Hosts found   :{RST} {G}{len(results)}{RST}")
    print(f"  {DIM}Open ports    :{RST} {Y}{total_ports}{RST}")
    if danger_count:
        print(f"  {DIM}Dangerous ports:{RST} {R}{danger_count} ⚠  (Telnet/Docker/Metasploit/TFTP/SNMP){RST}")
    print(f"{Y}{'═'*68}{RST}\n")

# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────
DEFAULT_PORTS = (
    list(range(1, 1025))          # well-known
    + [1194, 1433, 1521, 1723, 1883,
       2049, 2181, 2375, 2376,
       3000, 3306, 3389, 3690,
       4443, 4444,
       5000, 5432, 5900, 5901,
       6379, 6443, 7474,
       8000, 8008, 8080, 8443, 8888,
       9000, 9090, 9200, 9300,
       27017, 27018, 32400, 51820]
)

def main():
    banner()

    local_ip = get_local_ip()
    gateway  = get_default_gateway()

    print(f"  {DIM}Your IP  :{RST} {C}{local_ip}{RST}")
    print(f"  {DIM}Gateway  :{RST} {C}{gateway or 'N/A'}{RST}")
    print(f"  {DIM}Time     :{RST} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    # ── Network target ──────────────────────────────
    default_net = str(ipaddress.ip_interface(f"{local_ip}/24").network)
    try:
        target = input(f"  {Y}Enter network{RST} [{default_net}]: ").strip()
        if not target:
            target = default_net
        ipaddress.ip_network(target, strict=False)  # validate
    except (KeyboardInterrupt, ValueError):
        print(f"\n  {R}Invalid network or cancelled.{RST}")
        sys.exit(1)

    # ── Port range ──────────────────────────────────
    print(f"\n  {Y}Port preset:{RST}")
    print(f"    {G}1{RST}) Common (top ~1400 ports)  {DIM}[default]{RST}")
    print(f"    {G}2{RST}) Fast   (top 100 ports)")
    print(f"    {G}3{RST}) Full   (1-65535) — slow!")
    print(f"    {G}4{RST}) Custom range")

    try:
        choice = input(f"\n  Choice [1]: ").strip() or "1"
    except KeyboardInterrupt:
        sys.exit(0)

    if choice == "2":
        ports = [21,22,23,25,53,80,110,111,135,139,143,161,
                 194,389,443,445,465,500,514,554,587,631,636,
                 873,993,995,1080,1194,1433,1521,1723,1883,
                 2049,2375,3000,3306,3389,5000,5432,5900,
                 6379,8080,8443,27017]
    elif choice == "3":
        ports = list(range(1, 65536))
        print(f"  {R}[!] Full scan — this may take several minutes!{RST}")
    elif choice == "4":
        try:
            rng = input("  Range (e.g. 1-1024): ").strip()
            s, e = rng.split("-")
            ports = list(range(int(s), int(e)+1))
        except Exception:
            print(f"  {R}Invalid range, using default.{RST}")
            ports = DEFAULT_PORTS
    else:
        ports = DEFAULT_PORTS

    # ── Discover hosts ──────────────────────────────
    t0 = time.time()
    live_hosts = discover_hosts(target)

    if not live_hosts:
        print(f"\n  {R}No hosts found on {target}{RST}")
        sys.exit(0)

    print(f"\n  {G}Found {len(live_hosts)} host(s):{RST} {', '.join(live_hosts)}")

    # ── Get ARP table once ──────────────────────────
    arp_table = get_arp_table()

    # ── Scan each host ──────────────────────────────
    print(f"\n{Y}[*]{RST} Starting port scan on {len(live_hosts)} host(s)...\n")

    results = []
    for ip in live_hosts:
        print(f"  {B}[→]{RST} Scanning {C}{ip}{RST} ({len(ports)} ports)...", flush=True)
        open_ports = scan_ports(ip, ports)
        hostname   = resolve_hostname(ip)
        mac        = arp_table.get(ip, "N/A")
        vendor     = get_mac_vendor(mac)

        print_host_report(ip, hostname, mac, vendor, open_ports)

        results.append({
            "ip":       ip,
            "hostname": hostname,
            "mac":      mac,
            "vendor":   vendor,
            "ports":    open_ports,
        })

    elapsed = time.time() - t0
    print(f"\n  {DIM}Scan completed in {elapsed:.1f}s{RST}")
    print_summary(results)

    # ── Save report ─────────────────────────────────
    try:
        save = input(f"  {Y}Save report to file? [y/N]:{RST} ").strip().lower()
    except KeyboardInterrupt:
        save = "n"

    if save == "y":
        fname = f"netscout_{target.replace('/', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        with open(fname, "w") as f:
            f.write(f"NetScout Report\nNetwork: {target}\nDate: {datetime.now()}\n\n")
            for r in results:
                f.write(f"\nHost: {r['ip']}  ({r['hostname'] or 'N/A'})\n")
                f.write(f"MAC: {r['mac']}  Vendor: {r['vendor']}\n")
                f.write(f"Open Ports: {', '.join(map(str, r['ports']))}\n")
                for p in r["ports"]:
                    short, desc, _, _ = get_port_details(r["ip"], p)
                    f.write(f"  {p}/tcp  {short}  —  {desc}\n")
        print(f"\n  {G}Report saved to:{RST} {C}{fname}{RST}")

    print(f"\n  {DIM}NetScout by Alcatord — github.com/Alcatord{RST}\n")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n  {R}[!] Interrupted by user.{RST}\n")
        sys.exit(0)
