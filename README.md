# 🕸️ NetScout — Network Scanner

<div align="center">

```
 ███╗   ██╗███████╗████████╗███████╗ ██████╗ ██████╗ ██╗   ██╗████████╗
 ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔═══██╗██║   ██║╚══██╔══╝
 ██╔██╗ ██║█████╗     ██║   ███████╗██║     ██║   ██║██║   ██║   ██║   
 ██║╚██╗██║██╔══╝     ██║   ╚════██║██║     ██║   ██║██║   ██║   ██║   
 ██║ ╚████║███████╗   ██║   ███████║╚██████╗╚██████╔╝╚██████╔╝   ██║   
 ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝ ╚═════╝ ╚═════╝  ╚═════╝    ╚═╝   
```

![Python](https://img.shields.io/badge/Python-3.6%2B-blue?style=for-the-badge&logo=python&logoColor=white)
![No Dependencies](https://img.shields.io/badge/Dependencies-ZERO-brightgreen?style=for-the-badge)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)

**Network Scanner — Pure Python | Zero external dependencies**

*Discover hosts · Scan ports ·  Grab banners · Detect dangers*

</div>

---

## 📖 What is NetScout?

NetScout is a **pure Python** network scanner that requires **zero external libraries**.  
It runs on any machine with Python 3.6+ installed — no pip, no venv, no setup.

It gives you a full picture of every device on your network:
- Which hosts are alive
- What ports are open
- What services are running
- Whether any dangerous ports are exposed

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔍 **Host Discovery** | Parallel ping sweep across the entire subnet |
| 🚪 **Port Scanning** | Multi-threaded TCP connect scan (up to 200 threads/host) |
| 🏷️ **Service Detection** | 80+ known ports mapped to service names & descriptions |
| 📡 **Banner Grabbing** | Fetches the first response from open services (SSH version, HTTP server...) |
| 🖥️ **Hostname Resolution** | Reverse DNS lookup for each host |
| 📟 **MAC & Vendor** | Reads ARP cache to identify device manufacturer |
| ⚠️ **Danger Detection** | Flags dangerous ports: Docker (2375), Telnet (23), Metasploit (4444), TFTP (69), SNMP (161) |
| 📊 **Summary Report** | Final overview of all hosts, ports, and risks |
| 💾 **Save to File** | Export the full scan report as `.txt` |

---

## 🚀 Quick Start

**No installation needed.**

```bash
# Clone the repo
git clone https://github.com/Alcatord/NetScout.git
cd NetScout

# Run it
python3 netscout.py
```

On Windows:
```cmd
python netscout.py
```

---

## 🖥️ Usage

When you run the script, it will guide you interactively:

```
Enter network [192.168.1.0/24]:     ← press Enter for auto-detected network

Port preset:
  1) Common (top ~1400 ports)  [default]
  2) Fast   (top 100 ports)
  3) Full   (1-65535) — slow!
  4) Custom range
```

### Port Presets

| Preset | Ports Scanned | Speed |
|---|---|---|
| **Fast** | Top 100 common ports | ~5–15 sec |
| **Common** | ~1400 ports (well-known + popular) | ~30–90 sec |
| **Full** | 1–65535 | Several minutes |
| **Custom** | You choose (e.g. `8000-9000`) | Depends |

---

## 📋 Sample Output

```
═══════════════════════════════════════════════════════════════════════
▶  192.168.1.1  (router.local)
   MAC   : a4:c3:f0:xx:xx:xx  Vendor: Apple
═══════════════════════════════════════════════════════════════════════
  PORT    SERVICE        STATUS   DESCRIPTION
  ────────────────────────────────────────────────────────────────
  22      SSH            OPEN     Secure Shell
  ↳ banner: OpenSSH_8.9p1 Ubuntu
  80      HTTP           OPEN     HyperText Transfer Protocol
  443     HTTPS          OPEN     HTTP over TLS/SSL
  23      Telnet         ⚠ DANGER Telnet — unencrypted remote login
  2375    Docker         ⚠ DANGER Docker daemon (UNSECURED)
```

---

## 🛠️ How It Works

```
┌─────────────────────────────────────────────┐
│              NetScout Flow                  │
│                                             │
│  1. Detect local IP & Gateway               │
│  2. Ping Sweep (parallel threads)           │
│       └─→ Live hosts list                   │
│  3. For each live host:                     │
│       ├─→ Reverse DNS lookup                │
│       ├─→ MAC from ARP cache                │
│       ├─→ OUI vendor lookup                 │
│       ├─→ Port scan (parallel threads)      │
│       │     └─→ TCP connect per port        │
│       └─→ Banner grab on open ports         │
│  4. Print detailed per-host report          │
│  5. Print summary + optional file save      │
└─────────────────────────────────────────────┘
```

### Libraries Used (all stdlib)

| Library | Used For |
|---|---|
| `socket` | TCP connect scan, banner grabbing, DNS lookup |
| `subprocess` | Ping, ARP table, gateway detection |
| `threading` | Parallel scanning |
| `concurrent.futures` | ThreadPoolExecutor for host & port scanning |
| `ipaddress` | Network parsing and host enumeration |
| `platform` | Cross-platform ping command selection |

---

## ⚠️ Dangerous Ports Detected

NetScout automatically flags these ports in red:

| Port | Service | Why Dangerous |
|---|---|---|
| `23` | Telnet | Sends credentials in **plaintext** |
| `69` | TFTP | No authentication whatsoever |
| `161` | SNMP | Can expose full device info |
| `2375` | Docker | Remote code execution if exposed |
| `4444` | Metasploit | Default backdoor listener |

---

## ⚖️ Legal Disclaimer

> **Only scan networks you own or have explicit permission to scan.**  
> Unauthorized network scanning may be illegal in your country.  
> This tool is intended for **educational purposes** and **authorized security testing** only.  
> The author is not responsible for any misuse.

---

## 📁 Project Structure

```
NetScout/
├── netscout.py     ← main scanner script
└── README.md       ← this file
```

---

## 🔮 Roadmap

- [ ] OS fingerprinting (TTL-based)
- [ ] UDP port scan
- [ ] JSON/HTML report export
- [ ] CVE lookup per detected service
- [ ] Shodan-style service fingerprinting

---

## 👤 Developer

<div align="center">

**Alcatord (Alca)**

*Cybersecurity · Frontend Dev · Python & C · Web Detective*

[![GitHub](https://img.shields.io/badge/GitHub-Alcatord-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Alcatord)
[![Instagram](https://img.shields.io/badge/Instagram-alca__tord-E4405F?style=for-the-badge&logo=instagram&logoColor=white)](https://instagram.com/alca_tord)

</div>

---

<div align="center">

*Made with 🖤 by [Alcatord](https://github.com/Alcatord)*

</div>
