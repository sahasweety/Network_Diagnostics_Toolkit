# Network Diagnostics Toolkit

[![Python Version](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Build Status](https://img.shields.io/badge/Tests-Passing-brightgreen.svg)](tests/)

A professional, enterprise-grade command-line interface and real-time terminal dashboard designed to diagnose host systems, local routers, public name resolution layers, website targets, and overall network infrastructure. Built to showcase clean socket programming, robust cross-platform subprocess handling, asynchronous/concurrent worker execution, persistent data storage via SQLite, and modern HSL Hued interactive terminal layouts.

---

## 🎨 Visual Preview

*An interactive, state-of-the-art terminal user interface built with Rich. Displays real-time metrics, active interfaces, custom target pings, host alerts, and open ports.*

```
⚡ NETWORK DIAGNOSTICS CONTROL CENTER ⚡
┌───────────────────────────────── Core Connectivity Status ──────────────────────────────────┐
│  Internet Status: ONLINE                                                                    │
│  Default Gateway IP: 192.168.1.1 (REACHABLE)                                                │
│  DNS Server Check: google.com (RESOLVED)                                                    │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
┌─────────────────────────────── Latency statistics (ICMP Pings) ─────────────────────────────┐
│  Ping Target Host: google.com                                                                │
│  Current Round-Trip Latency: 12.10 ms                                                       │
│  Standard Packet Loss: 0%                                                                   │
│  Recent Latency Trend: ■ ■ ■ ■ ■ ■ ■ ■ ■ ■                                                  │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
┌─────────────────────────────────── System Event Alerts ─────────────────────────────────────┐
│  [Normal] All diagnostics are operating normally.                                           │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## ✨ Core Features

### 1. DNS Diagnostics
* Resolves **A, AAAA, MX, NS, and CNAME** record values concurrently.
* Performs **Reverse DNS Lookup (PTR)** queries.
* Captures high-precision DNS resolution response times in milliseconds.

### 2. Ping & Latency Monitoring
* Run ICMP ping checks dynamically parsed on **Windows, macOS, and Linux**.
* Does **not require Administrator/Root permissions** due to standard OS subprocess wrapping.
* Tracks maximum, minimum, average latency, and packet loss percentages.

### 3. Port Scanner
* High-velocity concurrent TCP port scanning powered by a thread pool (`ThreadPoolExecutor`).
* Standard service identification mapped from standard networking databases.
* Performs socket-level **Banner Grabbing** to detect underlying application servers.

### 4. Connectivity Testing
* Performs TCP handshake checks to remote targets.
* Validates gateway reachability.
* Cross-platform **Traceroute** with standard fallback logic to analyze network path routing.

### 5. Host Network Information
* Captures machine hostname, MAC addresses, and active interfaces.
* Leverages standard OS hooks to parse default outbound route configurations.
* Safely resolves private local IPs and queries public IPs via external secure gateways.

### 6. Website & SSL Analysis
* Analyzes HTTP/HTTPS endpoints, capturing response latency and statuses.
* Connects directly via SSL sockets to inspect cryptographic peer parameters.
* Resolves SSL issuer certificate names and alerts on **upcoming SSL expirations**.

### 7. SQLite Storage & Report Generator
* Logs all pings, DNS actions, port scans, website checks, and triggered alerts.
* Instantly exports full historical databases to structured formats: **JSON, CSV, or formatted TXT**.

---

## 🛠️ Technology Stack

* **Python 3.10+** (Core programming language, fully typed, docstring annotated)
* **dnspython** (Comprehensive DNS lookup wrapper)
* **requests** (Synchronous HTTP requests and public endpoint checking)
* **psutil** (Hardware and adapter interface statistics querying)
* **pyyaml** (Configuration management)
* **pytest** (Comprehensive unit test environment)
* **sqlite3** (Built-in high-performance file persistence)

---

## 🚀 Getting Started

### 1. Prerequisite Installation
Ensure you have Python 3.10+ installed. Clone this repository and run the installation script:

```bash
pip install -r requirements.txt
```

### 2. Basic Configuration
Configure threshold limits and default ping targets in the `config.yaml` file located in the root of the workspace.

---

## 💻 CLI Command Manual

```bash
# 1. Launch the interactive real-time terminal dashboard TUI
python diagnostics.py --dashboard

# 2. Query system network interfaces, MAC addresses, and IP properties
python diagnostics.py --network-info

# 3. Perform basic ping statistics on a host
python diagnostics.py --ping google.com

# 4. Resolve domain name records (A, AAAA, MX, NS, CNAME)
python diagnostics.py --dns google.com

# 5. Scan a host for open ports and service banners
python diagnostics.py --ports google.com

# 6. Analyze HTTP availability and certificate verification parameters
python diagnostics.py --website https://example.com

# 7. Export diagnostics history from SQLite to JSON, CSV, or TXT
python diagnostics.py --export json
python diagnostics.py --export csv
python diagnostics.py --export txt
```

---

## 🧪 Running Unit Tests

This project includes a comprehensive mock-driven unit testing suite verifying all logic engines instantly without executing slow, live internet lookups. Run using:

```bash
python -m pytest
```

---

## 📂 Project Structure

```
network-diagnostics-toolkit/
│
├── network/
│   ├── __init__.py
│   ├── dns_tools.py          # A/AAAA/MX/NS lookup, reverse query
│   ├── ping_monitor.py       # Cross-platform ping parser
│   ├── port_scanner.py       # Concurrent port scans, banner grabs
│   ├── connectivity.py       # TCP checks, Gateway, Traceroute
│   ├── network_info.py       # Hardware MAC, public IP, Interfaces
│   ├── web_diagnostics.py    # Website response, SSL certificate validity
│   ├── alerts.py             # Performance threshold evaluation
│   ├── database.py           # SQLite connection log manager
│   └── logger.py             # Custom dual Console/File logging
│
├── database/                 # Dynamic sqlite database target
├── reports/                  # JSON, CSV, TXT exports
├── tests/                    # Fully functional unit tests
├── docs/                     # Architectural documents
├── screenshots/              # Portfolio image assets
│
├── diagnostics.py            # Main entry script and Rich dashboard
├── config.yaml               # Alert limits and defaults configuration
├── requirements.txt          # Python external libraries
├── LICENSE                   # Open source MIT License
└── README.md
```

---

## 📄 License
This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
