# Toolkit Architecture

This document describes the architectural layout and details of the **Network Diagnostics Toolkit**.

## Component Flow

```mermaid
graph TD
    CLI[diagnostics.py CLI / TUI] -->|Queries| DNS[network/dns_tools.py]
    CLI -->|Pings| PING[network/ping_monitor.py]
    CLI -->|Scans TCP| SCAN[network/port_scanner.py]
    CLI -->|Checks HTTP/SSL| WEB[network/web_diagnostics.py]
    CLI -->|Resolves Interfaces| INFO[network/network_info.py]
    CLI -->|Tests Routes| CONN[network/connectivity.py]
    
    DNS -->|Logs| DB[network/database.py]
    PING -->|Logs| DB
    SCAN -->|Logs| DB
    WEB -->|Logs| DB
    
    DNS -->|Triggers| ALERTS[network/alerts.py]
    PING -->|Triggers| ALERTS
    WEB -->|Triggers| ALERTS
    ALERTS -->|Persists Alerts| DB
```

## Architectural Decisons

1. **Subprocess Ping Wrapping**: Direct ICMP sockets normally require administrator/root privileges on most systems. To make the toolkit run flawlessly cross-platform without admin permissions (important for recruiter review and local testing), the toolkit spawns standard operating system subprocesses and parses their command line stdout.
2. **Synchronous Core with Concurrent Scans**: Heavy network operations like port scanning of 100+ ports run concurrently using thread pool executors, keeping the TUI responsive and operations extremely fast.
3. **Structured SQLite Logging**: The sqlite database stores history of all actions, enabling automated diagnostic trend graphs and quick data reports.
