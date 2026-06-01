import argparse
import sys
import yaml
import time
import os
from datetime import datetime
from typing import Dict, Any, List

# Rich console imports
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.align import Align
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.box import ROUNDED, DOUBLE

# Module imports
from network.logger import get_logger
from network.database import Database
from network.alerts import AlertManager
from network.dns_tools import DNSToolkit
from network.ping_monitor import PingMonitor
from network.port_scanner import PortScanner
from network.connectivity import ConnectivityTester
from network.network_info import NetworkInfoModule
from network.web_diagnostics import WebDiagnostics

# Instantiate rich console
console = Console()
logger = get_logger()

def load_config() -> Dict[str, Any]:
    """Loads configuration parameters from config.yaml."""
    config_path = "config.yaml"
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        except Exception as e:
            logger.warning(f"Could not parse config.yaml, using defaults: {e}")
    return {}

def run_dns_cli(dns_tool: DNSToolkit, target: str) -> None:
    """Executes DNS diagnostics and presents clean visual tables."""
    console.print(Panel(f"[bold cyan]DNS Diagnostics[/bold cyan] -> [underline]{target}[/underline]", box=ROUNDED))
    with console.status("[bold yellow]Resolving DNS records...[/bold yellow]", spinner="dots"):
        res = dns_tool.resolve_records(target)
        ptr = dns_tool.reverse_lookup(target) if target.replace('.', '').isdigit() else None
        
    if res["success"]:
        table = Table(title="Resolved DNS Records", box=ROUNDED, header_style="bold magenta")
        table.add_column("Type", style="cyan", justify="center")
        table.add_column("Resolved Value(s)", style="green")
        
        for rtype, values in res["records"].items():
            val_str = ", ".join(values) if values else "[dim red]No record found[/dim red]"
            table.add_row(rtype, val_str)
            
        console.print(table)
        console.print(f"[bold green][+][/bold green] Resolution time: [bold yellow]{res['response_time_ms']:.2f} ms[/bold yellow]\n")
    else:
        console.print("[bold red][-] DNS Resolution failed completely.[/bold red]\n")
        
    if ptr:
        console.print(Panel(f"[bold blue]Reverse DNS (PTR) Lookup Result:[/bold blue]\n"
                            f"IP Address: [green]{ptr['ip']}[/green]\n"
                            f"Hostname: [yellow]{ptr['hostname'] or 'Not Found'}[/yellow]\n"
                            f"Query Time: {ptr['response_time_ms']:.2f} ms", box=ROUNDED))

def run_ping_cli(ping_tool: PingMonitor, target: str) -> None:
    """Executes ping diagnostic and displays continuous monitoring style statistics."""
    console.print(Panel(f"[bold cyan]ICMP Ping Latency Monitor[/bold cyan] -> [underline]{target}[/underline]", box=ROUNDED))
    with console.status(f"[bold yellow]Pinging {target}...[/bold yellow]", spinner="dots"):
        res = ping_tool.ping(target)
        
    if res["success"]:
        table = Table(title=f"Ping Stats for {target}", box=ROUNDED, header_style="bold green")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="yellow", justify="right")
        
        table.add_row("Packets Sent", str(res["packets_sent"]))
        table.add_row("Packets Received", str(res["packets_received"]))
        table.add_row("Packet Loss", f"{res['packet_loss_pct']:.1f}%")
        table.add_row("Minimum Latency", f"{res['min_latency_ms']:.2f} ms")
        table.add_row("Average Latency", f"{res['avg_latency_ms']:.2f} ms")
        table.add_row("Maximum Latency", f"{res['max_latency_ms']:.2f} ms")
        
        console.print(table)
    else:
        console.print(f"[bold red][-] Ping check failed. Host {target} is unreachable.[/bold red]\n")

def run_ports_cli(scanner: PortScanner, target: str, config: Dict[str, Any]) -> None:
    """Runs a port scanner across target ports."""
    ports_to_scan = config.get("port_scanner", {}).get("default_ports", [22, 80, 443])
    timeout = config.get("port_scanner", {}).get("timeout_seconds", 1.5)
    
    console.print(Panel(f"[bold cyan]Port Scanner[/bold cyan] -> [underline]{target}[/underline] (Scanning {len(ports_to_scan)} common ports)", box=ROUNDED))
    with console.status(f"[bold yellow]Scanning ports...[/bold yellow]", spinner="dots"):
        open_ports = scanner.scan_range(target, ports_to_scan, timeout_sec=timeout)
        
    if open_ports:
        table = Table(title=f"Open Ports on {target}", box=ROUNDED, header_style="bold green")
        table.add_column("Port", style="cyan", justify="center")
        table.add_column("Service Name", style="magenta")
        table.add_column("Service Banner", style="yellow")
        
        for p in open_ports:
            banner = p["banner"] if p["banner"] else "[dim white]None[/dim white]"
            table.add_row(str(p["port"]), p["service"], banner)
            
        console.print(table)
    else:
        console.print("[bold red]No open ports detected in the tested range.[/bold red]\n")

def run_web_cli(web_tool: WebDiagnostics, url: str) -> None:
    """Executes website metrics and SSL certificates check."""
    console.print(Panel(f"[bold cyan]Website Availability & SSL Checker[/bold cyan] -> [underline]{url}[/underline]", box=ROUNDED))
    with console.status("[bold yellow]Inspecting web service...[/bold yellow]", spinner="dots"):
        res = web_tool.check_website(url)
        
    if res["success"]:
        table = Table(title="HTTP Response Details", box=ROUNDED, header_style="bold green")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="yellow")
        
        status_str = f"[bold green]{res['status_code']}[/bold green]" if res["status_code"] and res["status_code"] < 400 else f"[bold red]{res['status_code']}[/bold red]"
        table.add_row("HTTP Status Code", status_str)
        table.add_row("Response Time", f"{res['response_time_ms']:.2f} ms")
        
        if url.lower().startswith("https"):
            ssl_status = "[bold green]Valid[/bold green]" if res["ssl_valid"] else "[bold red]Invalid / Expired[/bold red]"
            table.add_row("SSL Verification", ssl_status)
            table.add_row("SSL Issuer Certificate", str(res["ssl_issuer"]))
            table.add_row("SSL Expiry Timestamp", str(res["ssl_expiry"]))
            
            days_str = f"[bold yellow]{res['ssl_days_left']} days left[/bold yellow]" if res["ssl_days_left"] and res["ssl_days_left"] > 14 else f"[bold red]{res['ssl_days_left']} days left[/bold red]"
            table.add_row("SSL Remaining Validity", days_str)
            
        console.print(table)
    else:
        console.print("[bold red][-] HTTP Diagnostic request failed completely. Host is offline.[/bold red]\n")

def run_network_info_cli(info_mod: NetworkInfoModule) -> None:
    """Gathers local host hardware network adapter configuration profiles."""
    console.print(Panel("[bold cyan]Host Network Interface Configurations[/bold cyan]", box=ROUNDED))
    
    with console.status("[bold yellow]Querying host adapter state...[/bold yellow]", spinner="dots"):
        all_info = info_mod.gather_all()
        
    # Overview
    overview_table = Table(title="Host Specifications", box=ROUNDED, header_style="bold magenta")
    overview_table.add_column("Property", style="cyan")
    overview_table.add_column("Value", style="green")
    
    overview_table.add_row("Hostname", all_info["hostname"])
    overview_table.add_row("MAC Address", all_info["mac_address"])
    overview_table.add_row("Local Outbound IP", all_info["local_ip"])
    overview_table.add_row("Public IP Address", all_info["public_ip"])
    overview_table.add_row("Default Gateway IP", all_info["default_gateway"])
    console.print(overview_table)
    
    # Interfaces Table
    iface_table = Table(title="Active Network Interfaces", box=ROUNDED, header_style="bold green")
    iface_table.add_column("Interface Name", style="cyan")
    iface_table.add_column("Link State", style="magenta", justify="center")
    iface_table.add_column("IPv4 Address", style="yellow")
    iface_table.add_column("Netmask", style="white")
    iface_table.add_column("Hardware MAC", style="dim green")
    
    for iface in all_info["interfaces"]:
        state = "[bold green]UP[/bold green]" if iface["is_up"] else "[bold red]DOWN[/bold red]"
        iface_table.add_row(
            iface["interface"],
            state,
            iface["ipv4"] or "[dim]N/A[/dim]",
            iface["netmask"] or "[dim]N/A[/dim]",
            iface["mac"] or "[dim]N/A[/dim]"
        )
    console.print(iface_table)

# ----------------- DASHBOARD PANEL GENERATORS -----------------

def create_dashboard_layout() -> Layout:
    """Builds a beautiful 3-pane layout for our real-time network TUI."""
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="body"),
        Layout(name="footer", size=3)
    )
    
    layout["body"].split_row(
        Layout(name="left_pane", ratio=1),
        Layout(name="right_pane", ratio=1)
    )
    
    layout["left_pane"].split_column(
        Layout(name="connectivity_status", ratio=2),
        Layout(name="latency_metrics", ratio=3)
    )
    
    layout["right_pane"].split_column(
        Layout(name="open_ports", ratio=2),
        Layout(name="active_alerts", ratio=3)
    )
    
    return layout

def populate_dashboard(
    layout: Layout,
    ping_tool: PingMonitor,
    dns_tool: DNSToolkit,
    conn_tester: ConnectivityTester,
    info_mod: NetworkInfoModule,
    scanner: PortScanner,
    alert_mgr: AlertManager,
    db: Database,
    config: Dict[str, Any]
) -> None:
    """Updates the layout elements with dynamic network diagnostic statistics."""
    # Read targets from config
    ping_target = config.get("ping", {}).get("default_host", "google.com")
    
    # 1. Gather stats
    local_gateway = info_mod.get_gateway_info()
    internet_up = conn_tester.check_internet()
    gateway_up = conn_tester.check_gateway(local_gateway, timeout_sec=0.5)["reachable"] if local_gateway != "Unknown" else False
    
    dns_res = dns_tool.resolve_records(ping_target)
    ping_res = ping_tool.ping(ping_target, count=1, timeout_sec=1.0)
    
    # Load past database logs for rendering history
    history = db.get_all_history()
    recent_alerts = history.get("alerts", [])[:5]
    open_ports_logged = history.get("port_scans", [])
    open_ports_filtered = [p for p in open_ports_logged if p["status"] == "open"][:5]

    # --- Header Panel ---
    header_text = Text(f"⚡ NETWORK DIAGNOSTICS CONTROL CENTER ⚡", style="bold cyan", justify="center")
    layout["header"].update(Panel(header_text, style="cyan", box=DOUBLE))
    
    # --- Connectivity Status Panel (Left Top) ---
    conn_table = Table.grid(padding=1)
    conn_table.add_column(style="bold white")
    conn_table.add_column()
    
    net_status = "[bold green]ONLINE[/bold green]" if internet_up else "[bold red]OFFLINE[/bold red]"
    gate_status = "[bold green]REACHABLE[/bold green]" if gateway_up else "[bold red]UNREACHABLE / UNKNOWN[/bold red]"
    dns_status = "[bold green]RESOLVED[/bold green]" if dns_res["success"] else "[bold red]RESOLUTION FAILURE[/bold red]"
    
    conn_table.add_row("Internet Status:", net_status)
    conn_table.add_row("Default Gateway IP:", f"[yellow]{local_gateway}[/yellow] ({gate_status})")
    conn_table.add_row("DNS Server Check:", f"[magenta]{ping_target}[/magenta] ({dns_status})")
    
    layout["connectivity_status"].update(Panel(
        Align.center(conn_table, vertical="middle"), 
        title="[bold cyan]Core Connectivity Status[/bold cyan]",
        box=ROUNDED
    ))
    
    # --- Latency Metrics Panel (Left Bottom) ---
    latency_table = Table.grid(padding=1)
    latency_table.add_column(style="bold white")
    latency_table.add_column()
    
    if ping_res["success"]:
        latency_val = f"[bold green]{ping_res['avg_latency_ms']:.2f} ms[/bold green]"
        loss_val = f"[bold white]{ping_res['packet_loss_pct']:.0f}%[/bold white]"
    else:
        latency_val = "[bold red]TIMEOUT[/bold red]"
        loss_val = "[bold red]100% (Offline)[/bold red]"
        
    latency_table.add_row("Ping Target Host:", f"[yellow]{ping_target}[/yellow]")
    latency_table.add_row("Current Round-Trip Latency:", latency_val)
    latency_table.add_row("Standard Packet Loss:", loss_val)
    
    # Render mini-chart representation of past pings
    past_pings = history.get("pings", [])[:10]
    mini_chart = ""
    for p in reversed(past_pings):
        lat = p.get("avg_latency_ms", 0.0)
        if p.get("status") != "success":
            mini_chart += "[bold red]x[/bold red] "
        elif lat < 50.0:
            mini_chart += "[bold green]■[/bold green] "
        elif lat < 120.0:
            mini_chart += "[bold yellow]■[/bold yellow] "
        else:
            mini_chart += "[bold orange3]■[/bold orange3] "
            
    latency_table.add_row("Recent Latency Trend:", mini_chart or "[dim]Waiting for data...[/dim]")
    
    layout["latency_metrics"].update(Panel(
        Align.center(latency_table, vertical="middle"),
        title="[bold cyan]Latency statistics (ICMP Pings)[/bold cyan]",
        box=ROUNDED
    ))
    
    # --- Open Ports Panel (Right Top) ---
    ports_table = Table(box=ROUNDED, expand=True, header_style="bold magenta")
    ports_table.add_column("Host Target", style="cyan")
    ports_table.add_column("Port", style="yellow")
    ports_table.add_column("Service Identified", style="green")
    
    if open_ports_filtered:
        for p in open_ports_filtered:
            ports_table.add_row(p["target"], str(p["port"]), p["service"])
    else:
        ports_table.add_row("[dim]None[/dim]", "[dim]N/A[/dim]", "[dim]Run a port scan to populate[/dim]")
        
    layout["open_ports"].update(Panel(
        ports_table,
        title="[bold cyan]Open Ports Detected[/bold cyan]",
        box=ROUNDED
    ))
    
    # --- Alerts Panel (Right Bottom) ---
    alerts_table = Table(box=ROUNDED, expand=True, header_style="bold red")
    alerts_table.add_column("Timestamp", style="dim white", width=10)
    alerts_table.add_column("Device/Target", style="cyan", width=15)
    alerts_table.add_column("Alert Event Message", style="yellow")
    
    if recent_alerts:
        for a in recent_alerts:
            sev_color = "red" if a["severity"] == "critical" else "orange3"
            msg = f"[{sev_color}]{a['message']}[/{sev_color}]"
            alerts_table.add_row(
                a["timestamp"].split()[-1] if " " in a["timestamp"] else a["timestamp"],
                a["target"],
                msg
            )
    else:
        alerts_table.add_row("", "[bold green]Normal[/bold green]", "All diagnostics are operating normally.")
        
    layout["active_alerts"].update(Panel(
        alerts_table,
        title="[bold red]System Event Alerts[/bold red]",
        box=ROUNDED
    ))
    
    # --- Footer Panel ---
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    footer_text = Text(f"Last Refresh: {now}  |  Press Ctrl+C to Quit Dashboard Mode", style="dim italic green", justify="center")
    layout["footer"].update(Panel(footer_text, style="green", box=ROUNDED))

# ----------------- MAIN RUNNER -----------------

def main() -> None:
    """Standard CLI entry parser parsing user flags and dispatching routines."""
    parser = argparse.ArgumentParser(
        description="Network Diagnostics Toolkit - Production Grade Resume & Portfolio Project",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python diagnostics.py --dashboard
  python diagnostics.py --ping google.com
  python diagnostics.py --dns google.com
  python diagnostics.py --ports google.com
  python diagnostics.py --website https://example.com
  python diagnostics.py --network-info
  python diagnostics.py --export json
        """
    )
    
    parser.add_argument("--dashboard", action="store_true", help="Launch interactive Rich-based live terminal dashboard")
    parser.add_argument("--ping", type=str, metavar="HOST", help="Ping target host to analyze latency stats")
    parser.add_argument("--dns", type=str, metavar="DOMAIN", help="Perform DNS lookup on common record types (A, AAAA, CNAME, etc.)")
    parser.add_argument("--ports", type=str, metavar="HOST", help="Perform concurrent TCP port scanning with banner grabbing")
    parser.add_argument("--website", type=str, metavar="URL", help="Check website server HTTP response and SSL validity")
    parser.add_argument("--network-info", action="store_true", help="Display local network interfaces and configurations")
    parser.add_argument("--export", type=str, choices=["json", "csv", "txt"], help="Export local SQLite diagnostics logs to reports")
    
    args = parser.parse_args()
    
    # Load configuration
    config = load_config()
    db_path = config.get("database", {}).get("db_path", "database/diagnostics.db")
    
    # Initialize Core Classes
    db = Database(db_path)
    alert_mgr = AlertManager(db, config)
    dns_tool = DNSToolkit(db, alert_mgr)
    ping_tool = PingMonitor(db, alert_mgr)
    scanner = PortScanner(db)
    conn_tester = ConnectivityTester(db, alert_mgr)
    info_mod = NetworkInfoModule()
    web_tool = WebDiagnostics(db, alert_mgr)
    
    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(0)

    # Launch dashboard mode
    if args.dashboard:
        layout = create_dashboard_layout()
        console.print("[bold yellow]Initializing Terminal dashboard monitor...[/bold yellow]")
        
        try:
            with Live(layout, refresh_per_second=0.5, screen=True) as live:
                while True:
                    populate_dashboard(
                        layout=layout,
                        ping_tool=ping_tool,
                        dns_tool=dns_tool,
                        conn_tester=conn_tester,
                        info_mod=info_mod,
                        scanner=scanner,
                        alert_mgr=alert_mgr,
                        db=db,
                        config=config
                    )
                    time.sleep(2.0)
        except KeyboardInterrupt:
            console.print("\n[bold green]Dashboard shut down successfully. Goodbye![/bold green]\n")
            sys.exit(0)

    # Process CLI diagnostics flags
    if args.ping:
        run_ping_cli(ping_tool, args.ping)
        
    if args.dns:
        run_dns_cli(dns_tool, args.dns)
        
    if args.ports:
        run_ports_cli(scanner, args.ports, config)
        
    if args.website:
        run_web_cli(web_tool, args.website)
        
    if args.network_info:
        run_network_info_cli(info_mod)
        
    if args.export:
        console.print(f"[bold yellow]Exporting SQLite log history to {args.export}...[/bold yellow]")
        try:
            path = db.export_data(args.export)
            console.print(f"[bold green][+][/bold green] Exported diagnostics data path: [underline]{path}[/underline]")
        except Exception as e:
            console.print(f"[bold red][-] Failed to export data: {e}[/bold red]")

if __name__ == "__main__":
    main()
