import socket
from typing import List, Dict, Any, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
from network.database import Database
from network.logger import get_logger

logger = get_logger()

# Common port mapping to identify standard services
COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "Microsoft-DS (SMB)",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
    27017: "MongoDB"
}

class PortScanner:
    """Performs fast concurrent port scanning and service detection with banner grabbing capabilities."""

    def __init__(self, db: Database):
        self.db = db

    def grab_banner(self, sock: socket.socket) -> str:
        """Attempts to read a service banner from an active socket connection."""
        try:
            # Set a very short timeout for banner grabbing to not block
            sock.settimeout(1.0)
            
            # For HTTP/HTTPS ports, sending a generic GET request or standard probe is sometimes needed.
            # However, for plain TCP/SSH/FTP, they usually send their banner immediately.
            # Let's perform a simple read first.
            banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            
            # Clean up binary/non-printable characters
            clean_banner = "".join([c for c in banner if c.isprintable() or c in "\n\r\t"])
            return clean_banner[:150]
        except Exception:
            return ""

    def scan_port(self, host: str, port: int, timeout_sec: float = 1.5) -> Dict[str, Any]:
        """Scans a single port on a host and attempts service identification + banner grabbing."""
        result = {
            "port": port,
            "status": "closed",
            "service": COMMON_SERVICES.get(port, "Unknown"),
            "banner": ""
        }
        
        try:
            # Create a TCP socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout_sec)
            
            # Connect
            sock.connect((host, port))
            result["status"] = "open"
            
            # Try to grab banner
            result["banner"] = self.grab_banner(sock)
            sock.close()
            
            # Record open port to Database
            self.db.insert_port_scan(
                target=host,
                port=port,
                status="open",
                service=result["service"],
                banner=result["banner"]
            )
            
        except socket.timeout:
            # Closed or filtered
            pass
        except Exception:
            # Connection refused, unreachable, or DNS error
            pass
            
        return result

    def scan_range(self, host: str, ports: List[int], timeout_sec: float = 1.5, max_workers: int = 100) -> List[Dict[str, Any]]:
        """Scans a list of ports concurrently using thread pool."""
        logger.info(f"Starting port scan on {host} for {len(ports)} ports...")
        open_ports: List[Dict[str, Any]] = []
        
        # Ensure we resolve the host to IP before starting to avoid repeated DNS lookups
        try:
            resolved_ip = socket.gethostbyname(host)
            logger.debug(f"Resolved {host} to {resolved_ip} for port scanning")
        except socket.gaierror as e:
            logger.error(f"Cannot resolve host '{host}': {e}")
            return []

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(self.scan_port, resolved_ip, port, timeout_sec): port 
                for port in ports
            }
            
            for future in as_completed(futures):
                try:
                    res = future.result()
                    # We return the original target name, but report open ports
                    res["host"] = host
                    if res["status"] == "open":
                        open_ports.append(res)
                except Exception as e:
                    port = futures[future]
                    logger.error(f"Port scan exception for port {port}: {e}")
                    
        # Sort open ports for readable presentation
        open_ports.sort(key=lambda x: x["port"])
        logger.info(f"Port scan complete. Found {len(open_ports)} open ports.")
        return open_ports
