import socket
import subprocess
import platform
import time
from typing import Dict, Any, List, Optional
from network.database import Database
from network.alerts import AlertManager
from network.logger import get_logger

logger = get_logger()

class ConnectivityTester:
    """Evaluates connectivity boundaries: TCP sockets, default gateway reachability, and traceroute."""

    def __init__(self, db: Database, alert_mgr: AlertManager):
        self.db = db
        self.alert_mgr = alert_mgr

    def check_internet(self, target: str = "1.1.1.1", port: int = 53, timeout_sec: float = 2.0) -> bool:
        """Verifies if the system has active outbound internet connectivity by doing a TCP connect to a public DNS server."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout_sec)
            sock.connect((target, port))
            sock.close()
            return True
        except Exception as e:
            logger.debug(f"Internet connectivity check failed: {e}")
            return False

    def test_tcp_connection(self, host: str, port: int, timeout_sec: float = 2.0) -> Dict[str, Any]:
        """Tests if a direct TCP connection can be established with a remote socket."""
        result = {
            "host": host,
            "port": port,
            "connected": False,
            "response_time_ms": 0.0
        }
        
        start_time = time.perf_counter()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout_sec)
            sock.connect((host, port))
            sock.close()
            
            result["connected"] = True
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            result["response_time_ms"] = duration_ms
            
        except Exception as e:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            result["response_time_ms"] = duration_ms
            logger.debug(f"TCP socket check to {host}:{port} failed: {e}")
            
        return result

    def check_gateway(self, gateway_ip: Optional[str], timeout_sec: float = 2.0) -> Dict[str, Any]:
        """Tests gateway reachability by pinging or opening a socket if configured."""
        result = {
            "gateway": gateway_ip or "Unknown",
            "reachable": False,
            "response_time_ms": 0.0
        }
        
        if not gateway_ip:
            return result

        system_platform = platform.system().lower()
        if system_platform == "windows":
            cmd = ["ping", "-n", "1", "-w", str(int(timeout_sec * 1000)), gateway_ip]
        else:
            cmd = ["ping", "-c", "1", "-W", str(timeout_sec), gateway_ip]

        start_time = time.perf_counter()
        try:
            process = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout_sec + 2.0
            )
            
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            result["response_time_ms"] = duration_ms
            
            if process.returncode == 0:
                result["reachable"] = True
            else:
                # Fallback: check if we can reach it on common ports
                for port in [53, 80]:
                    if self.test_tcp_connection(gateway_ip, port, timeout_sec=1.0)["connected"]:
                        result["reachable"] = True
                        break
        except Exception as e:
            logger.debug(f"Gateway diagnostics check failed: {e}")
            
        return result

    def traceroute(self, host: str, max_hops: int = 30, timeout_sec: float = 2.0) -> List[Dict[str, Any]]:
        """Performs route reachability tracking (traceroute) using system subprocess tool."""
        hops: List[Dict[str, Any]] = []
        system_platform = platform.system().lower()

        logger.info(f"Initiating traceroute to {host} (max {max_hops} hops)...")

        # Select command based on system
        if system_platform == "windows":
            # -d prevents resolving IPs to names, speeding up the traceroute dramatically
            # -h sets maximum hops
            # -w sets timeout in milliseconds
            cmd = ["tracert", "-d", "-h", str(max_hops), "-w", str(int(timeout_sec * 1000)), host]
        else:
            # -n prevents resolving hostnames, speeding it up
            # -m sets maximum hops
            # -w sets timeout in seconds
            cmd = ["traceroute", "-n", "-m", str(max_hops), "-w", str(int(timeout_sec)), host]

        try:
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            
            # Read stdout line by line to parse hops in real-time
            hop_num = 1
            while True:
                line = process.stdout.readline() if process.stdout else ""
                if not line:
                    break
                
                line = line.strip()
                logger.debug(f"Traceroute raw output: {line}")
                
                # Check for standard hop indices
                # Windows pattern e.g.,   1     1 ms     1 ms     1 ms  192.168.1.1
                # Unix pattern e.g.,  1  192.168.1.1  1.025 ms
                
                parts = line.split()
                if not parts:
                    continue
                    
                # Look for a number at the start of the line or second part
                try:
                    current_hop = int(parts[0])
                except ValueError:
                    try:
                        # Sometimes first token is descriptive header
                        current_hop = int(parts[1])
                    except (ValueError, IndexError):
                        continue

                # Extrapolate IP address and latency
                ip = "Request Timed Out"
                latency = "*"
                
                # Extract IP (IPV4 / IPV6)
                ip_pattern = r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|[a-fA-F0-9:]+)"
                ips_found = re.findall(ip_pattern, line)
                if ips_found:
                    # Ignore standard indices or simple digits extracted
                    valid_ips = [ip for ip in ips_found if ":" in ip or len(ip.split('.')) == 4]
                    if valid_ips:
                        ip = valid_ips[0]

                # Parse latency
                ms_matches = re.findall(r"([\d\.]+)\s*ms", line)
                if ms_matches:
                    # Average of response times
                    latencies = [float(m) for m in ms_matches]
                    latency = f"{sum(latencies)/len(latencies):.2f} ms"
                elif "*" in line:
                    latency = "*"

                hop_record = {
                    "hop": current_hop,
                    "ip": ip,
                    "latency": latency
                }
                hops.append(hop_record)
                hop_num += 1

            process.wait()
            
        except Exception as e:
            logger.error(f"Error executing system traceroute command: {e}")
            
        # Fallback if system traceroute commands fail (e.g. not installed or path issue)
        if not hops:
            logger.warning("Subprocess traceroute produced no output. Running socket-based TCP traceroute simulation.")
            hops = self._socket_tcp_traceroute(host, max_hops, timeout_sec)

        return hops

    def _socket_tcp_traceroute(self, host: str, max_hops: int, timeout_sec: float) -> List[Dict[str, Any]]:
        """Fallback TCP socket-based traceroute using TTL sockets (no raw sockets needed)."""
        hops: List[Dict[str, Any]] = []
        try:
            dest_ip = socket.gethostbyname(host)
        except socket.gaierror:
            return hops

        port = 80 # Standard HTTP port to check socket connection bounds
        
        for ttl in range(1, max_hops + 1):
            hop_record = {
                "hop": ttl,
                "ip": "*",
                "latency": "*"
            }
            
            try:
                # Create TCP socket
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                # Set IP TTL
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                sock.settimeout(timeout_sec)
                
                start_time = time.perf_counter()
                try:
                    sock.connect((dest_ip, port))
                    duration_ms = (time.perf_counter() - start_time) * 1000.0
                    # If connected, we reached the destination
                    hop_record["ip"] = dest_ip
                    hop_record["latency"] = f"{duration_ms:.2f} ms"
                    hops.append(hop_record)
                    sock.close()
                    break
                except socket.timeout:
                    pass
                except socket.error as e:
                    # In TCP traceroute, receiving ICMP TTL expired usually triggers a connection error or reset
                    duration_ms = (time.perf_counter() - start_time) * 1000.0
                    hop_record["latency"] = f"{duration_ms:.2f} ms"
                    # We can try to extract IP if system reports it in exception
                    hop_record["ip"] = "TTL Expired"
                finally:
                    sock.close()
            except Exception:
                pass
                
            hops.append(hop_record)
            # Sleep slightly between probe lines
            time.sleep(0.05)
            
        return hops
