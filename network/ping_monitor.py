import subprocess
import platform
import re
import sys
from typing import Dict, Any, Generator, Optional
from network.database import Database
from network.alerts import AlertManager
from network.logger import get_logger

logger = get_logger()

class PingMonitor:
    """Performs cross-platform ICMP ping monitoring using the host OS ping tool."""

    def __init__(self, db: Database, alert_mgr: AlertManager):
        self.db = db
        self.alert_mgr = alert_mgr

    def ping(self, host: str, count: int = 4, timeout_sec: float = 2.0) -> Dict[str, Any]:
        """Runs a ping check against a host and returns structural metrics."""
        system_platform = platform.system().lower()
        
        # Build command based on operating system
        if system_platform == "windows":
            # Timeout is in milliseconds on Windows
            timeout_ms = int(timeout_sec * 1000)
            cmd = ["ping", "-n", str(count), "-w", str(timeout_ms), host]
        elif system_platform == "darwin":
            # Timeout is in milliseconds on Darwin
            timeout_ms = int(timeout_sec * 1000)
            cmd = ["ping", "-c", str(count), "-W", str(timeout_ms), host]
        else: # Linux/other POSIX
            cmd = ["ping", "-c", str(count), "-W", str(timeout_sec), host]

        logger.debug(f"Running ping command: {' '.join(cmd)}")
        
        results: Dict[str, Any] = {
            "host": host,
            "packets_sent": count,
            "packets_received": 0,
            "packet_loss_pct": 100.0,
            "min_latency_ms": 0.0,
            "avg_latency_ms": 0.0,
            "max_latency_ms": 0.0,
            "success": False
        }
        
        try:
            # Run the system ping process
            process = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout_sec * count + 5.0
            )
            
            output = process.stdout
            logger.debug(f"Ping stdout: {output}")
            
            if process.returncode != 0 and not output:
                # If command exited with failure and there is absolutely no output
                self.db.insert_ping(host, count, 0, 100.0, 0.0, 0.0, 0.0, "failed")
                self.alert_mgr.check_ping(host, 0.0, 100.0)
                return results

            # Parse platform specific output
            if system_platform == "windows":
                results = self._parse_windows_ping(output, host, count)
            else:
                results = self._parse_unix_ping(output, host, count)

            # Insert to DB
            status = "success" if results["success"] else "failed"
            self.db.insert_ping(
                host=host,
                sent=results["packets_sent"],
                received=results["packets_received"],
                loss=results["packet_loss_pct"],
                min_lat=results["min_latency_ms"],
                avg_lat=results["avg_latency_ms"],
                max_lat=results["max_latency_ms"],
                status=status
            )
            
            # Check alerts
            self.alert_mgr.check_ping(host, results["avg_latency_ms"], results["packet_loss_pct"])
            
        except subprocess.TimeoutExpired:
            logger.error(f"Ping process timeout for host: {host}")
            self.db.insert_ping(host, count, 0, 100.0, 0.0, 0.0, 0.0, "failed")
            self.alert_mgr.check_ping(host, 0.0, 100.0)
        except Exception as e:
            logger.error(f"Unexpected exception during ping of {host}: {e}")
            self.db.insert_ping(host, count, 0, 100.0, 0.0, 0.0, 0.0, "failed")
            self.alert_mgr.check_ping(host, 0.0, 100.0)

        return results

    def _parse_windows_ping(self, output: str, host: str, expected_sent: int) -> Dict[str, Any]:
        """Parses stdout of standard Windows ping utility."""
        res = {
            "host": host,
            "packets_sent": expected_sent,
            "packets_received": 0,
            "packet_loss_pct": 100.0,
            "min_latency_ms": 0.0,
            "avg_latency_ms": 0.0,
            "max_latency_ms": 0.0,
            "success": False
        }
        
        # Sent / Received / Lost
        # Example: Packets: Sent = 4, Received = 4, Lost = 0 (0% loss)
        packets_match = re.search(r"Packets:\s+Sent\s+=\s+(\d+),\s+Received\s+=\s+(\d+)", output, re.IGNORECASE)
        if packets_match:
            res["packets_sent"] = int(packets_match.group(1))
            res["packets_received"] = int(packets_match.group(2))
            res["packet_loss_pct"] = float(((res["packets_sent"] - res["packets_received"]) / res["packets_sent"]) * 100.0)
        
        # Latencies
        # Example: Minimum = 12ms, Maximum = 15ms, Average = 13ms
        latency_match = re.search(r"Minimum\s+=\s+(\d+)ms,\s+Maximum\s+=\s+(\d+)ms,\s+Average\s+=\s+(\d+)ms", output, re.IGNORECASE)
        if latency_match:
            res["min_latency_ms"] = float(latency_match.group(1))
            res["max_latency_ms"] = float(latency_match.group(2))
            res["avg_latency_ms"] = float(latency_match.group(3))
            res["success"] = res["packets_received"] > 0
            
        return res

    def _parse_unix_ping(self, output: str, host: str, expected_sent: int) -> Dict[str, Any]:
        """Parses stdout of Unix (Linux/macOS) ping utility."""
        res = {
            "host": host,
            "packets_sent": expected_sent,
            "packets_received": 0,
            "packet_loss_pct": 100.0,
            "min_latency_ms": 0.0,
            "avg_latency_ms": 0.0,
            "max_latency_ms": 0.0,
            "success": False
        }
        
        # Example: 4 packets transmitted, 4 received, 0% packet loss
        packets_match = re.search(r"(\d+)\s+packets\s+transmitted,\s+(\d+)\s+(?:packets\s+)?received", output, re.IGNORECASE)
        if packets_match:
            res["packets_sent"] = int(packets_match.group(1))
            res["packets_received"] = int(packets_match.group(2))
            res["packet_loss_pct"] = float(((res["packets_sent"] - res["packets_received"]) / res["packets_sent"]) * 100.0)

        # Example: rtt min/avg/max/mdev = 12.102/13.401/15.221/1.020 ms
        # round-trip min/avg/max/stddev = 12.102/13.401/15.221/1.020 ms
        latency_match = re.search(r"(?:rtt|round-trip)\s+min/avg/max/(?:mdev|stddev)\s+=\s+([\d\.]+)/([\d\.]+)/([\d\.]+)", output, re.IGNORECASE)
        if latency_match:
            res["min_latency_ms"] = float(latency_match.group(1))
            res["avg_latency_ms"] = float(latency_match.group(2))
            res["max_latency_ms"] = float(latency_match.group(3))
            res["success"] = res["packets_received"] > 0
            
        return res

    def monitor_generator(self, host: str, interval_sec: float = 1.0) -> Generator[Dict[str, Any], None, None]:
        """Generator yielding latency statistics of single-count ping results for streaming dashboards."""
        while True:
            single_ping = self.ping(host, count=1, timeout_sec=interval_sec)
            yield single_ping
