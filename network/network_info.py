import socket
import uuid
import platform
import subprocess
import re
import psutil
import requests
from typing import Dict, Any, List, Optional
from network.logger import get_logger

logger = get_logger()

class NetworkInfoModule:
    """Discovers host network specifications: public/private IPs, interfaces, and routes."""

    @staticmethod
    def get_hostname() -> str:
        """Retrieves the local system hostname."""
        try:
            return socket.gethostname()
        except Exception as e:
            logger.error(f"Failed to read hostname: {e}")
            return "Unknown"

    @staticmethod
    def get_local_ip() -> str:
        """Determines the primary outbound local IPv4 address by opening a dummy UDP socket."""
        try:
            # We don't actually send packets but it forces the OS to pick an outbound interface/IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            return local_ip
        except Exception:
            # Fallback
            try:
                return socket.gethostbyname(socket.gethostname())
            except Exception as e:
                logger.error(f"Failed to retrieve primary local IP: {e}")
                return "127.0.0.1"

    @staticmethod
    def get_public_ip(timeout_sec: float = 3.0) -> str:
        """Retrieves public IPv4 address using secure and reliable external APIs."""
        urls = ["https://api.ipify.org", "https://ifconfig.me/ip", "https://ipinfo.io/ip"]
        for url in urls:
            try:
                response = requests.get(url, timeout=timeout_sec)
                if response.status_code == 200:
                    ip = response.text.strip()
                    # Basic validation of IPv4 address
                    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
                        return ip
            except Exception as e:
                logger.debug(f"Public IP request failed for {url}: {e}")
        return "Offline / Unknown"

    @staticmethod
    def get_mac_address() -> str:
        """Determines the primary active network interface's hardware MAC address."""
        try:
            # Format standard raw integers to readable MAC string
            node = uuid.getnode()
            mac_str = ":".join(re.findall("..", "%012x" % node))
            return mac_str.upper()
        except Exception as e:
            logger.error(f"Failed to read hardware MAC address: {e}")
            return "00:00:00:00:00:00"

    @staticmethod
    def get_network_interfaces() -> List[Dict[str, Any]]:
        """Gathers list of physical/virtual network adapters, their link states, and addresses."""
        interfaces_list: List[Dict[str, Any]] = []
        try:
            net_addrs = psutil.net_if_addrs()
            net_stats = psutil.net_if_stats()
            
            for iface_name, addrs in net_addrs.items():
                iface_info = {
                    "interface": iface_name,
                    "is_up": False,
                    "speed_mb": 0,
                    "ipv4": "",
                    "ipv6": "",
                    "mac": "",
                    "netmask": ""
                }
                
                # Fetch state metrics
                if iface_name in net_stats:
                    stats = net_stats[iface_name]
                    iface_info["is_up"] = stats.isup
                    iface_info["speed_mb"] = stats.speed
                    
                # Inspect address configurations
                for addr in addrs:
                    if addr.family == socket.AF_INET: # IPv4
                        iface_info["ipv4"] = addr.address
                        iface_info["netmask"] = addr.netmask or ""
                    elif addr.family == socket.AF_INET6: # IPv6
                        iface_info["ipv6"] = addr.address.split('%')[0] # strip interface scope indices
                    elif addr.family in [getattr(socket, "AF_LINK", -1), -1] or "hwaddr" in str(addr.family).lower():
                        iface_info["mac"] = addr.address.upper()
                        
                interfaces_list.append(iface_info)
        except Exception as e:
            logger.error(f"Failed to enumerate network interfaces: {e}")
            
        return interfaces_list

    @staticmethod
    def get_gateway_info() -> str:
        """Extracts the default gateway IP address using cross-platform route tools."""
        system_platform = platform.system().lower()
        
        try:
            if system_platform == "windows":
                # Parse 'route print' command output
                # Example line: 0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.100     25
                output = subprocess.check_output(["route", "print", "0.0.0.0"], text=True)
                for line in output.splitlines():
                    line = line.strip()
                    if line.startswith("0.0.0.0"):
                        parts = line.split()
                        if len(parts) >= 3:
                            # Typically the third parameter is the gateway
                            if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", parts[2]):
                                return parts[2]
            elif system_platform == "darwin":
                # Parse macOS netstat -rn output
                # Example: default            192.168.1.1        UGSc           en0
                output = subprocess.check_output(["netstat", "-rn"], text=True)
                for line in output.splitlines():
                    if line.strip().startswith("default"):
                        parts = line.split()
                        if len(parts) >= 2:
                            if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", parts[1]):
                                return parts[1]
            else: # Linux
                # Parse /proc/net/route or use ip route
                # Example line: default via 192.168.1.1 dev eth0 proto dhcp metric 100
                try:
                    output = subprocess.check_output(["ip", "route", "show", "default"], text=True)
                    match = re.search(r"via\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", output)
                    if match:
                        return match.group(1)
                except Exception:
                    # Fallback to parsing /proc/net/route
                    if os.path.exists("/proc/net/route"):
                        with open("/proc/net/route", "r") as f:
                            for line in f:
                                parts = line.split()
                                if len(parts) >= 3 and parts[1] == "00000000": # default route
                                    # Hex representation of gateway
                                    gateway_hex = parts[2]
                                    gateway_ips = [
                                        str(int(gateway_hex[i:i+2], 16)) 
                                        for i in range(6, -1, -2)
                                    ]
                                    return ".".join(gateway_ips)
        except Exception as e:
            logger.debug(f"Failed to read default gateway: {e}")
            
        return "Unknown"

    def gather_all(self) -> Dict[str, Any]:
        """Assembles unified metadata payload of this host's network state."""
        return {
            "hostname": self.get_hostname(),
            "local_ip": self.get_local_ip(),
            "public_ip": self.get_public_ip(),
            "mac_address": self.get_mac_address(),
            "default_gateway": self.get_gateway_info(),
            "interfaces": self.get_network_interfaces()
        }
