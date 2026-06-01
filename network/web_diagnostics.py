import time
import socket
import ssl
import requests
from urllib.parse import urlparse
from datetime import datetime
from typing import Dict, Any, Optional
from network.database import Database
from network.alerts import AlertManager
from network.logger import get_logger

logger = get_logger()

class WebDiagnostics:
    """Analyzes HTTP/HTTPS availability, page load speeds, response status, and SSL certificates."""

    def __init__(self, db: Database, alert_mgr: AlertManager):
        self.db = db
        self.alert_mgr = alert_mgr

    def check_website(self, url: str, timeout_sec: float = 5.0) -> Dict[str, Any]:
        """Performs HTTP/HTTPS check, collects response details, and validates SSL parameters."""
        # Standardize URL
        if not url.startswith("http://") and not url.startswith("https://"):
            url = "https://" + url

        results: Dict[str, Any] = {
            "url": url,
            "success": False,
            "status_code": None,
            "response_time_ms": 0.0,
            "ssl_valid": False,
            "ssl_days_left": None,
            "ssl_issuer": "",
            "ssl_expiry": ""
        }

        parsed_url = urlparse(url)
        hostname = parsed_url.hostname or ""

        # Step 1: Send HTTP request
        start_time = time.perf_counter()
        try:
            # We verify the SSL through socket separately, but we still allow requests to follow redirects
            response = requests.get(url, timeout=timeout_sec, verify=True)
            results["status_code"] = response.status_code
            results["response_time_ms"] = (time.perf_counter() - start_time) * 1000.0
            results["success"] = True
            
            # Basic validation: status code is typical HTTP range
            if response.status_code >= 400:
                logger.warning(f"HTTP Server returned error {response.status_code} for URL {url}")
                
        except requests.exceptions.SSLError as e:
            # SSL verification failed in request, but host could still be up
            results["response_time_ms"] = (time.perf_counter() - start_time) * 1000.0
            results["success"] = True
            results["ssl_valid"] = False
            logger.warning(f"SSL verification error for {url}: {e}")
        except Exception as e:
            results["response_time_ms"] = (time.perf_counter() - start_time) * 1000.0
            logger.error(f"HTTP Request failed completely for {url}: {e}")
            self.db.insert_web(url, None, results["response_time_ms"], False, None, "failed")
            self.alert_mgr.check_web(url, False, None, results["response_time_ms"], False, None)
            return results

        # Step 2: Extract SSL certificate if HTTPS
        if url.lower().startswith("https") and hostname:
            try:
                ssl_info = self.get_ssl_details(hostname, parsed_url.port or 443, timeout_sec)
                results.update(ssl_info)
            except Exception as e:
                logger.debug(f"Could not extract SSL details for {hostname}: {e}")
                results["ssl_valid"] = False

        # Step 3: Insert log into DB
        status = "success" if results["success"] and (results["status_code"] and results["status_code"] < 400) else "warning"
        if not results["success"]:
            status = "failed"
            
        self.db.insert_web(
            url=url,
            status_code=results["status_code"],
            response_time_ms=results["response_time_ms"],
            ssl_valid=results["ssl_valid"],
            ssl_expiry=results["ssl_expiry"] or None,
            status=status
        )

        # Step 4: Evaluate alerts
        self.alert_mgr.check_web(
            url=url,
            success=results["success"],
            status_code=results["status_code"],
            response_time_ms=results["response_time_ms"],
            ssl_valid=results["ssl_valid"] if url.lower().startswith("https") else True,
            ssl_days_left=results["ssl_days_left"]
        )

        return results

    def get_ssl_details(self, hostname: str, port: int = 443, timeout_sec: float = 3.0) -> Dict[str, Any]:
        """Establishes a direct socket connection to query peer SSL certificate details."""
        ssl_details = {
            "ssl_valid": False,
            "ssl_days_left": None,
            "ssl_issuer": "",
            "ssl_expiry": ""
        }
        
        context = ssl.create_default_context()
        try:
            with socket.create_connection((hostname, port), timeout=timeout_sec) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    if not cert:
                        return ssl_details
                        
                    ssl_details["ssl_valid"] = True
                    
                    # Parse issuer
                    # e.g., ((('commonName', 'DigiCert SHA2 Secure Server CA'),),)
                    issuer_dict = {}
                    for item in cert.get("issuer", []):
                        for sub_item in item:
                            issuer_dict[sub_item[0]] = sub_item[1]
                    ssl_details["ssl_issuer"] = issuer_dict.get("commonName", issuer_dict.get("organizationName", "Unknown"))
                    
                    # Parse Expiration: "notAfter"
                    # e.g., "May  4 12:00:00 2026 GMT"
                    not_after_str = cert.get("notAfter", "")
                    if not_after_str:
                        # Try parsing standard GMT/UTC format
                        try:
                            expiry_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                        except ValueError:
                            # Try parsing without time zone indicator if needed
                            expiry_dt = datetime.strptime(not_after_str.rsplit(' ', 1)[0], "%b %d %H:%M:%S %Y")
                            
                        ssl_details["ssl_expiry"] = expiry_dt.strftime("%Y-%m-%d %H:%M:%S")
                        
                        # Calculate time delta
                        delta = expiry_dt - datetime.utcnow()
                        ssl_details["ssl_days_left"] = max(0, delta.days)
                        
        except Exception as e:
            logger.debug(f"SSL certificate handshake failed for {hostname}:{port}: {e}")
            
        return ssl_details
