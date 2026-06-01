import time
import socket
from typing import Dict, Any, List, Optional
import dns.resolver
from network.database import Database
from network.alerts import AlertManager
from network.logger import get_logger

logger = get_logger()

class DNSToolkit:
    """Provides tools for checking and analyzing DNS queries, records, and resolution metrics."""

    def __init__(self, db: Database, alert_mgr: AlertManager):
        self.db = db
        self.alert_mgr = alert_mgr

    def resolve_records(self, domain: str) -> Dict[str, Any]:
        """Resolves common DNS records (A, AAAA, MX, NS, CNAME) and measures response time."""
        results: Dict[str, Any] = {
            "domain": domain,
            "success": False,
            "response_time_ms": 0.0,
            "records": {}
        }
        
        record_types = ["A", "AAAA", "MX", "NS", "CNAME"]
        start_time = time.perf_counter()
        
        try:
            # Configure a resolver instance
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2.0
            resolver.lifetime = 2.0
            
            success_count = 0
            for rtype in record_types:
                try:
                    answers = resolver.resolve(domain, rtype)
                    records_found = []
                    for rdata in answers:
                        if rtype == "MX":
                            records_found.append(f"{rdata.preference} {rdata.exchange.to_text().rstrip('.')}")
                        elif rtype in ["NS", "CNAME"]:
                            records_found.append(rdata.to_text().rstrip('.'))
                        else:
                            records_found.append(rdata.to_text())
                    
                    if records_found:
                        results["records"][rtype] = records_found
                        success_count += 1
                except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                    results["records"][rtype] = []
                except Exception as e:
                    logger.debug(f"Error checking DNS record {rtype} for {domain}: {e}")
                    results["records"][rtype] = []

            duration_ms = (time.perf_counter() - start_time) * 1000.0
            results["response_time_ms"] = duration_ms
            
            # If we retrieved at least one type of record, resolution is a success
            if success_count > 0 or "A" in results["records"] and results["records"]["A"]:
                results["success"] = True
                status = "success"
            else:
                status = "failed"
            
            # Log results in database
            self.db.insert_dns(domain, "MULTI", [f"{k}:{v}" for k, v in results["records"].items()], duration_ms, status)
            
            # Trigger alerts if necessary
            self.alert_mgr.check_dns(domain, "MULTI", results["success"], duration_ms)
            
        except Exception as e:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            results["response_time_ms"] = duration_ms
            logger.error(f"DNS Resolution exception for {domain}: {e}")
            self.db.insert_dns(domain, "MULTI", [], duration_ms, "failed")
            self.alert_mgr.check_dns(domain, "MULTI", False, duration_ms)

        return results

    def reverse_lookup(self, ip_address: str) -> Dict[str, Any]:
        """Performs a reverse DNS lookup to find hostnames associated with an IP address."""
        results = {
            "ip": ip_address,
            "hostname": "",
            "success": False,
            "response_time_ms": 0.0
        }
        
        start_time = time.perf_counter()
        try:
            hostname, _, _ = socket.gethostbyaddr(ip_address)
            results["hostname"] = hostname
            results["success"] = True
            status = "success"
        except socket.herror as e:
            logger.debug(f"Reverse lookup host not found error for {ip_address}: {e}")
            status = "not_found"
        except Exception as e:
            logger.error(f"Error during reverse lookup of {ip_address}: {e}")
            status = "error"
            
        duration_ms = (time.perf_counter() - start_time) * 1000.0
        results["response_time_ms"] = duration_ms
        
        # Save to DB
        resolved = [results["hostname"]] if results["hostname"] else []
        self.db.insert_dns(ip_address, "PTR", resolved, duration_ms, status)
        
        return results
