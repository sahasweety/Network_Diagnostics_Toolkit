from typing import Optional, List, Dict, Any
from datetime import datetime
from network.database import Database
from network.logger import get_logger

logger = get_logger()

class AlertManager:
    """Evaluates network performance against thresholds and records active alerts."""

    def __init__(self, db: Database, config: Optional[Dict[str, Any]] = None):
        self.db = db
        self.config = config or {}
        
        # Load thresholds
        ping_cfg = self.config.get("ping", {})
        alerts_cfg = self.config.get("alerts", {})
        web_cfg = self.config.get("web", {})
        
        self.latency_threshold = float(ping_cfg.get("latency_alert_threshold_ms", 150.0))
        self.loss_threshold = float(ping_cfg.get("packet_loss_alert_threshold_pct", 25.0))
        self.dns_threshold = float(alerts_cfg.get("dns_max_response_time_ms", 1000.0))
        self.ssl_warning_days = int(web_cfg.get("ssl_expiry_warning_days", 30))

        # In-memory buffer of active alerts in this session
        self.active_alerts: List[Dict[str, Any]] = []

    def trigger_alert(self, alert_type: str, target: str, message: str, severity: str = "warning") -> None:
        """Records an alert in SQLite database and session memory log."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        alert_record = {
            "timestamp": timestamp,
            "alert_type": alert_type,
            "target": target,
            "message": message,
            "severity": severity
        }
        self.active_alerts.append(alert_record)
        # Keep list bounded
        if len(self.active_alerts) > 100:
            self.active_alerts.pop(0)

        # Write to SQLite
        self.db.insert_alert(alert_type, target, message, severity)
        logger.warning(f"ALERT [{alert_type.upper()}] on {target} ({severity}): {message}")

    def check_ping(self, host: str, avg_latency: float, packet_loss: float) -> None:
        """Evaluates ping statistics to trigger warnings or critical alerts."""
        if packet_loss >= 100.0:
            self.trigger_alert(
                alert_type="host_unreachable",
                target=host,
                message=f"Host is completely unreachable. Packet loss is {packet_loss}%.",
                severity="critical"
            )
        elif packet_loss > self.loss_threshold:
            self.trigger_alert(
                alert_type="high_packet_loss",
                target=host,
                message=f"Elevated packet loss of {packet_loss}% detected (threshold: {self.loss_threshold}%).",
                severity="warning"
            )

        if avg_latency > self.latency_threshold:
            self.trigger_alert(
                alert_type="high_latency",
                target=host,
                message=f"Average latency of {avg_latency:.2f}ms exceeds threshold of {self.latency_threshold}ms.",
                severity="warning"
            )

    def check_dns(self, host: str, record_type: str, success: bool, response_time_ms: float) -> None:
        """Evaluates DNS resolution latency and success status."""
        if not success:
            self.trigger_alert(
                alert_type="dns_failure",
                target=host,
                message=f"DNS resolution failed for record type {record_type}.",
                severity="critical"
            )
        elif response_time_ms > self.dns_threshold:
            self.trigger_alert(
                alert_type="dns_slow_response",
                target=host,
                message=f"DNS query slow: {response_time_ms:.2f}ms (threshold: {self.dns_threshold}ms).",
                severity="warning"
            )

    def check_web(self, url: str, success: bool, status_code: Optional[int], 
                  response_time_ms: float, ssl_valid: bool, ssl_days_left: Optional[int]) -> None:
        """Evaluates web service availability and SSL expiration constraints."""
        if not success:
            self.trigger_alert(
                alert_type="website_offline",
                target=url,
                message="HTTP request failed completely. Host is offline or invalid.",
                severity="critical"
            )
            return

        if status_code and status_code >= 400:
            severity = "critical" if status_code >= 500 else "warning"
            self.trigger_alert(
                alert_type="website_http_error",
                target=url,
                message=f"HTTP Server returned error status code: {status_code}.",
                severity=severity
            )

        if response_time_ms > 2000.0: # Default 2 second threshold for slow page load
            self.trigger_alert(
                alert_type="website_slow_load",
                target=url,
                message=f"Website response is slow: {response_time_ms:.2f}ms.",
                severity="warning"
            )

        if url.lower().startswith("https"):
            if not ssl_valid:
                self.trigger_alert(
                    alert_type="ssl_invalid",
                    target=url,
                    message="SSL/TLS certificate verification failed or cert is self-signed/corrupted.",
                    severity="critical"
                )
            elif ssl_days_left is not None and ssl_days_left <= self.ssl_warning_days:
                severity = "critical" if ssl_days_left <= 7 else "warning"
                self.trigger_alert(
                    alert_type="ssl_expiration_warning",
                    target=url,
                    message=f"SSL certificate expires in {ssl_days_left} days (threshold: {self.ssl_warning_days} days).",
                    severity=severity
                )
