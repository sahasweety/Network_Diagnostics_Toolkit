import sqlite3
import os
import json
import csv
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime
from network.logger import get_logger

logger = get_logger()

class Database:
    """Manages the SQLite database operations for persistence of network diagnostics history."""

    def __init__(self, db_path: str = "database/diagnostics.db"):
        self.db_path = db_path
        # Ensure database directory exists
        db_dir = os.path.dirname(os.path.abspath(db_path))
        os.makedirs(db_dir, exist_ok=True)
        self._initialize_db()

    def _get_connection(self) -> sqlite3.Connection:
        """Returns a standard SQLite connection."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _initialize_db(self) -> None:
        """Initializes tables if they do not exist."""
        queries = [
            """
            CREATE TABLE IF NOT EXISTS pings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                host TEXT NOT NULL,
                packets_sent INTEGER,
                packets_received INTEGER,
                packet_loss_pct REAL,
                min_latency_ms REAL,
                avg_latency_ms REAL,
                max_latency_ms REAL,
                status TEXT
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS dns_lookups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                query_host TEXT NOT NULL,
                record_type TEXT NOT NULL,
                resolved_values TEXT,
                response_time_ms REAL,
                status TEXT
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS port_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                target TEXT NOT NULL,
                port INTEGER NOT NULL,
                status TEXT NOT NULL,
                service TEXT,
                banner TEXT
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS web_diagnostics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                url TEXT NOT NULL,
                status_code INTEGER,
                response_time_ms REAL,
                ssl_valid INTEGER,
                ssl_expiry TEXT,
                status TEXT
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                alert_type TEXT NOT NULL,
                target TEXT NOT NULL,
                message TEXT NOT NULL,
                severity TEXT NOT NULL
            );
            """
        ]
        
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                for q in queries:
                    cursor.execute(q)
                conn.commit()
            logger.debug(f"SQLite Database initialized successfully at: {self.db_path}")
        except sqlite3.Error as e:
            logger.error(f"Failed to initialize SQLite Database: {e}")
            raise

    def insert_ping(self, host: str, sent: int, received: int, loss: float, 
                    min_lat: float, avg_lat: float, max_lat: float, status: str) -> int:
        """Inserts a ping diagnostics log entry."""
        query = """
            INSERT INTO pings (host, packets_sent, packets_received, packet_loss_pct, min_latency_ms, avg_latency_ms, max_latency_ms, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (host, sent, received, loss, min_lat, avg_lat, max_lat, status))
                conn.commit()
                return cursor.lastrowid or 0
        except sqlite3.Error as e:
            logger.error(f"Error inserting ping log for {host}: {e}")
            return 0

    def insert_dns(self, query_host: str, record_type: str, resolved_values: List[str], 
                   response_time_ms: float, status: str) -> int:
        """Inserts a DNS resolution diagnostics entry."""
        query = """
            INSERT INTO dns_lookups (query_host, record_type, resolved_values, response_time_ms, status)
            VALUES (?, ?, ?, ?, ?)
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (query_host, record_type, json.dumps(resolved_values), response_time_ms, status))
                conn.commit()
                return cursor.lastrowid or 0
        except sqlite3.Error as e:
            logger.error(f"Error inserting DNS log for {query_host}: {e}")
            return 0

    def insert_port_scan(self, target: str, port: int, status: str, 
                         service: Optional[str], banner: Optional[str]) -> int:
        """Inserts a port scanning result log entry."""
        query = """
            INSERT INTO port_scans (target, port, status, service, banner)
            VALUES (?, ?, ?, ?, ?)
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (target, port, status, service, banner))
                conn.commit()
                return cursor.lastrowid or 0
        except sqlite3.Error as e:
            logger.error(f"Error inserting Port Scan log for {target}:{port}: {e}")
            return 0

    def insert_web(self, url: str, status_code: Optional[int], response_time_ms: float, 
                   ssl_valid: bool, ssl_expiry: Optional[str], status: str) -> int:
        """Inserts website diagnostics log entry."""
        query = """
            INSERT INTO web_diagnostics (url, status_code, response_time_ms, ssl_valid, ssl_expiry, status)
            VALUES (?, ?, ?, ?, ?, ?)
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (url, status_code, response_time_ms, 1 if ssl_valid else 0, ssl_expiry, status))
                conn.commit()
                return cursor.lastrowid or 0
        except sqlite3.Error as e:
            logger.error(f"Error inserting Website log for {url}: {e}")
            return 0

    def insert_alert(self, alert_type: str, target: str, message: str, severity: str = "warning") -> int:
        """Inserts system triggered alert entry."""
        query = """
            INSERT INTO alerts (alert_type, target, message, severity)
            VALUES (?, ?, ?, ?)
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (alert_type, target, message, severity))
                conn.commit()
                return cursor.lastrowid or 0
        except sqlite3.Error as e:
            logger.error(f"Error inserting alert for {target}: {e}")
            return 0

    def get_all_history(self) -> Dict[str, List[Dict[str, Any]]]:
        """Fetches all diagnostics log rows from all tables."""
        history = {}
        tables = ["pings", "dns_lookups", "port_scans", "web_diagnostics", "alerts"]
        
        try:
            with self._get_connection() as conn:
                for table in tables:
                    cursor = conn.cursor()
                    cursor.execute(f"SELECT * FROM {table} ORDER BY timestamp DESC LIMIT 50")
                    rows = cursor.fetchall()
                    history[table] = [dict(row) for row in rows]
            return history
        except sqlite3.Error as e:
            logger.error(f"Error loading diagnostics history: {e}")
            return {table: [] for table in tables}

    def export_data(self, format_type: str = "json") -> str:
        """Exports diagnostic history data in a preferred structure format.
        
        Returns the absolute filepath where the export was saved.
        """
        os.makedirs("reports", exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filepath = os.path.abspath(f"reports/diagnostic_report_{timestamp}.{format_type}")
        
        data = self.get_all_history()
        
        if format_type.lower() == "json":
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4)
                
        elif format_type.lower() == "csv":
            # For CSV, we append files to a unified location or package them. We'll write the main pings and alerts
            with open(filepath, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                for table_name, rows in data.items():
                    if not rows:
                        continue
                    writer.writerow([f"=== TABLE: {table_name.upper()} ==="])
                    headers = list(rows[0].keys())
                    writer.writerow(headers)
                    for row in rows:
                        writer.writerow(list(row.values()))
                    writer.writerow([]) # Empty row separator
                    
        elif format_type.lower() == "txt":
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(f"==================================================\n")
                f.write(f"NETWORK DIAGNOSTICS REPORT - Generated at {datetime.now()}\n")
                f.write(f"==================================================\n\n")
                for table, rows in data.items():
                    f.write(f"--- {table.upper()} HISTORY ---\n")
                    if not rows:
                        f.write("No diagnostic records found.\n\n")
                        continue
                    for r in rows:
                        item_str = ", ".join([f"{k}: {v}" for k, v in r.items() if k != 'id'])
                        f.write(f"[{r.get('timestamp')}] {item_str}\n")
                    f.write("\n")
        else:
            raise ValueError(f"Unsupported export format: {format_type}")
            
        logger.info(f"Successfully exported data to: {filepath}")
        return filepath
