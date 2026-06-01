import pytest
from unittest.mock import MagicMock, patch
from network.ping_monitor import PingMonitor
from network.database import Database
from network.alerts import AlertManager

@pytest.fixture
def mock_db_and_alerts():
    db = MagicMock(spec=Database)
    alert_mgr = MagicMock(spec=AlertManager)
    return db, alert_mgr

@patch("platform.system")
@patch("subprocess.run")
def test_ping_unix_success(mock_run, mock_system, mock_db_and_alerts):
    db, alert_mgr = mock_db_and_alerts
    ping_tool = PingMonitor(db, alert_mgr)
    
    mock_system.return_value = "Linux"
    
    # Mock successful Unix ping output
    mock_process = MagicMock()
    mock_process.returncode = 0
    mock_process.stdout = """
PING google.com (142.250.190.46) 56(84) bytes of data.
64 bytes from 142.250.190.46: icmp_seq=1 ttl=118 time=12.1 ms

--- google.com ping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 3004ms
rtt min/avg/max/mdev = 12.102/13.401/15.221/1.020 ms
"""
    mock_run.return_value = mock_process

    res = ping_tool.ping("google.com")

    assert res["success"] is True
    assert res["packets_sent"] == 4
    assert res["packets_received"] == 4
    assert res["packet_loss_pct"] == 0.0
    assert res["avg_latency_ms"] == 13.401
    assert res["min_latency_ms"] == 12.102
    assert res["max_latency_ms"] == 15.221
    
    db.insert_ping.assert_called_once()
    alert_mgr.check_ping.assert_called_once()

@patch("platform.system")
@patch("subprocess.run")
def test_ping_windows_success(mock_run, mock_system, mock_db_and_alerts):
    db, alert_mgr = mock_db_and_alerts
    ping_tool = PingMonitor(db, alert_mgr)
    
    mock_system.return_value = "Windows"
    
    # Mock successful Windows ping output
    mock_process = MagicMock()
    mock_process.returncode = 0
    mock_process.stdout = """
Pinging google.com [142.250.190.46] with 32 bytes of data:
Reply from 142.250.190.46: bytes=32 time=13ms TTL=118

Ping statistics for 142.250.190.46:
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 12ms, Maximum = 15ms, Average = 13ms
"""
    mock_run.return_value = mock_process

    res = ping_tool.ping("google.com")

    assert res["success"] is True
    assert res["packets_sent"] == 4
    assert res["packets_received"] == 4
    assert res["packet_loss_pct"] == 0.0
    assert res["avg_latency_ms"] == 13.0
    assert res["min_latency_ms"] == 12.0
    assert res["max_latency_ms"] == 15.0
    
    db.insert_ping.assert_called_once()
    alert_mgr.check_ping.assert_called_once()
