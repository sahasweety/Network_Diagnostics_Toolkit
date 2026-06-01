import pytest
import socket
from unittest.mock import MagicMock, patch
from network.connectivity import ConnectivityTester
from network.database import Database
from network.alerts import AlertManager

@pytest.fixture
def mock_db_and_alerts():
    db = MagicMock(spec=Database)
    alert_mgr = MagicMock(spec=AlertManager)
    return db, alert_mgr

@patch("socket.socket")
def test_check_internet_success(mock_socket_class, mock_db_and_alerts):
    db, alert_mgr = mock_db_and_alerts
    tester = ConnectivityTester(db, alert_mgr)
    
    mock_socket = MagicMock()
    mock_socket_class.return_value = mock_socket
    
    assert tester.check_internet() is True

@patch("socket.socket")
def test_test_tcp_connection_success(mock_socket_class, mock_db_and_alerts):
    db, alert_mgr = mock_db_and_alerts
    tester = ConnectivityTester(db, alert_mgr)
    
    mock_socket = MagicMock()
    mock_socket_class.return_value = mock_socket
    
    res = tester.test_tcp_connection("google.com", 80)
    
    assert res["connected"] is True
    assert res["response_time_ms"] > 0

@patch("platform.system")
@patch("subprocess.run")
def test_check_gateway_reachable(mock_run, mock_system, mock_db_and_alerts):
    db, alert_mgr = mock_db_and_alerts
    tester = ConnectivityTester(db, alert_mgr)
    
    mock_system.return_value = "Linux"
    mock_process = MagicMock()
    mock_process.returncode = 0
    mock_run.return_value = mock_process
    
    res = tester.check_gateway("192.168.1.1")
    
    assert res["reachable"] is True
    assert res["gateway"] == "192.168.1.1"
