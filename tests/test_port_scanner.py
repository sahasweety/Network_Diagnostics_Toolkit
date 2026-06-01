import pytest
import socket
from unittest.mock import MagicMock, patch
from network.port_scanner import PortScanner
from network.database import Database

@pytest.fixture
def mock_db():
    return MagicMock(spec=Database)

@patch("socket.socket")
@patch("socket.gethostbyname")
def test_scan_port_open(mock_gethostbyname, mock_socket_class, mock_db):
    scanner = PortScanner(mock_db)
    mock_gethostbyname.return_value = "1.2.3.4"
    
    # Mock successful connection
    mock_socket = MagicMock()
    mock_socket_class.return_value = mock_socket
    
    # Mock banner grab
    mock_socket.recv.return_value = b"SSH-2.0-OpenSSH_8.2p1"
    
    res = scanner.scan_port("1.2.3.4", 22)
    
    assert res["status"] == "open"
    assert res["service"] == "SSH"
    assert "SSH-2.0" in res["banner"]
    mock_db.insert_port_scan.assert_called_once_with(
        target="1.2.3.4",
        port=22,
        status="open",
        service="SSH",
        banner="SSH-2.0-OpenSSH_8.2p1"
    )

@patch("socket.socket")
@patch("socket.gethostbyname")
def test_scan_port_closed(mock_gethostbyname, mock_socket_class, mock_db):
    scanner = PortScanner(mock_db)
    mock_gethostbyname.return_value = "1.2.3.4"
    
    # Force socket connect to throw exception (refused/closed)
    mock_socket = MagicMock()
    mock_socket.connect.side_effect = socket.error("Connection Refused")
    mock_socket_class.return_value = mock_socket
    
    res = scanner.scan_port("1.2.3.4", 80)
    
    assert res["status"] == "closed"
    assert res["banner"] == ""
    assert mock_db.insert_port_scan.call_count == 0
