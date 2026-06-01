import pytest
from unittest.mock import MagicMock, patch
from network.dns_tools import DNSToolkit
from network.database import Database
from network.alerts import AlertManager

@pytest.fixture
def mock_db_and_alerts():
    db = MagicMock(spec=Database)
    alert_mgr = MagicMock(spec=AlertManager)
    return db, alert_mgr

@patch("dns.resolver.Resolver")
def test_resolve_records_success(mock_resolver_class, mock_db_and_alerts):
    db, alert_mgr = mock_db_and_alerts
    dns_tool = DNSToolkit(db, alert_mgr)

    # Set up mock answers for Resolver
    mock_resolver = MagicMock()
    mock_resolver_class.return_value = mock_resolver

    # Mock responses for A, AAAA, etc.
    mock_a_answer = [MagicMock(to_text=lambda: "1.2.3.4")]
    mock_resolver.resolve.return_value = mock_a_answer

    res = dns_tool.resolve_records("example.com")

    assert res["success"] is True
    assert "A" in res["records"]
    assert res["records"]["A"] == ["1.2.3.4"]
    assert res["response_time_ms"] > 0
    
    # Verify DB call was executed
    db.insert_dns.assert_called_once()
    alert_mgr.check_dns.assert_called_once()

@patch("socket.gethostbyaddr")
def test_reverse_lookup_success(mock_gethostbyaddr, mock_db_and_alerts):
    db, alert_mgr = mock_db_and_alerts
    dns_tool = DNSToolkit(db, alert_mgr)

    mock_gethostbyaddr.return_value = ("example.com", [], ["8.8.8.8"])

    res = dns_tool.reverse_lookup("8.8.8.8")

    assert res["success"] is True
    assert res["hostname"] == "example.com"
    db.insert_dns.assert_called_once()
