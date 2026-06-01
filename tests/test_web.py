import pytest
from unittest.mock import MagicMock, patch
from network.web_diagnostics import WebDiagnostics
from network.database import Database
from network.alerts import AlertManager

@pytest.fixture
def mock_db_and_alerts():
    db = MagicMock(spec=Database)
    alert_mgr = MagicMock(spec=AlertManager)
    return db, alert_mgr

@patch("requests.get")
@patch("network.web_diagnostics.WebDiagnostics.get_ssl_details")
def test_check_website_success(mock_ssl_details, mock_get, mock_db_and_alerts):
    db, alert_mgr = mock_db_and_alerts
    web_tool = WebDiagnostics(db, alert_mgr)
    
    # Mock requests.get
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_get.return_value = mock_response
    
    # Mock SSL details
    mock_ssl_details.return_value = {
        "ssl_valid": True,
        "ssl_days_left": 45,
        "ssl_issuer": "DigiCert",
        "ssl_expiry": "2026-12-31 12:00:00"
    }

    res = web_tool.check_website("https://example.com")

    assert res["success"] is True
    assert res["status_code"] == 200
    assert res["ssl_valid"] is True
    assert res["ssl_days_left"] == 45
    assert res["ssl_issuer"] == "DigiCert"
    
    db.insert_web.assert_called_once()
    alert_mgr.check_web.assert_called_once()
