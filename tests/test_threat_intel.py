"""
Unit Tests for GeoSentinel Threat Intelligence Engine.
Author: Noyon Hossain (NoyonSoftworks)
"""

import pytest
from unittest.mock import MagicMock, patch
from src.engine.threat_intel import ThreatIntelEngine


@pytest.fixture
def engine():
    return ThreatIntelEngine(timeout=3)


class TestThreatIntelEngine:
    """Test suite for Threat Intelligence Reconnaissance."""

    def test_lookup_private_ip_is_blocked(self, engine):
        res = engine.lookup_ip("192.168.1.100")
        assert res["status"] == "blocked"
        assert res["is_bogon"] is True
        assert "Private" in res["error"]
        assert res["risk_level"] == "LOW"

    def test_lookup_loopback_is_blocked(self, engine):
        res = engine.lookup_ip("127.0.0.1")
        assert res["status"] == "blocked"
        assert "Loopback" in res["error"]

    def test_lookup_invalid_ip_format(self, engine):
        res = engine.lookup_ip("999.999.999.999")
        assert res["status"] == "error"
        assert "Invalid IP" in res["error"]

