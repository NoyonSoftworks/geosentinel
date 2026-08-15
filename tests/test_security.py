"""
Unit Tests for GeoSentinel Core Security Module.
Author: Noyon Hossain (NoyonSoftworks)
"""

import pytest
from src.core.security import (
    defang_ip,
    refang_ip,
    defang_url,
    refang_url,
    defang_email,
    is_safe_public_ip,
    is_bogon_ip,
    sanitize_text,
    sanitize_filename,
    detect_ioc_type,
)


class TestSecurityDefanging:
    """Tests for IOC Defanging and Refanging."""

    def test_defang_ip(self):
        assert defang_ip("192.168.1.1") == "192[.]168[.]1[.]1"
        assert defang_ip("8.8.8.8") == "8[.]8[.]8[.]8"

    def test_refang_ip(self):
        assert refang_ip("192[.]168[.]1[.]1") == "192.168.1.1"
        assert refang_ip("10(.)0(.)0(.)1") == "10.0.0.1"

