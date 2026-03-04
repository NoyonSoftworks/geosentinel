"""
GeoSentinel Threat Intelligence & Reconnaissance Engine.
Author: Noyon Hossain (NoyonSoftworks)
"""

import socket
import logging
import requests
from typing import Dict, Any, Optional

from src.core.security import (
    refang_ip,
    refang_url,
    defang_ip,
    is_safe_public_ip,
    is_bogon_ip,
    detect_ioc_type,
)
from src.core.config import IP_API_URL, DEFAULT_REQUEST_TIMEOUT, USER_AGENT, RISK_WEIGHTS

logger = logging.getLogger("GeoSentinel.ThreatIntel")

# Well-known suspicious/bulletproof/Tor ASN sub-strings and identifiers
KNOWN_ANONYMIZATION_ASNS = {
    "TOR-EXIT": 90,
    "PRIVATELAYER": 60,
    "BULLETPROOF": 80,
    "MULLVAD": 50,
    "NORDVPN": 50,
}

# In-memory session cache for fast lookup during bulk scans
_CACHE: Dict[str, Dict[str, Any]] = {}


class ThreatIntelEngine:
    """
    Threat Intelligence Reconnaissance Engine for IPs, Domains, and ASNs.
    """

    def __init__(self, timeout: int = DEFAULT_REQUEST_TIMEOUT):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})

