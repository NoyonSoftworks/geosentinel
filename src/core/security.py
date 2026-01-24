"""
GeoSentinel Core Security Module.
Provides IOC Defanging, Input Sanitization, SSRF Protection, and Format Validators.
Author: Noyon Hossain (NoyonSoftworks)
"""

import re
import ipaddress
import html
from typing import Optional, Tuple


# Regex patterns for IOC validation
IPV4_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
)

DOMAIN_PATTERN = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)

MD5_PATTERN = re.compile(r"^[a-fA-F0-9]{32}$")
SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


# =====================================================================
# IOC Defanging & Refanging (Incident Response & SOC Safety)
# =====================================================================

def defang_ip(ip: str) -> str:
    """
    Defangs an IPv4 or IPv6 address for safe handling in tickets and documentation.
    Example: 192.168.1.1 -> 192[.]168[.]1[.]1
    """
    if not ip or not isinstance(ip, str):
        return ""
    return ip.replace(".", "[.]").replace(":", "[:]")


def refang_ip(ip: str) -> str:
    """
    Restores a defanged IP back to a routable standard string.
    Example: 192[.]168[.]1[.]1 -> 192.168.1.1
    """
    if not ip or not isinstance(ip, str):
        return ""
    clean = re.sub(r"\[\.\]|\(\.\)|\{\.\}", ".", ip)
    clean = re.sub(r"\[:\]|\(:\)|\{:\}", ":", clean)
    return clean.strip()

