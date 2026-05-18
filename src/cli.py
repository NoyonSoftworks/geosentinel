"""
GeoSentinel Command Line Interface (CLI).
Provides terminal commands for OSINT reconnaissance and threat analysis.
Author: Noyon Hossain (NoyonSoftworks)
"""

import sys
import argparse
from pathlib import Path

# Add project root to path for direct execution
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

# Optional dependency fallback
try:
    import pandas as pd
except ImportError:
    pd = None

from src.core.security import (
    defang_ip,
    refang_ip,
    defang_url,
    refang_url,
    detect_ioc_type,
)
from src.engine.threat_intel import ThreatIntelEngine
from src.engine.geo_osint import PhysicalGeoOSINTEngine
from src.engine.reporter import ReportGenerator

BANNER = r"""
   ______            _____            __  _            __
  / ____/___  ____  / ___/___  ____  / /_(_)___  ___  / /
 / / __/ __ \/ __ \ \__ \/ _ \/ __ \/ __/ / __ \/ _ \/ / 
/ /_/ / /_/ / /_/ /___/ /  __/ / / / /_/ / / / /  __/ /  
\____/\____/\____//____/\___/_/ /_/\__/_/_/ /_/\___/_/   
     Open-Source Cyber Threat Intelligence & OSINT Framework
     Author: Noyon Hossain (NoyonSoftworks) | v1.0.0
"""


def main():
    parser = argparse.ArgumentParser(
        description="GeoSentinel: Cyber Threat Intelligence & OSINT Reconnaissance Framework"
    )
    parser.add_argument("-t", "--target", help="Single target indicator (IP, Domain, or Physical Address)")
    parser.add_argument("-f", "--file", help="Path to input CSV / TXT file containing bulk indicators")
    parser.add_argument("--defang", help="Quickly defang an IP or URL string")
    parser.add_argument("--refang", help="Quickly restore a defanged IP or URL string")
    parser.add_argument("--format", choices=["json", "csv", "html", "all"], default="json", help="Report export format")
    parser.add_argument("-o", "--output", help="Custom output filename for the report")

    args = parser.parse_args()

    # Utility mode: Quick defang/refang
    if args.defang:
        target = args.defang.strip()
        t_type = detect_ioc_type(target)
        if t_type == "url":
            print(f"[+] Defanged URL: {defang_url(target)}")
        elif t_type in ("ipv4", "ipv6"):
            print(f"[+] Defanged IP: {defang_ip(target)}")
        elif "@" in target:
            from src.core.security import defang_email
            print(f"[+] Defanged Email: {defang_email(target)}")
        else:
            print(f"[+] Defanged: {defang_url(target)}")
        return

    if args.refang:
        target = args.refang.strip()
        if "hxxp" in target.lower():
            print(f"[+] Refanged URL: {refang_url(target)}")
        else:
            print(f"[+] Refanged IP: {refang_ip(target)}")
        return

    print(BANNER)
