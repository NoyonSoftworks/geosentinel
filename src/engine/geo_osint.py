"""
GeoSentinel Physical OSINT & Geospatial Facility Reconnaissance Engine.
Performs physical address parsing, administrative division mapping,
and geospatial facility correlation for OSINT investigations.
Author: Noyon Hossain (NoyonSoftworks)
"""

import os
import re
import csv
import logging
import requests
from difflib import get_close_matches
from typing import Dict, Any, Optional, Tuple

from src.core.config import DATA_DIR, DEFAULT_REQUEST_TIMEOUT, USER_AGENT
from src.core.security import sanitize_text

logger = logging.getLogger("GeoSentinel.GeoOSINT")


class PhysicalGeoOSINTEngine:
    """
    Physical OSINT & Facility Reconnaissance Engine.
    Handles facility addresses, administrative hierarchy (District/Thana),
    and geospatial coordinates.
    """

    def __init__(self, gazetteer_path: Optional[str] = None):
        self.gazetteer_path = gazetteer_path or str(DATA_DIR / "bangladesh_thana_district.csv")
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        self.districts = []
        self.district_to_thanas = {}
        self.thana_to_district = {}
        self.cache: Dict[str, Dict[str, Any]] = {}
        self._load_gazetteer()

    def _load_gazetteer(self) -> None:
        """Loads offline administrative divisions and thanas."""
        if not os.path.exists(self.gazetteer_path):
            logger.warning(f"Gazetteer file not found at {self.gazetteer_path}. Using fallback defaults.")
            return

        try:
            with open(self.gazetteer_path, "r", encoding="utf-8-sig") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    dist = row.get("district", "").strip().lower()
                    thana = row.get("thana", "").strip().lower()
                    if dist and dist not in self.districts:
                        self.districts.append(dist)
                    if dist and thana:
                        self.thana_to_district[thana] = dist
                        self.district_to_thanas.setdefault(dist, []).append(thana)
        except Exception as e:
            logger.error(f"Error reading gazetteer: {e}")

    def normalize_address(self, address: str) -> str:
        """Cleans and normalizes address strings for OSINT pattern matching."""
        if not address:
            return ""
        s = address.lower()
        replacements = {
            "dacca": "dhaka", "chittagong": "chattogram", "ctg": "chattogram",
            "barisal": "barishal", "cumilla": "comilla", "uttora": "uttara",
            "gulshan-1": "gulshan 1", "gulshan-2": "gulshan 2",
            "badda thana": "badda", "banani thana": "banani",
        }
        for k, v in replacements.items():
            s = s.replace(k, v)
        s = re.sub(r"[^a-z0-9,/\-\s]", " ", s)
        s = re.sub(r"\s+", " ", s).strip()
        return s

