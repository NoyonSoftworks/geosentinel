"""
GeoSentinel SOC Threat Report Generator.
Generates structured JSON, CSV, and HTML Threat Briefings.
Author: Noyon Hossain (NoyonSoftworks)
"""

import json
import csv
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any

from src.core.config import REPORTS_DIR
from src.core.security import sanitize_filename, defang_ip


class ReportGenerator:
    """Generates professional SOC and Incident Response reports."""

    def __init__(self, output_dir: Path = REPORTS_DIR):
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def export_json(self, findings: List[Dict[str, Any]], filename: str = "threat_intel_report.json") -> Path:
        """Exports findings to clean, indented JSON."""
        safe_name = sanitize_filename(filename)
        if not safe_name.endswith(".json"):
            safe_name += ".json"
        
        target_path = self.output_dir / safe_name
        envelope = {
            "report_name": "GeoSentinel Cyber Threat Intelligence Briefing",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_indicators": len(findings),
            "findings": findings,
        }
        with open(target_path, "w", encoding="utf-8") as f:
            json.dump(envelope, f, indent=2)
        return target_path

