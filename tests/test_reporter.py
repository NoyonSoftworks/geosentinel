"""
Unit Tests for GeoSentinel Report Generator.
Author: Noyon Hossain (NoyonSoftworks)
"""

import json
import pytest
from pathlib import Path
from src.engine.reporter import ReportGenerator


@pytest.fixture
def temp_reporter(tmp_path):
    return ReportGenerator(output_dir=tmp_path)


class TestReportGenerator:
    """Test suite for SOC reporting functionality."""

    def test_export_json(self, temp_reporter, tmp_path):
        sample_findings = [
            {"target": "1.1.1.1", "risk_score": 10, "risk_level": "LOW", "country": "Australia"}
        ]
        out_file = temp_reporter.export_json(sample_findings, "test_report.json")
        assert out_file.exists()
        
        with open(out_file, "r", encoding="utf-8") as f:
            data = json.load(f)
            assert data["total_indicators"] == 1
            assert data["findings"][0]["target"] == "1.1.1.1"

