"""
GeoSentinel: Cyber Threat Intelligence & Geospatial OSINT Dashboard.
Author: Noyon Hossain (NoyonSoftworks)
"""

import os
import io
import time
import pandas as pd
import streamlit as st

from src.core.security import (
    defang_ip,
    refang_ip,
    defang_url,
    refang_url,
    defang_email,
    is_safe_public_ip,
    detect_ioc_type,
)
from src.engine.threat_intel import ThreatIntelEngine
from src.engine.geo_osint import PhysicalGeoOSINTEngine
from src.engine.reporter import ReportGenerator

# Page Configuration
st.set_page_config(
    page_title="GeoSentinel | Threat Intel & OSINT Framework",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom Cyber SOC Dark Styling
st.markdown("""
<style>
    .metric-card {
        background: #1e293b;
        border: 1px solid #334155;
        border-radius: 8px;
        padding: 15px;
        text-align: center;
        box-shadow: 0 4px 6px -1px rgba(0,0,0,0.2);
    }
    .metric-value {
        font-size: 26px;
        font-weight: 700;
        color: #38bdf8;
    }
    .metric-label {
        font-size: 13px;
        color: #94a3b8;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
    }
    .stTabs [data-baseweb="tab"] {
        padding: 8px 16px;
        border-radius: 4px;
    }
</style>
""", unsafe_allow_html=True)

