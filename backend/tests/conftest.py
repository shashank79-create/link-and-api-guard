"""Test-wide setup: tests never use the real API keys in backend/.env.

Environment variables override the .env file in pydantic-settings, so blanking
them here keeps every test offline (outside services are mocked or faked).
"""

import os

for _key in ("GOOGLE_SAFE_BROWSING_API_KEY", "URLSCAN_API_KEY", "VIRUSTOTAL_API_KEY", "URLSCAN_COUNTRY",
             "AUTH_SECRET", "CLIENT_IP_HEADER"):
    os.environ[_key] = ""
