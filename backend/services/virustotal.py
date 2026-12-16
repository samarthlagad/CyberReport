import base64
import re
from urllib.parse import urlparse

import requests
from flask import current_app


BASE_URL = "https://www.virustotal.com/api/v3"


class ThreatIntelError(Exception):
    def __init__(self, message, status_code=502):
        self.message = message
        self.status_code = status_code
        super().__init__(message)


def get_api_key():
    api_key = current_app.config.get("VIRUSTOTAL_API_KEY")

    if not api_key:
        raise ThreatIntelError(
            "VirusTotal API key is not configured",
            503
        )

    return api_key


def request_report(endpoint):
    headers = {
        "x-apikey": get_api_key(),
        "Accept": "application/json"
    }

    try:
        response = requests.get(
            f"{BASE_URL}/{endpoint}",
            headers=headers,
            timeout=15
        )

        if response.status_code == 404:
            raise ThreatIntelError(
                "Indicator not found in VirusTotal",
                404
            )

        if response.status_code == 429:
            raise ThreatIntelError(
                "VirusTotal rate limit reached",
                429
            )

        if response.status_code in (401, 403):
            raise ThreatIntelError(
                "VirusTotal API authentication or permission error",
                response.status_code
            )

        if not response.ok:
            raise ThreatIntelError(
                "VirusTotal request failed",
                502
            )

        return response.json()

    except requests.Timeout:
        raise ThreatIntelError(
            "VirusTotal request timed out",
            504
        )

    except requests.RequestException:
        raise ThreatIntelError(
            "Could not connect to VirusTotal",
            502
        )


def check_url(value):
    parsed = urlparse(value)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL")

    url_id = base64.urlsafe_b64encode(
        value.encode("utf-8")
    ).decode("utf-8").rstrip("=")

    return request_report(f"urls/{url_id}")


def check_domain(value):
    if (
        len(value) > 253
        or not re.fullmatch(
            r"(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}",
            value
        )
    ):
        raise ValueError("Enter a valid domain name")

    return request_report(f"domains/{value}")


def check_file_hash(value):
    if not re.fullmatch(r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})", value):
        raise ValueError("Enter a valid MD5, SHA-1 or SHA-256 hash")

    return request_report(f"files/{value.lower()}")
