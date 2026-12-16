import ipaddress

import requests
from flask import current_app


API_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDBError(Exception):
    def __init__(self, message, status_code=502):
        self.message = message
        self.status_code = status_code
        super().__init__(message)


def check_ip(value):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("Enter a valid IPv4 or IPv6 address")

    api_key = current_app.config.get("ABUSEIPDB_API_KEY")

    if not api_key:
        raise AbuseIPDBError(
            "AbuseIPDB API key is not configured",
            503
        )

    headers = {
        "Key": api_key,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": value,
        "maxAgeInDays": 90
    }

    try:
        response = requests.get(
            API_URL,
            headers=headers,
            params=params,
            timeout=15
        )

        if response.status_code == 429:
            raise AbuseIPDBError(
                "AbuseIPDB rate limit reached",
                429
            )

        if response.status_code in (401, 403):
            raise AbuseIPDBError(
                "AbuseIPDB API authentication or permission error",
                response.status_code
            )

        if not response.ok:
            raise AbuseIPDBError(
                "AbuseIPDB request failed",
                502
            )

        return response.json()

    except requests.Timeout:
        raise AbuseIPDBError(
            "AbuseIPDB request timed out",
            504
        )

    except requests.RequestException:
        raise AbuseIPDBError(
            "Could not connect to AbuseIPDB",
            502
        )
