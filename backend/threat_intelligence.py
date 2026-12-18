"""Opt-in threat-intelligence providers. Credentials stay in environment variables."""
import ipaddress
import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def lookup_ip(ip_address: str) -> dict:
    """Look up an IP through AbuseIPDB when explicitly configured."""
    try:
        ipaddress.ip_address(ip_address)
    except ValueError as error:
        raise ValueError("A valid IPv4 or IPv6 address is required") from error

    provider = os.getenv("THREAT_INTEL_PROVIDER", "abuseipdb").lower()
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if provider != "abuseipdb":
        return {"configured": False, "provider": provider, "message": "Unsupported threat-intelligence provider."}
    if not api_key:
        return {
            "configured": False,
            "provider": "AbuseIPDB",
            "message": "Threat intelligence is not configured. Set ABUSEIPDB_API_KEY locally to enable lookups.",
        }

    request = Request(
        f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip_address}&maxAgeInDays=90",
        headers={"Key": api_key, "Accept": "application/json"},
    )
    try:
        with urlopen(request, timeout=8) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        if error.code in (401, 403):
            raise RuntimeError("Threat-intelligence provider rejected the configured credential.") from error
        raise RuntimeError("Threat-intelligence provider request failed.") from error
    except (URLError, TimeoutError, json.JSONDecodeError) as error:
        raise RuntimeError("Threat-intelligence provider is unavailable.") from error

    data = payload.get("data", {})
    return {
        "configured": True,
        "provider": "AbuseIPDB",
        "ip_address": ip_address,
        "abuse_confidence_score": data.get("abuseConfidenceScore"),
        "country_code": data.get("countryCode"),
        "usage_type": data.get("usageType"),
        "total_reports": data.get("totalReports"),
        "last_reported_at": data.get("lastReportedAt"),
    }
