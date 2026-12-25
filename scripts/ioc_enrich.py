"""SOC Tier 1 IOC Enrichment CLI: classifies private vs public IPs and enriches via VirusTotal / AbuseIPDB / ipwho.is."""

import ipaddress
import json
import os
import sys
import urllib.error
import urllib.request

VT_KEY = os.getenv("VT_API_KEY")
ABUSE_KEY = os.getenv("ABUSEIPDB_API_KEY")


def is_private_ip(value):
    try:
        ip = ipaddress.ip_address(value)
        return ip.is_private or ip.is_loopback or ip.is_reserved
    except ValueError:
        return False


def http_json(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "soc-tier1-enrich/1.0"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def enrich_ip(ip_str):
    result = {"ioc": ip_str, "type": "ip"}
    if is_private_ip(ip_str):
        result["scope"] = "INTERNAL/PRIVATE (RFC1918 — skipped external TI lookup)"
        return result

    result["scope"] = "PUBLIC"
    try:
        geo = http_json(f"https://ipwho.is/{ip_str}")
        if geo.get("success"):
            conn = geo.get("connection", {})
            result["geo"] = f"{geo.get('country', '?')} / {geo.get('city', '?')}"
            result["asn"] = f"AS{conn.get('asn', '?')} ({conn.get('org', '?')})"
    except Exception as exc:
        result["geo_error"] = str(exc)

    if ABUSE_KEY:
        try:
            data = http_json(
                f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip_str}&maxAgeInDays=90",
                headers={"Key": ABUSE_KEY, "Accept": "application/json"},
            )["data"]
            result["abuseipdb"] = {
                "confidence_score": data.get("abuseConfidenceScore"),
                "total_reports": data.get("totalReports"),
                "usage_type": data.get("usageType"),
            }
        except urllib.error.HTTPError as exc:
            result["abuseipdb_error"] = f"HTTP {exc.code}"

    if VT_KEY:
        try:
            stats = http_json(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip_str}",
                headers={"x-apikey": VT_KEY},
            )["data"]["attributes"]["last_analysis_stats"]
            result["virustotal"] = {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
            }
        except urllib.error.HTTPError as exc:
            result["virustotal_error"] = f"HTTP {exc.code}"

    return result


def self_check():
    assert is_private_ip("172.19.0.1")
    assert is_private_ip("127.0.0.1")
    assert is_private_ip("10.0.0.5")
    assert not is_private_ip("8.8.8.8")
    res = enrich_ip("172.19.0.1")
    assert "INTERNAL/PRIVATE" in res["scope"]
    print("Self-check passed.")


def main():
    if "--self-check" in sys.argv:
        self_check()
        return 0
    if len(sys.argv) < 2:
        print("Usage: python ioc_enrich.py <IP1> [IP2 ...]", file=sys.stderr)
        return 2
    for ioc in sys.argv[1:]:
        print(json.dumps(enrich_ip(ioc), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
