from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
from typing import Iterable

import requests
from flask import Flask, render_template, request

app = Flask(__name__)


@dataclass(frozen=True)
class ProviderSignal:
    name: str
    verdict: str
    score: str
    details: list[str]


@dataclass(frozen=True)
class ReputationResult:
    ip: str
    status: str
    score: int
    reasons: list[str]
    provider_signals: list[ProviderSignal]


BLACKLIST = {
    "203.0.113.5": ["Known brute-force source", "Repeated login abuse"],
    "198.51.100.23": ["Spam campaign activity"],
    "192.0.2.77": ["Botnet command-and-control"],
}

SUSPICIOUS_RANGES = [
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("198.18.0.0/15"),
]


def _is_suspicious(ip_obj: ipaddress._BaseAddress) -> Iterable[str]:
    reasons: list[str] = []
    if ip_obj.is_private:
        reasons.append("Private address space")
    if ip_obj.is_loopback:
        reasons.append("Loopback address")
    if ip_obj.is_multicast:
        reasons.append("Multicast address")
    if ip_obj.is_reserved:
        reasons.append("Reserved address")
    for network in SUSPICIOUS_RANGES:
        if ip_obj in network:
            reasons.append(f"Special-use range: {network}")
            break
    return reasons


def _abuseipdb_lookup(ip: str) -> ProviderSignal | None:
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        return None
    response = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": "true"},
        timeout=10,
    )
    response.raise_for_status()
    data = response.json().get("data", {})
    score = data.get("abuseConfidenceScore", 0)
    total_reports = data.get("totalReports", 0)
    country_code = data.get("countryCode", "Unknown")
    usage_type = data.get("usageType", "Unknown")
    verdict = "Malicious" if score >= 50 else "Clean"
    return ProviderSignal(
        name="AbuseIPDB",
        verdict=verdict,
        score=f"{score} / 100",
        details=[
            f"Total reports: {total_reports}",
            f"Country: {country_code}",
            f"Usage type: {usage_type}",
        ],
    )


def _virustotal_lookup(ip: str) -> ProviderSignal | None:
    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        return None
    response = requests.get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": api_key},
        timeout=10,
    )
    response.raise_for_status()
    attributes = response.json().get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    verdict = "Malicious" if malicious > 0 else "Clean"
    return ProviderSignal(
        name="VirusTotal",
        verdict=verdict,
        score=f"{malicious} malicious / {suspicious} suspicious",
        details=[
            f"Harmless engines: {harmless}",
            f"Malicious engines: {malicious}",
            f"Suspicious engines: {suspicious}",
        ],
    )


def _ipinfo_vpn_lookup(ip: str) -> ProviderSignal | None:
    api_key = os.getenv("IPINFO_TOKEN")
    if not api_key:
        return None
    response = requests.get(
        f"https://ipinfo.io/{ip}/json",
        params={"token": api_key},
        timeout=10,
    )
    response.raise_for_status()
    privacy = response.json().get("privacy", {})
    vpn = privacy.get("vpn", False)
    proxy = privacy.get("proxy", False)
    tor = privacy.get("tor", False)
    relay = privacy.get("relay", False)
    hosting = privacy.get("hosting", False)
    verdict = "VPN/Proxy" if any([vpn, proxy, tor, relay]) else "No VPN"
    return ProviderSignal(
        name="IPinfo VPN",
        verdict=verdict,
        score=f"vpn={vpn}, proxy={proxy}",
        details=[
            f"VPN: {vpn}",
            f"Proxy: {proxy}",
            f"Tor: {tor}",
            f"Relay: {relay}",
            f"Hosting: {hosting}",
        ],
    )


def check_ip_reputation(ip: str) -> ReputationResult:
    ip_obj = ipaddress.ip_address(ip)
    reasons = []

    if ip in BLACKLIST:
        reasons.extend(BLACKLIST[ip])

    reasons.extend(_is_suspicious(ip_obj))

    provider_signals = []
    for lookup in (_abuseipdb_lookup, _virustotal_lookup, _ipinfo_vpn_lookup):
        signal = lookup(ip)
        if signal:
            provider_signals.append(signal)

    provider_flags = any(signal.verdict == "Malicious" for signal in provider_signals)
    vpn_detected = any(
        signal.name == "IPinfo VPN" and signal.verdict == "VPN/Proxy"
        for signal in provider_signals
    )
    if vpn_detected:
        reasons.append("VPN or proxy detected (IPinfo)")

    if provider_flags or (reasons and ip in BLACKLIST):
        status = "Blacklisted"
        score = 0
    elif reasons or vpn_detected:
        status = "Suspicious"
        score = 50 if vpn_detected and not reasons else 35
    else:
        status = "Clean"
        score = 85

    return ReputationResult(
        ip=ip,
        status=status,
        score=score,
        reasons=reasons,
        provider_signals=provider_signals,
    )


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    error = None
    if request.method == "POST":
        ip = request.form.get("ip_address", "").strip()
        if not ip:
            error = "Please enter an IP address."
        else:
            try:
                result = check_ip_reputation(ip)
            except ValueError:
                error = "That does not look like a valid IPv4 or IPv6 address."
    return render_template("index.html", result=result, error=error)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
