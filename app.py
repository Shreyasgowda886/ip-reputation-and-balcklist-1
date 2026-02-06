from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from typing import Iterable

from flask import Flask, render_template, request

app = Flask(__name__)


@dataclass(frozen=True)
class ReputationResult:
    ip: str
    status: str
    score: int
    reasons: list[str]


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


def check_ip_reputation(ip: str) -> ReputationResult:
    ip_obj = ipaddress.ip_address(ip)
    reasons = []

    if ip in BLACKLIST:
        reasons.extend(BLACKLIST[ip])

    reasons.extend(_is_suspicious(ip_obj))

    if reasons and ip in BLACKLIST:
        status = "Blacklisted"
        score = 0
    elif reasons:
        status = "Suspicious"
        score = 35
    else:
        status = "Clean"
        score = 85

    return ReputationResult(ip=ip, status=status, score=score, reasons=reasons)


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
