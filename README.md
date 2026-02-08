# IP Reputation and Blacklist Checker

This project provides a lightweight Flask web app that evaluates the reputation of an IP address
based on local blacklist entries and special-use network ranges.

## Features
- Local blacklist lookups with reason strings.
- Suspicious range detection (private, loopback, reserved, multicast, and special-use ranges).
- Simple risk score and status output.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open `http://localhost:5000` to use the checker.

## Optional threat feed configuration

To enable AbuseIPDB and VirusTotal checks, set environment variables before running:

```bash
export ABUSEIPDB_API_KEY="your-abuseipdb-key"
export VIRUSTOTAL_API_KEY="your-virustotal-key"
export IPINFO_TOKEN="your-ipinfo-token"
```
