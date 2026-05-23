#!/bin/bash
# Shell script to trigger daily CVE ingestion updates

echo "⚡ Fetching CVE updates from CISA KEV, NVD API, and GitHub Security Advisories..."
PYTHONPATH=. python src/cli.py fetch --days 1
