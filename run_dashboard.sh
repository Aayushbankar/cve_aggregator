#!/bin/bash
# Shell script to start the Flask Web Dashboard

echo "⚡ Starting CVE Aggregator Web Dashboard..."
PYTHONPATH=. python src/web/app.py
