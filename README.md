# 🛡️ CVE Intelligence Aggregator

A centralized, automated vulnerability intelligence aggregation platform designed to collect, normalize, prioritize, and report Common Vulnerabilities and Exposures (CVEs) from multiple public security feeds. Featuring a **sleek colorful CLI console** and a **premium self-hostable glassmorphic Web Dashboard** customized in a Crimson, Rose, and Charcoal color palette.

---

## ✨ Features

- **Multi-Source Aggregation**: Seamlessly ingests feeds from the NVD API v2.0 (using exponential backoffs and personal API keys), CISA's official Known Exploited Vulnerabilities (KEV) JSON catalogue, and GitHub Security Advisories RSS feeds.
- **Smart Data Normalization**: Homogenizes heterogeneous feed layouts into a standard internal SQLite schema, resolving date formats and matching CPE vendors/products.
- **Composite Prioritization & Enrichment**: Computes custom operational severity scores ($0.0 \text{ to } 10.0$) and levels (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), boosted by CISA KEV exploitation status ($+2.5$) and general public exploit availability ($+1.5$).
- **Technology Watchlists**: Monitors target products and systems (e.g., `linux`, `kernel`, `npm`, `openssl`) case-insensitively with regex word boundary matching on CVE descriptions and vendors, generating instant security alerts.
- **Flexible Reporting**: Exports vulnerability lists into GitHub Flavored Markdown (GFM) tables, flat CSV matrices, or structured JSON arrays.
- **Premium Self-Hostable Dashboard**: Integrated with a background thread scheduler (APScheduler) that syncs feeds every 4 hours, displaying visual stats widgets, live watchlists, search filters, and alert monitors.

---

## 🏗️ System Architecture

```text
  [ CISA KEV JSON ]      [ NVD API v2.0 ]      [ GitHub Advisories RSS ]
         │                      │                         │
         └──────────────┬───────┴─────────────────────────┘
                        ▼
            Feed Collection Engine (src/ingestion/)
                        │
                        ▼
            Data Normalization Engine (src/processing/normalizer.py)
                        │
                        ▼
            Enrichment & Prioritization (src/processing/prioritizer.py)
                        │
                        ▼
            Technology Watchlist Matcher (src/processing/watch_matcher.py)
                        │
                        ▼
             SQLite Database Layer (data/cve.db)
                        │
            ┌───────────┴───────────┐
            ▼                       ▼
   Sleek Rich CLI Portal    Self-Hostable Flask Dashboard (src/web/)
   (src/cli.py)             - Background Worker (APScheduler)
                            - Glassmorphic Web Portal (templates/index.html)
```

---

## 📁 Directory Structure

```text
cve_aggregator/
├── .env                  # API keys and system environment properties
├── requirements.txt      # Python library dependencies
├── README.md             # Core project documentation
├── data/
│   └── cve.db            # Persistent SQLite database (auto-generated)
├── docs/
│   ├── srs.md            # Software Requirements Specification
│   └── architecture.md   # High-level developer architecture
├── reports/
│   └── latest_criticals.md # Sample exported intelligence report
└── src/
    ├── __init__.py
    ├── config.py         # Global variables, watchlist defaults, and configurations
    ├── database.py       # SQL schema migrations and raw data interface queries
    ├── ingest_pipeline.py# Orchestrator conducting the ETL ingestion pipeline
    ├── reporting.py      # Markdown, JSON, and CSV export compilers
    ├── cli.py            # Colorful interactive console command suite
    ├── ingestion/
    │   ├── cisa_client.py  # Official CISA KEV feed downloader
    │   ├── nvd_client.py   # Secure NVD API v2 parser with rate-limit buffers
    │   └── github_client.py# Security Advisory Atom feed parser
    ├── processing/
    │   ├── normalizer.py   # Schema homogenizer and date parser
    │   ├── prioritizer.py  # Composite score and severity evaluator
    │   └── watch_matcher.py# Regex-bound watchlist monitor and alert logger
    └── web/
        ├── app.py        # Flask server with background APScheduler integration
        └── templates/
            └── index.html # Custom Crimson-themed dashboard UI templates
```

---

## 🚀 Setup & Installation

### 1. Prerequisites
- Python 3.8 or higher
- Pip package manager
- SQLite3 database support

### 2. Clone & Install Dependencies
Navigate to the project root directory and execute:
```bash
pip install -r requirements.txt
```

### 3. Environment Configurations
Create a `.env` file in the project root:
```env
# Personal NVD API key (requested from NVD website)
NVD_API_KEY=your_nvd_api_key_here

# Database File Target Location
DATABASE_PATH=data/cve.db

# Feed Ingestion Schedule (Web UI Background Scheduler interval in hours)
FETCH_INTERVAL_HOURS=4
```

---

## 💻 Command-Line Interface (CLI) Reference

Always prefix execution with `PYTHONPATH=.` from the project root to properly resolve source imports.

### 1. Ingest Vulnerability Feeds
Fills database by parsing feeds published/modified in the last $N$ days:
```bash
PYTHONPATH=. python src/cli.py fetch --days 1
```

### 2. Search and Query Database
Filter stored entries dynamically:
- **Search by keyword**:
  ```bash
  PYTHONPATH=. python src/cli.py search --query "linux"
  ```
- **Filter by severity levels**:
  ```bash
  PYTHONPATH=. python src/cli.py search --severity CRITICAL --limit 10
  ```
- **Show CISA KEV Exploits only**:
  ```bash
  PYTHONPATH=. python src/cli.py search --kev --limit 5
  ```

### 3. Track Watchlist Technologies
Add or remove monitored search keywords case-insensitively:
- **List Monitored Keywords**:
  ```bash
  PYTHONPATH=. python src/cli.py watchlist list
  ```
- **Add Monitored Keyword**:
  ```bash
  PYTHONPATH=. python src/cli.py watchlist add --tech "openssl"
  ```
- **Remove Monitored Keyword**:
  ```bash
  PYTHONPATH=. python src/cli.py watchlist remove --tech "npm"
  ```

### 4. Monitor Security Alerts
Display active alarms generated by watchlist hits:
```bash
PYTHONPATH=. python src/cli.py alerts --limit 10
```

### 5. Compile Security Reports
Export database queries directly into structured report files:
```bash
# Export Critical CVEs into Markdown format
PYTHONPATH=. python src/cli.py report --format markdown --output reports/critical_report.md --severity CRITICAL

# Export 7-day vulnerability scope to CSV spreadsheet
PYTHONPATH=. python src/cli.py report --format csv --output reports/weekly.csv --days 7
```

---

## 🎨 Self-Hosted Web Dashboard

Start the Flask-backed self-hostable intelligence dashboard:
```bash
PYTHONPATH=. python src/web/app.py
```
Open **`http://127.0.0.1:8000`** in your browser.

### Features:
- **APScheduler Background Synchronization**: Triggers `fetch --days 1` every 4 hours without interrupting web server response threads.
- **Glassmorphic Visualization Cards**: Show total database records, KEV listings, critical vulnerabilities, and active alerts.
- **Unified Filter Bar**: Allows live text searching, severity filtering, and CISA KEV toggling on database rows.
- **Sidebar Watchlist Controls**: Allows administrators to immediately add or delete technology keywords with real-time sidebar alert updates.
- **Curated Crimson Palette**: Mapped to Crimson Red (`#b91c1c`), Pastel Rose (`#fda4af`), Charcoal Slate (`#151c27`), and readable Light Rose White (`#fff1f2`).

---

## 🛡️ Recruiter & Resume Positioning
This project serves as a showcase of:
- **Automated Security Workflows**: Designing custom ingestion loops, rate-limit controllers, and regex boundary scanners.
- **Production Backend Engineering**: Advanced SQLite transaction upserts, APScheduler thread controls, and Flask architecture.
- **Actionable Intelligence Systems**: Implementing customized mathematical prioritization systems instead of superficial aesthetic templates.
