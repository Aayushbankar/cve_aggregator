# 🏛️ Developer & Architecture Reference

This document provides a deep-dive analysis of the internal mechanics, algorithmic logic, and technical design patterns governing the **CVE Intelligence Aggregator**.

---

## 1. Complete System Data Flow

```text
       INGESTION PHASE                  NORMALIZATION PHASE                 ENRICHMENT & STORAGE
┌────────────────────────────┐    ┌─────────────────────────────┐    ┌─────────────────────────────────┐
│ CISA KEV client:           │    │ Extract:                    │    │ Compute Composite Priority      │
│ JSON parse -> list         │───>│ - cve_id                    │───>│ - CVSS Base Score               │
├────────────────────────────┤    │ - description               │    │ - KEV Boost (+2.5)              │
│ NVD API v2 client:         │    │ - published/modified dates  │    │ - Public Exploit Boost (+1.5)   │
│ HTTP API -> JSON parse     │───>│ - raw references list       │    └────────────────┬────────────────┘
├────────────────────────────┤    │ - CPE vendor/product mappings│                     │
│ GitHub Advisory client:    │    └─────────────────────────────┘                     ▼
│ RSS/Atom parse -> list     │                                       ┌─────────────────────────────────┐
└────────────────────────────┘                                       │ Technology Watchlist Scanners   │
                                                                     │ - Case-insensitive Regex match  │
                                                                     │ - Trigger watch alerts          │
                                                                     └────────────────┬────────────────┘
                                                                                      │
                                                                                      ▼
                                                                     ┌─────────────────────────────────┐
                                                                     │ SQLite Database Layer           │
                                                                     │ - ON CONFLICT DO UPDATE         │
                                                                     └─────────────────────────────────┘
```

---

## 2. Ingestion Clients

Each ingestion client is fully decoupled and located inside `src/ingestion/`:

1. **CISA KEV Client (`cisa_client.py`)**:
   - Downloads CISA's official list of vulnerabilities known to be actively exploited in the wild.
   - Parses the JSON stream directly, retrieving `cveID`, `shortDescription`, `vendorProject`, and `product` fields.
   
2. **NVD API v2 Client (`nvd_client.py`)**:
   - Implements robust query parameters to filter by publish/modification date boundaries.
   - Restricts operations to compliant NVD v2.0 parameters.
   - Reads your secure API key from `.env` (`NVD_API_KEY`) to achieve a high rate-limit capacity.
   - Built-in exponential backoff retry algorithms to handle rate-limit spikes (`403` or `503` headers) gracefully.

3. **GitHub Security Advisories Client (`github_client.py`)**:
   - Parses GitHub’s Atom feed for security advisories using the lightweight `feedparser` library.
   - Normalizes references and matches regex patterns to isolate relevant standard CVE-IDs.

---

## 3. Data Normalization Schema

Inconsistent dates (ISO formats, milliseconds, or raw timezone configurations) are homogenized using robust datetime parsers in [normalizer.py](file:///home/legion/projects/cve_aggregator/src/processing/normalizer.py).
We isolate standardized product targets from Common Platform Enumeration (CPE) strings when available:
- **CPE Format**: `cpe:2.3:a:vendor:product:version:...`
- The normalizer extracts the exact **vendor** and **product** strings, saving them into indexed columns in SQLite to allow ultra-fast search queries.

---

## 4. Operational Prioritization Algorithm

Operational security teams cannot simply rely on raw CVSS scores, as they fail to reflect active exploitation trends. The platform utilizes a customized composite prioritization algorithm located in [prioritizer.py](file:///home/legion/projects/cve_aggregator/src/processing/prioritizer.py):

$$\text{Composite Score} = \min\left(10.0, \text{CVSS Base Score} + \text{KEV Boost} + \text{Public Exploit Boost}\right)$$

- **CVSS Base Score**: Derived directly from NVD metrics (defaults to $5.0$ if CVSS is unavailable).
- **KEV Boost ($+2.5$)**: Added if CISA verifies the CVE is actively used in wild campaigns.
- **Public Exploit Boost ($+1.5$)**: Added if GitHub security advisories or NVD metadata logs verify general exploit proof-of-concept availability.
- **Scale Cap**: The composite score is mathematically capped at $10.0$ to remain uniform.

### Severity Classifications:
- **`CRITICAL`**: Composite Score $\ge 9.0$
- **`HIGH`**: Composite Score $7.0 \text{ to } 8.9$
- **`MEDIUM`**: Composite Score $4.0 \text{ to } 6.9$
- **`LOW`**: Composite Score $< 4.0$

---

## 5. Technology Watchlist Matching Engine

Monitored technology terms (e.g., `linux`, `kernel`, `npm`) are matched case-insensitively using regex word-boundary anchors in [watch_matcher.py](file:///home/legion/projects/cve_aggregator/src/processing/watch_matcher.py):

$$\text{Regex Pattern} = \text{r}\text{"\b" + re.escape(tech) + r"\b"}$$

### Match Target Scopes:
- **Vulnerability Description** (searches for occurrences of the technology term).
- **Extracted CPE Vendor** field.
- **Extracted CPE Product** field.

If a match is detected, the engine automatically triggers an alert entry in the SQLite `alerts` table and prints a terminal highlight notification.

---

## 6. SQLite Schema Design

The persistence layer in [database.py](file:///home/legion/projects/cve_aggregator/src/database.py) utilizes three optimized tables:

### Table: `vulnerabilities`
Stores standardized historical intelligence:
```sql
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT UNIQUE NOT NULL,
    description TEXT,
    cvss_score REAL,
    severity TEXT,
    composite_score REAL,
    kev_status INTEGER DEFAULT 0,
    exploit_status INTEGER DEFAULT 0,
    vendor TEXT,
    product TEXT,
    published_date TEXT,
    last_modified_date TEXT,
    references_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_cve_id ON vulnerabilities(cve_id);
CREATE INDEX IF NOT EXISTS idx_severity ON vulnerabilities(severity);
```

### Table: `watchlists`
Monitors active targets:
```sql
CREATE TABLE IF NOT EXISTS watchlists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    technology_name TEXT UNIQUE NOT NULL
);
```

### Table: `alerts`
Tracks watchlist triggers:
```sql
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    cvss_score REAL,
    severity TEXT,
    description TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(cve_id) REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE
);
```

---

## 7. Background APScheduler Thread Architecture

The dashboard integrates an asynchronous background thread coordinator inside Flask's lifecycle context:

- **Library**: `apscheduler.schedulers.background.BackgroundScheduler`
- **Execution Mode**: Runs concurrently inside the main Flask application context without blocking page requests.
- **Schedule Cycle**: Configured by the `FETCH_INTERVAL_HOURS` variable in `.env` (defaults to every 4 hours).
- **Concurrency Protection**: The ingestion engine uses database locking flags to ensure simultaneous CLI manual runs and background scheduled updates never lock SQLite connections.
