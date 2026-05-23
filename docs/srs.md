# Software Requirements Specification (SRS)

# Project Title

CVE Intelligence Aggregator

---

# 1. Introduction

## 1.1 Purpose

The purpose of this project is to design and develop a centralized vulnerability intelligence aggregation platform that collects, normalizes, enriches, prioritizes, and reports Common Vulnerabilities and Exposures (CVEs) from multiple public security intelligence sources.

The platform is intended to assist:

* security analysts
* SOC teams
* developers
* infrastructure administrators
* cybersecurity students

in tracking relevant vulnerabilities efficiently.

The system focuses on:

* automation
* operational usability
* actionable intelligence
* lightweight deployment
* security workflow integration

rather than dashboard aesthetics.

---

# 1.2 Project Scope

The system will:

* aggregate CVE feeds from multiple sources
* normalize inconsistent vulnerability data
* enrich vulnerabilities with contextual metadata
* prioritize vulnerabilities based on severity and exploitability
* support technology-specific tracking
* generate automated security reports
* provide searchable historical CVE storage
* support alerting workflows

The project is NOT intended to:

* exploit vulnerabilities
* perform penetration testing
* provide malware capabilities
* scan systems actively
* replace enterprise SIEM platforms

---

# 1.3 Target Users

## Primary Users

* cybersecurity interns
* SOC analysts
* security researchers
* developers
* system administrators

## Secondary Users

* educational institutions
* homelab users
* open-source contributors

---

# 1.4 Objectives

## Technical Objectives

* demonstrate Python backend engineering
* demonstrate API integration
* demonstrate security workflow automation
* demonstrate vulnerability intelligence handling
* demonstrate database and scheduling logic

## Security Objectives

* improve vulnerability awareness
* prioritize critical threats
* reduce manual monitoring effort
* correlate exploitability indicators

---

# 2. System Overview

The system will consist of:

## Core Components

### 1. Feed Collection Engine

Responsible for fetching vulnerability intelligence from external sources.

### 2. Data Normalization Engine

Converts heterogeneous feed formats into a unified internal structure.

### 3. Enrichment Engine

Adds contextual metadata:

* CVSS
* exploit availability
* CISA KEV status
* vendor mappings
* CWE classification

### 4. Prioritization Engine

Assigns operational severity scores.

### 5. Storage Layer

Stores historical vulnerability data.

### 6. Reporting Engine

Generates human-readable reports.

### 7. Alerting Engine

Notifies users about important vulnerabilities.

### 8. Search & Filtering Interface

Allows users to search vulnerabilities.

---

# 3. Functional Requirements

# 3.1 Feed Aggregation Module

## Description

The system shall periodically fetch CVE information from external sources.

## Supported Sources

### Mandatory

* NVD API
* CISA Known Exploited Vulnerabilities (KEV)
* GitHub Security Advisories

### Optional

* ExploitDB
* Reddit security feeds
* Hacker News security discussions
* vendor RSS feeds

---

## Functional Requirements

### FR-1

The system shall fetch CVE data periodically.

### FR-2

The system shall support configurable fetch intervals.

### FR-3

The system shall detect duplicate CVEs.

### FR-4

The system shall log failed API requests.

### FR-5

The system shall retry failed requests.

---

# 3.2 Data Normalization Module

## Description

Different feeds provide inconsistent structures.

The system shall standardize all vulnerability records.

---

## Standardized Fields

* CVE ID
* description
* CVSS score
* severity
* CWE
* affected vendor
* affected product
* published date
* modified date
* references
* exploit status
* KEV status

---

## Functional Requirements

### FR-6

The system shall normalize all vulnerability entries into a unified schema.

### FR-7

The system shall remove malformed entries.

---

# 3.3 Enrichment Engine

## Description

The enrichment engine shall provide operational context.

---

## Enrichment Sources

* CVSS
* EPSS
* KEV
* exploit references
* vendor advisories

---

## Functional Requirements

### FR-8

The system shall enrich CVEs using KEV status.

### FR-9

The system shall identify publicly exploited vulnerabilities.

### FR-10

The system shall categorize vulnerabilities by severity.

---

# 3.4 Prioritization Engine

## Description

The system shall prioritize vulnerabilities based on operational relevance.

---

## Priority Factors

* CVSS score
* exploit availability
* KEV listing
* ransomware association
* recency
* watched technologies

---

## Priority Levels

* Critical
* High
* Medium
* Low

---

## Functional Requirements

### FR-11

The system shall calculate priority scores.

### FR-12

The system shall support customizable prioritization rules.

---

# 3.5 Technology Watchlists

## Description

Users shall monitor technologies relevant to them.

---

## Examples

* Linux
* Docker
* PostgreSQL
* Ollama
* Node.js
* OpenSSL

---

## Functional Requirements

### FR-13

Users shall create watchlists.

### FR-14

The system shall highlight matching vulnerabilities.

### FR-15

The system shall generate targeted alerts.

---

# 3.6 Reporting Module

## Description

The system shall generate operational reports.

---

## Report Types

### Daily Summary

* new CVEs
* critical vulnerabilities
* KEV additions

### Weekly Report

* vulnerability trends
* vendor trends
* high-risk technologies

### Watchlist Report

* vulnerabilities affecting tracked technologies

---

## Export Formats

* Markdown
* JSON
* CSV

---

## Functional Requirements

### FR-16

The system shall generate scheduled reports.

### FR-17

The system shall export reports.

---

# 3.7 Alerting Module

## Description

Users shall receive alerts for important vulnerabilities.

---

## Alert Conditions

* CVSS > 9
* KEV addition
* exploit availability
* watched technology match

---

## Delivery Channels

### Mandatory

* terminal alerts
* markdown reports

### Optional

* email
* Discord webhook
* Telegram

---

## Functional Requirements

### FR-18

The system shall generate real-time alerts.

### FR-19

The system shall avoid duplicate alerts.

---

# 3.8 Search & Filtering

## Description

Users shall query stored vulnerabilities.

---

## Search Filters

* CVE ID
* vendor
* product
* severity
* KEV status
* exploit availability
* date range

---

## Functional Requirements

### FR-20

Users shall search stored CVEs.

### FR-21

Users shall filter results dynamically.

---

# 4. Non-Functional Requirements

# 4.1 Performance

### NFR-1

The system shall process at least 10,000 CVEs efficiently.

### NFR-2

API fetch operations should complete within acceptable time limits.

---

# 4.2 Reliability

### NFR-3

The system shall gracefully handle API failures.

### NFR-4

The system shall maintain persistent storage integrity.

---

# 4.3 Security

### NFR-5

API keys shall not be hardcoded.

### NFR-6

Sensitive configuration values shall use environment variables.

### NFR-7

The system shall sanitize external feed inputs.

---

# 4.4 Maintainability

### NFR-8

The project shall use modular architecture.

### NFR-9

The project shall separate:

* ingestion
* processing
* reporting
* storage

---

# 4.5 Scalability

### NFR-10

New intelligence sources should be addable with minimal modification.

---

# 5. System Architecture

# High-Level Architecture

```text
External Sources
       ↓
Feed Collection Engine
       ↓
Normalization Engine
       ↓
Enrichment Engine
       ↓
Prioritization Engine
       ↓
SQLite Database
       ↓
Reporting / Alerts / Search
```

---

# 6. Database Design

# Table: vulnerabilities

| Field          | Type     |
| -------------- | -------- |
| id             | INTEGER  |
| cve_id         | TEXT     |
| description    | TEXT     |
| cvss_score     | REAL     |
| severity       | TEXT     |
| kev_status     | BOOLEAN  |
| exploit_status | BOOLEAN  |
| vendor         | TEXT     |
| product        | TEXT     |
| published_date | DATETIME |
| references     | TEXT     |

---

# Table: watchlists

| Field           | Type    |
| --------------- | ------- |
| id              | INTEGER |
| technology_name | TEXT    |

---

# Table: alerts

| Field      | Type     |
| ---------- | -------- |
| id         | INTEGER  |
| cve_id     | TEXT     |
| alert_type | TEXT     |
| created_at | DATETIME |

---

# 7. Technology Stack

# Core Stack

| Component     | Technology               |
| ------------- | ------------------------ |
| Language      | Python                   |
| Database      | SQLite                   |
| HTTP Requests | requests/httpx           |
| Scheduling    | APScheduler              |
| Parsing       | BeautifulSoup/feedparser |
| CLI           | argparse/Typer           |
| API Framework | FastAPI (optional)       |
| Reporting     | Markdown/CSV             |

---

# 8. API Design (Optional)

# Endpoints

## GET /cves

Retrieve stored vulnerabilities.

---

## GET /cves/{id}

Retrieve specific CVE.

---

## GET /watchlist

Retrieve tracked technologies.

---

## POST /watchlist

Add watched technology.

---

## GET /alerts

Retrieve active alerts.

---

# 9. User Interface

# Phase 1

CLI-only interface.

Reason:
Focus on security workflow quality over frontend complexity.

---

# Phase 2

Minimal dashboard.

Possible frameworks:

* Flask
* FastAPI
* HTMX

Avoid:

* React complexity
* excessive frontend engineering

---

# 10. Logging & Monitoring

The system shall maintain:

* API logs
* ingestion logs
* parsing errors
* alert logs
* scheduler logs

---

# 11. Error Handling

The system shall:

* retry failed requests
* log malformed responses
* skip corrupted entries
* prevent duplicate inserts

---

# 12. Future Enhancements

## Possible Extensions

* EPSS integration
* CVE trend analytics
* container deployment
* Docker support
* Elasticsearch backend
* Slack integration
* IOC correlation
* AI-assisted summarization
* exploit prediction scoring

---

# 13. Development Phases

# Phase 1 — MVP

Duration: 3–5 days

### Features

* NVD ingestion
* SQLite storage
* CLI search
* severity filtering
* markdown reports

---

# Phase 2 — Operational Features

Duration: 1 week

### Features

* KEV integration
* watchlists
* prioritization
* scheduling
* automated alerts

---

# Phase 3 — Advanced Features

Duration: 2–3 weeks

### Features

* dashboards
* analytics
* APIs
* threat correlation

---

# 14. Resume Positioning

# Recommended Resume Title

## CVE Intelligence Aggregator

### Resume Description

* Developed a Python-based vulnerability intelligence aggregation platform integrating NVD, CISA KEV, and GitHub Security Advisories.
* Implemented CVE normalization, severity prioritization, and watchlist-based alerting workflows.
* Built automated reporting pipelines for vulnerability monitoring and operational security analysis.

---

# 15. Recruiter Value

This project demonstrates:

* Python automation
* API integration
* operational cybersecurity workflows
* vulnerability management understanding
* backend engineering
* parsing and enrichment logic
* practical security tooling development

This is substantially stronger than:

* generic AI chatbots
* basic encryption demos
* copied pentesting tools
* superficial hacking projects.
    