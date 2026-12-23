# CyberReport

A local security operations and incident-management platform featuring a Flask REST API backend, threat-intelligence integrations, and a single-file HTML frontend with a multi-section A4-ready Cybersecurity Incident Investigation Report.

## Overview

CyberReport helps security analysts and local teams register, triage, investigate, and document security incidents without altering existing incident-management workflows. The repository separates the backend API (`backend/`) and the browser-based workspace (`frontend/`), and includes an upgraded print/PDF reporting module inside `CyberReport.html` that clearly separates recorded investigation data from suggested response recommendations.

## Key Features

- **Dashboard & Analytics**: KPI cards (total, active, high-priority, and resolved incidents), recent incident queue, severity/status summaries, 6-month trend bars, and an Impact × Urgency severity matrix.
- **Incident Lifecycle Management**: Register incidents, search and filter Incident History, export filtered CSVs, update status/impact/urgency inside a slide-over drawer, and delete records.
- **Investigation Workspace**: Manage uploaded evidence metadata/files, add investigator notes, inspect timeline entries, and review audit history.
- **Threat Intelligence Lookups**: Check domains, URLs, file hashes via VirusTotal and IP addresses via AbuseIPDB as supporting investigation context.
- **Professional Incident Investigation Report**: Generates a 9-section report (`CR-IR-XXXX`) with a cover page, confidentiality label, executive summary, risk assessment, findings, evidence register, timeline, audit history, response recommendations, conclusion, sign-off blocks, clipboard copy, and A4 `@media print` styling with page numbering.

## Project Structure

```text
CyberReport-main/
├── .gitignore
├── project_structure.txt
├── backend/
│   ├── .env.example
│   ├── app.py
│   ├── requirements.txt
│   ├── requirements-lock.txt
│   └── services/
│       ├── __init__.py
│       ├── abuseipdb.py
│       ├── severity.py
│       ├── validation.py
│       └── virustotal.py
└── frontend/
    ├── .gitignore
    ├── CyberReport.html
    ├── CyberReport.html.backup_20261223_155119
    └── README.md
