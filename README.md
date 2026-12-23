# ⬡ CyberReport

> **Local Security Operations & Incident Investigation Platform** — *Turn raw triage logs, indicators, and audit trails into court-ready, A4-formatted incident dossiers without touching your backend routes.*

CyberReport pairs a Flask API backend with a zero-build single-file HTML command center (`frontend/CyberReport.html`). Analysts can register incidents, score risk on an Impact × Urgency matrix, attach evidence, pivot through threat intelligence, and generate a **9-section Cybersecurity Incident Investigation Report** (`CR-IR-XXXX`) that strictly separates recorded facts from suggested response actions.

---

## Table of Contents

- [Architecture at a Glance](#architecture-at-a-glance)
- [Capabilities & Investigation Workflow](#capabilities--investigation-workflow)
- [The 9-Section Investigation Report](#the-9-section-investigation-report)
- [Repository Map](#repository-map)
- [Quickstart (Local Lab)](#quickstart-local-lab)
- [API & Frontend Contract](#api--frontend-contract)
- [Reporting Integrity & Guardrails](#reporting-integrity--guardrails)
- [Verification Checklist](#verification-checklist)

---

## Architecture at a Glance

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                        Browser Command Center                         │
│  frontend/CyberReport.html (127.0.0.1:5500)                             │
│  • Dashboard & KPIs   • Incident Drawer   • Threat Intel   • A4 PDF     │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │ REST / JSON & Multipart (API_BASE)
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                         Flask Backend Service                         │
│  backend/app.py (127.0.0.1:5000/api)                                    │
│  └── services/                                                          │
│       ├── severity.py     (Impact × Urgency scoring)                    │
│       ├── validation.py   (Payload & input checks)                      │
│       ├── virustotal.py   (Domain, URL & hash lookups)                │
│       └── abuseipdb.py    (IPv4/IPv6 reputation lookups)              │
└─────────────────────────────────────────────────────────────────────────┘
