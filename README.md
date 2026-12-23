# ⬡ CyberReport

> **Local Security Operations & Incident Investigation Platform** — Turn raw triage logs, indicators, and audit trails into structured, A4-formatted incident dossiers without changing your backend routes.

CyberReport combines a Flask REST API backend with a zero-build, single-file HTML command center (`frontend/CyberReport.html`).

Analysts can register incidents, assess risk using an Impact × Urgency matrix, attach digital evidence, investigate indicators through threat intelligence integrations, and generate a **9-section Cybersecurity Incident Investigation Report** with a unique reference (`CR-IR-XXXX`).

The reporting module distinguishes recorded facts from suggested response actions to support investigation integrity.

---

## Table of Contents

1. [Architecture](#architecture)
2. [Features](#features)
3. [Investigation Report](#the-9-section-investigation-report)
4. [Repository Structure](#repository-structure)
5. [Installation and Quickstart](#installation-and-quickstart)
6. [API Endpoints](#api-endpoints)
7. [Reporting Integrity](#reporting-integrity)
8. [Verification Checklist](#verification-checklist)

---

## Architecture

```text
┌──────────────────────────────────────────────────────────────┐
│                    Browser Command Center                    │
│                                                              │
│  frontend/CyberReport.html                                   │
│  http://127.0.0.1:5500                                       │
│                                                              │
│  Dashboard | Incident History | Analytics | Investigation   │
│  Evidence | Threat Intelligence | A4 PDF Reports             │
└──────────────────────────────┬───────────────────────────────┘
                               │
                         REST API / JSON
                         Multipart Uploads
                               │
                               ▼
┌──────────────────────────────────────────────────────────────┐
│                    Flask Backend Service                     │
│                                                              │
│  backend/app.py                                              │
│  http://127.0.0.1:5000/api                                  │
│                                                              │
│  services/                                                   │
│  ├── severity.py       Impact × Urgency scoring              │
│  ├── validation.py     Input and file validation             │
│  ├── virustotal.py     VirusTotal integration                │
│  └── abuseipdb.py      AbuseIPDB integration                 │
│                                                              │
│  Database: SQLite                                            │
└──────────────────────────────────────────────────────────────┘
```

---

## Features

### 1. Dashboard and Analytics

- Live incident statistics:
  - Total incidents
  - Open and Investigating incidents
  - Critical and High severity incidents
  - Resolved incidents
- Six-month incident activity trends.
- Incident breakdown by category, status, and severity.
- Interactive Impact × Urgency severity matrix.

### 2. Incident Management

- Register and manage cybersecurity incidents.
- Calculate severity automatically using Impact × Urgency.
- Update incident details and investigation status.
- Search incidents by ID, title, and description.
- Filter by severity, status, and incident type.
- Export filtered incident records to CSV.

Supported incident types:

- Phishing
- Malware
- Ransomware
- DDoS
- Data breach
- Other

Supported statuses:

- Open
- Investigating
- Resolved

### 3. Investigation Drawer

The investigation interface provides dedicated sections for managing incident information.

**Overview**
- View incident details.
- Update status, impact, and urgency.
- Inspect calculated severity.
- Delete incidents.

**Evidence Management**
- Upload and download supporting evidence.
- Maximum upload size: 10 MB.
- Supported formats: PNG, JPG, JPEG, LOG, TXT, PCAP, PCAPNG.

**Investigation Notes**
- Append investigator findings.
- Maintain timestamped notes.

**Timeline and Audit History**
- Review chronological incident events.
- Inspect backend-recorded changes and actor information.

**Threat Intelligence**
- VirusTotal indicator lookups.
- AbuseIPDB IP reputation lookups.

**Reporting**
- Preview investigation reports.
- Copy report text.
- Print or save reports as A4 PDF.

---

## The 9-Section Investigation Report

CyberReport generates a structured investigation dossier using `buildReportHTML()`.

Each report includes the classification:

`CONFIDENTIAL · SECURITY DOCUMENT`

| Section | Title | Description |
|---|---|---|
| Cover | Report Cover | Branded title page, report reference ID, generation timestamp |
| 01 | Executive Summary | Incident overview, KPI strip, risk score, severity |
| 02 | Incident Information | Incident metadata and recorded description |
| 03 | Risk Assessment | Impact × Urgency calculation and severity classification |
| 04 | Investigation Findings | Recorded investigator notes |
| 05 | Evidence Register | Supporting evidence metadata |
| 06 | Incident Timeline | Chronological incident events |
| 07 | Audit History | Backend-recorded changes and actor information |
| 08 | Response Recommendations | Suggested response actions based on incident context |
| 09 | Conclusion and Disposition | Current incident posture, limitations, and sign-off fields |

Reports can be previewed and printed or saved as PDF using the browser's print functionality.

---

## Repository Structure

```text
CyberReport/
│
├── .gitignore
├── README.md
├── project_structure.txt
│
├── backend/
│   ├── .env.example
│   ├── app.py
│   ├── requirements.txt
│   ├── requirements-lock.txt
│   │
│   ├── services/
│   │   ├── __init__.py
│   │   ├── abuseipdb.py
│   │   ├── severity.py
│   │   ├── validation.py
│   │   └── virustotal.py
│   │
│   └── uploads/
│       └── evidence/
│
└── frontend/
    ├── .gitignore
    ├── CyberReport.html
    └── README.md
```

The root README documents the complete project. The frontend README can contain frontend-specific development notes.

---

## Installation and Quickstart

### Prerequisites

- Python 3.10 or later recommended.
- Git.
- A modern web browser.
- VirusTotal and AbuseIPDB API keys for their respective integrations.

### 1. Clone the Repository

```bash
git clone https://github.com/samarthlagad/CyberReport
cd CyberReport
```

### 2. Set Up the Backend

Navigate to the backend directory:

```powershell
cd backend
```

Create a virtual environment:

```powershell
python -m venv venv
```

Activate it:

```powershell
.\venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
pip install -r requirements.txt
```

Create your environment configuration:

```powershell
Copy-Item .env.example .env
```

Add the required API credentials to `.env` if you intend to use the threat intelligence integrations.

Start the Flask backend:

```powershell
python app.py
```

The backend should be available at:

```text
http://127.0.0.1:5000
```

The API base URL is:

```text
http://127.0.0.1:5000/api
```

### 3. Start the Frontend

Open a second PowerShell terminal.

Navigate to the frontend directory:

```powershell
cd CyberReport/frontend
```

Start the local HTTP server:

```powershell
py -m http.server 5500
```

Open the application:

```text
http://127.0.0.1:5500/CyberReport.html
```

The frontend communicates with the Flask backend through the configured API base URL.

---

## API Endpoints

The frontend expects the following backend endpoints:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/incidents` | Retrieve incidents |
| POST | `/api/incidents` | Register an incident |
| PUT | `/api/incidents/<id>` | Update an incident |
| DELETE | `/api/incidents/<id>` | Delete an incident |
| GET | `/api/incidents/<id>/notes` | Retrieve investigation notes |
| POST | `/api/incidents/<id>/notes` | Add an investigation note |
| GET | `/api/incidents/<id>/evidence` | Retrieve evidence records |
| POST | `/api/incidents/<id>/evidence` | Upload evidence |
| GET | `/api/incidents/<id>/audit` | Retrieve audit history |
| GET | `/api/incidents/<id>/timeline` | Retrieve incident timeline |
| POST | `/api/investigate/virustotal` | Perform VirusTotal lookup |
| POST | `/api/investigate/abuseipdb` | Perform AbuseIPDB lookup |

### Severity Calculation

Incident severity is calculated using:

```text
Risk Score = Impact × Urgency
```

| Risk Score | Severity |
|---|---|
| 1–2 | Low |
| 3–5 | Medium |
| 6–11 | High |
| 12–16 | Critical |

Both Impact and Urgency use a scale of 1–4.

---

## Reporting Integrity and Guardrails

CyberReport follows several reporting principles:

**1. Recommendations are not remediation**

Response recommendations are suggestions based on incident context. They do not represent proof that containment, eradication, or recovery has occurred.

**2. Absence of evidence is not evidence of absence**

Empty or unavailable records in investigation sections indicate that information was unavailable or not returned when the report was generated. They do not establish that an event never occurred.

**3. Evidence preservation**

Uploaded evidence should be preserved and handled carefully. Reports display evidence metadata; they do not replace the original evidence files.

**4. Audit transparency**

Audit entries represent backend-recorded changes and should not be interpreted as a complete record of every external activity.

**5. Secret management**

API keys and other credentials must remain in local environment configuration and must not be committed to the public repository.

**6. Backup preservation**

Create timestamped backups before major frontend or backend modifications. Keep backup files outside active serving paths.

---

## Verification Checklist

After starting the application, verify the following:

- [ ] Flask backend starts successfully.
- [ ] Frontend loads in the browser.
- [ ] Dashboard retrieves incident data.
- [ ] New incidents can be registered.
- [ ] Severity calculation works correctly.
- [ ] Incident search and filters work.
- [ ] Incident status and details can be updated.
- [ ] Evidence can be uploaded and downloaded.
- [ ] Investigation notes are saved and retrieved.
- [ ] Timeline and audit history load correctly.
- [ ] VirusTotal and AbuseIPDB integrations work when configured.
- [ ] CSV export works with active filters.
- [ ] Investigation report preview generates all nine sections.
- [ ] Copy report text works.
- [ ] Print / Save as PDF produces an A4-formatted report.

---

## Project Purpose

CyberReport is designed as a local security operations and incident investigation platform that brings incident tracking, evidence management, threat intelligence, audit visibility, and structured reporting into one interface.

It demonstrates the integration of:

- Python and Flask backend development.
- SQLite database management.
- REST API integration.
- HTML, CSS, and JavaScript frontend development.
- Cybersecurity incident response workflows.
- Threat intelligence integrations.
- Evidence handling and investigation reporting.

**CyberReport — From incident detection to structured investigation reporting.**
