
import os
import re
import sqlite3
from pathlib import Path
from datetime import datetime

from flask import Flask, jsonify, request
from flask_cors import CORS

# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

CORS(app, resources={r"/api/*": {"origins": [
    "http://localhost:5500",
    "http://127.0.0.1:5500",
    "http://localhost:5173",
    "http://127.0.0.1:5173"
]}})

BASE_DIR = Path(__file__).resolve().parent
DB = BASE_DIR / "cyberreport.db"

ALLOWED_EVIDENCE = {
    "png", "jpg", "jpeg", "log", "txt", "pcap", "pcapng"
}

ALLOWED_STATUSES = {
    "Open", "Investigating", "Resolved"
}

ALLOWED_TYPES = {
    "Phishing", "Malware", "Ransomware",
    "DDoS", "Data breach", "Other"
}


# --------------------------------------------------
# DATABASE CONNECTION
# --------------------------------------------------

def db():
    connection = sqlite3.connect(DB)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def now():
    return datetime.now().isoformat(sep=" ", timespec="seconds")


def init():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            incident_type TEXT,
            description TEXT,
            impact INTEGER NOT NULL,
            urgency INTEGER NOT NULL,
            severity TEXT NOT NULL,
            status TEXT DEFAULT 'Open',
            created_at TEXT
        );

        CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            notes TEXT NOT NULL,
            investigator TEXT,
            created_at TEXT,
            FOREIGN KEY(incident_id)
                REFERENCES incidents(id)
        );

        CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            evidence_name TEXT NOT NULL,
            description TEXT,
            created_at TEXT,
            FOREIGN KEY(incident_id)
                REFERENCES incidents(id)
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            actor TEXT,
            change TEXT,
            created_at TEXT,
            FOREIGN KEY(incident_id)
                REFERENCES incidents(id)
        );

        CREATE INDEX IF NOT EXISTS idx_investigations_incident
        ON investigations(incident_id);

        CREATE INDEX IF NOT EXISTS idx_evidence_incident
        ON evidence(incident_id);

        CREATE INDEX IF NOT EXISTS idx_audit_incident
        ON audit_log(incident_id);
        """)


# --------------------------------------------------
# VALIDATION AND HELPER FUNCTIONS
# --------------------------------------------------

def get_json():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def severity(impact, urgency):
    score = impact * urgency

    if score >= 12:
        return "Critical"
    elif score >= 6:
        return "High"
    elif score >= 3:
        return "Medium"

    return "Low"


def valid_score(value):
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 1 <= value <= 4
    )


def audit(c, incident_id, actor, change):
    c.execute("""
        INSERT INTO audit_log
        (incident_id, actor, change, created_at)
        VALUES (?, ?, ?, ?)
    """, (incident_id, actor or "Analyst", change, now()))


def incident_exists(c, incident_id):
    return c.execute(
        "SELECT * FROM incidents WHERE id = ?",
        (incident_id,)
    ).fetchone()


def error(message, code):
    return jsonify({"error": message}), code


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.get("/api/health")
def health():
    return jsonify({
        "status": "online",
        "application": "CyberReport",
        "database": "SQLite"
    })


# --------------------------------------------------
# INCIDENT MANAGEMENT
# --------------------------------------------------

@app.get("/api/incidents")
def list_incidents():
    with db() as c:
        rows = c.execute(
            "SELECT * FROM incidents ORDER BY id DESC"
        ).fetchall()

    return jsonify([dict(row) for row in rows])


@app.post("/api/incidents")
def create_incident():
    data = get_json()

    if not data:
        return error("Invalid JSON request", 400)

    title = data.get("title")
    impact = data.get("impact")
    urgency = data.get("urgency")
    incident_type = data.get("type", "Other")
    description = data.get("description", "")

    if not isinstance(title, str) or not title.strip():
        return error("Incident title is required", 400)

    if len(title.strip()) > 150:
        return error("Title cannot exceed 150 characters", 400)

    if not valid_score(impact) or not valid_score(urgency):
        return error("Impact and urgency must be integers from 1 to 4", 400)

    if incident_type not in ALLOWED_TYPES:
        return error("Invalid incident type", 400)

    if not isinstance(description, str) or len(description) > 5000:
        return error("Invalid incident description", 400)

    result = severity(impact, urgency)

    with db() as c:
        cur = c.execute("""
            INSERT INTO incidents
            (title, incident_type, description, impact,
             urgency, severity, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'Open', ?)
        """, (
            title.strip(), incident_type, description,
            impact, urgency, result, now()
        ))

        incident_id = cur.lastrowid

        audit(c, incident_id, data.get("actor"),
              "Incident created")

    return jsonify({
        "message": "Incident created successfully",
        "id": incident_id,
        "severity": result
    }), 201


@app.get("/api/incidents/<int:iid>")
def get_incident(iid):
    with db() as c:
        row = incident_exists(c, iid)

    if not row:
        return error("Incident not found", 404)

    return jsonify(dict(row))


@app.put("/api/incidents/<int:iid>")
def update_incident(iid):
    data = get_json()

    if not data:
        return error("Invalid JSON request", 400)

    with db() as c:
        old = incident_exists(c, iid)

        if not old:
            return error("Incident not found", 404)

        new = dict(old)

        for key in ("title", "impact", "urgency", "status"):
            if key in data:
                new[key] = data[key]

        if not isinstance(new["title"], str) or not new["title"].strip():
            return error("Invalid title", 400)

        if len(new["title"].strip()) > 150:
            return error("Title cannot exceed 150 characters", 400)

        if not valid_score(new["impact"]) or not valid_score(new["urgency"]):
            return error("Impact and urgency must be integers from 1 to 4", 400)

        if new["status"] not in ALLOWED_STATUSES:
            return error("Invalid incident status", 400)

        new_severity = severity(new["impact"], new["urgency"])

        changes = []

        for key in ("title", "impact", "urgency", "status"):
            if old[key] != new[key]:
                changes.append(
                    f"{key}: {old[key]} -> {new[key]}"
                )

        c.execute("""
            UPDATE incidents
            SET title = ?, impact = ?, urgency = ?,
                severity = ?, status = ?
            WHERE id = ?
        """, (
            new["title"].strip(),
            new["impact"],
            new["urgency"],
            new_severity,
            new["status"],
            iid
        ))

        if changes:
            audit(c, iid, data.get("actor"),
                  "; ".join(changes))

    return jsonify({
        "message": "Incident updated successfully",
        "severity": new_severity
    })


@app.delete("/api/incidents/<int:iid>")
def delete_incident(iid):
    with db() as c:
        if not incident_exists(c, iid):
            return error("Incident not found", 404)

        # Delete related records first.
        for table in ("investigations", "evidence", "audit_log"):
            c.execute(
                f"DELETE FROM {table} WHERE incident_id = ?",
                (iid,)
            )

        c.execute(
            "DELETE FROM incidents WHERE id = ?",
            (iid,)
        )

    return jsonify({"message": "Incident deleted successfully"})


# --------------------------------------------------
# INVESTIGATION NOTES
# --------------------------------------------------

@app.get("/api/incidents/<int:iid>/notes")
def get_notes(iid):
    with db() as c:
        if not incident_exists(c, iid):
            return error("Incident not found", 404)

        rows = c.execute("""
            SELECT * FROM investigations
            WHERE incident_id = ?
            ORDER BY id DESC
        """, (iid,)).fetchall()

    return jsonify([dict(row) for row in rows])


@app.post("/api/incidents/<int:iid>/notes")
def add_note(iid):
    data = get_json()

    if not data:
        return error("Invalid JSON request", 400)

    notes = data.get("notes")
    actor = data.get("actor", "Analyst")

    if not isinstance(notes, str) or not notes.strip():
        return error("Investigation note is required", 400)

    if len(notes) > 5000:
        return error("Investigation note is too long", 400)

    with db() as c:
        if not incident_exists(c, iid):
            return error("Incident not found", 404)

        cur = c.execute("""
            INSERT INTO investigations
            (incident_id, notes, investigator, created_at)
            VALUES (?, ?, ?, ?)
        """, (iid, notes.strip(), actor, now()))

        audit(c, iid, actor, "Investigation note added")

    return jsonify({
        "message": "Investigation note added",
        "id": cur.lastrowid
    }), 201


# --------------------------------------------------
# EVIDENCE METADATA
# --------------------------------------------------

@app.get("/api/incidents/<int:iid>/evidence")
def get_evidence(iid):
    with db() as c:
        if not incident_exists(c, iid):
            return error("Incident not found", 404)

        rows = c.execute("""
            SELECT * FROM evidence
            WHERE incident_id = ?
            ORDER BY id DESC
        """, (iid,)).fetchall()

    return jsonify([dict(row) for row in rows])


@app.post("/api/incidents/<int:iid>/evidence")
def add_evidence(iid):
    data = get_json()

    if not data:
        return error("Invalid JSON request", 400)

    name = data.get("name", "")
    description = data.get("description", "")

    if not isinstance(name, str):
        return error("Invalid evidence filename", 400)

    if not isinstance(description, str) or len(description) > 1000:
        return error("Invalid evidence description", 400)

    if not re.fullmatch(
        r"[\w.-]{1,80}",
        name,
        flags=re.ASCII
    ):
        return error("Invalid evidence filename", 400)

    extension = name.rsplit(".", 1)[-1].lower()

    if "." not in name or extension not in ALLOWED_EVIDENCE:
        return error("Evidence file type not allowed", 400)

    with db() as c:
        if not incident_exists(c, iid):
            return error("Incident not found", 404)

        cur = c.execute("""
            INSERT INTO evidence
            (incident_id, evidence_name, description, created_at)
            VALUES (?, ?, ?, ?)
        """, (iid, name, description, now()))

        audit(c, iid, data.get("actor"),
              f"Evidence added: {name}")

    return jsonify({
        "message": "Evidence metadata added",
        "id": cur.lastrowid
    }), 201


# --------------------------------------------------
# AUDIT HISTORY
# --------------------------------------------------

@app.get("/api/incidents/<int:iid>/audit")
def get_audit(iid):
    with db() as c:
        if not incident_exists(c, iid):
            return error("Incident not found", 404)

        rows = c.execute("""
            SELECT * FROM audit_log
            WHERE incident_id = ?
            ORDER BY id DESC
        """, (iid,)).fetchall()

    return jsonify([dict(row) for row in rows])


# --------------------------------------------------
# APPLICATION START
# --------------------------------------------------

if __name__ == "__main__":
    init()
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
