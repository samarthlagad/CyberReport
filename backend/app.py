
import os
import re
import sqlite3
import uuid

from pathlib import Path
from datetime import datetime, timedelta

from flask import (
    Flask,
    jsonify,
    request,
    send_from_directory,
)

from flask_cors import CORS
from dotenv import load_dotenv
from werkzeug.utils import secure_filename

from services.virustotal import (
    check_url,
    check_domain,
    check_file_hash,
    ThreatIntelError
)

from services.abuseipdb import (
    check_ip,
    AbuseIPDBError
)


# ==================================================
# APPLICATION CONFIGURATION
# ==================================================

load_dotenv(Path(__file__).resolve().parent / ".env")

app = Flask(__name__)

app.config.update(
    SECRET_KEY=(
        os.environ.get("CYBERREPORT_SECRET_KEY")
        or os.environ.get("SECRET_KEY")
    ),

    VIRUSTOTAL_API_KEY=os.environ.get("VIRUSTOTAL_API_KEY"),
    ABUSEIPDB_API_KEY=os.environ.get("ABUSEIPDB_API_KEY"),
)

CORS(
    app,
    resources={
        r"/api/*": {
            "origins": [
                "http://localhost:5500",
                "http://127.0.0.1:5500",
                "http://localhost:5173",
                "http://127.0.0.1:5173"
            ]
        }
    },
    supports_credentials=True
)


BASE_DIR = Path(__file__).resolve().parent
DB = BASE_DIR / "cyberreport.db"

UPLOAD_DIR = BASE_DIR / "uploads" / "evidence"

MAX_FILE_SIZE = 10 * 1024 * 1024

ALLOWED_EVIDENCE = {
    "png", "jpg", "jpeg", "log", "txt", "pcap", "pcapng"
}

ALLOWED_STATUSES = {
    "Open", "Investigating", "Resolved"
}

ALLOWED_TYPES = {
    "Phishing",
    "Malware",
    "Ransomware",
    "DDoS",
    "Data breach",
    "Other"
}


# ==================================================
# DATABASE CONNECTION
# ==================================================

def db():
    connection = sqlite3.connect(DB)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def now():
    return datetime.now().isoformat(
        sep=" ",
        timespec="seconds"
    )


def init():

    with db() as c:

        c.executescript("""

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'Analyst'
                CHECK (role IN ('Admin', 'Analyst', 'Viewer')),
            is_active INTEGER NOT NULL DEFAULT 1
                CHECK (is_active IN (0, 1)),
            created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_users_username
        ON users(username);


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
            stored_filename TEXT,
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

        # Preserve compatibility with older evidence tables.

        columns = {
            row["name"]
            for row in c.execute(
                "PRAGMA table_info(evidence)"
            ).fetchall()
        }

        if "stored_filename" not in columns:
            c.execute("""
                ALTER TABLE evidence
                ADD COLUMN stored_filename TEXT
            """)

        UPLOAD_DIR.mkdir(
            parents=True,
            exist_ok=True
        )


# ==================================================
# GENERAL HELPERS
# ==================================================

def get_json():

    data = request.get_json(silent=True)

    return data if isinstance(data, dict) else None


def error(message, code):

    return jsonify({
        "error": message
    }), code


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


def valid_password(password):

    return (
        isinstance(password, str)
        and len(password) >= 12
        and re.search(r"[A-Z]", password)
        and re.search(r"[a-z]", password)
        and re.search(r"\d", password)
    )


def incident_exists(c, incident_id):

    return c.execute(
        "SELECT * FROM incidents WHERE id = ?",
        (incident_id,)
    ).fetchone()


def audit(c, incident_id, actor, change):

    c.execute("""
        INSERT INTO audit_log
        (incident_id, actor, change, created_at)
        VALUES (?, ?, ?, ?)
    """, (
        incident_id,
        actor,
        change,
        now()
    ))


# ==================================================
# THREAT INTELLIGENCE
# ==================================================

def format_virustotal_result(result):

    item = result.get("data", {})
    attributes = item.get("attributes", {})

    return {
        "indicator_id": item.get("id"),
        "indicator_type": item.get("type"),
        "reputation": attributes.get("reputation"),
        "analysis_stats": attributes.get("last_analysis_stats", {}),
        "last_analysis_date": attributes.get("last_analysis_date"),
        "meaningful_name": attributes.get("meaningful_name")
    }


@app.route("/api/investigate/abuseipdb", methods=["POST"])
def investigate_abuseipdb():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "A JSON request body is required"
        }), 400

    ip_address = data.get("ip_address")

    if not isinstance(ip_address, str) or not ip_address.strip():
        return jsonify({
            "error": "IP address is required"
        }), 400

    try:

        result = check_ip(ip_address.strip())

        return jsonify({
            "message": "AbuseIPDB lookup completed",
            "provider": "AbuseIPDB",
            "result": result.get("data", {})
        }), 200

    except ValueError as exc:

        return jsonify({
            "error": str(exc)
        }), 400

    except AbuseIPDBError as exc:

        return jsonify({
            "error": exc.message
        }), exc.status_code


# ==================================================
# ERROR HANDLERS
# ==================================================

@app.errorhandler(413)
def file_too_large(err):

    return error(
        "File exceeds the 10 MB upload limit",
        413
    )


# ==================================================
# HOME AND HEALTH CHECK
# ==================================================

@app.get("/")
def home():

    return jsonify({
        "application": "CyberReport",
        "status": "running",
        "message": "CyberReport API is working"
    })


@app.get("/api/health")
def health():

    return jsonify({
        "status": "online",
        "application": "CyberReport",
        "database": "SQLite"
    })


# ==================================================
# INCIDENT MANAGEMENT
# ==================================================

@app.get("/api/incidents")
def list_incidents():

    with db() as c:

        rows = c.execute("""
            SELECT *
            FROM incidents
            ORDER BY id DESC
        """).fetchall()

    return jsonify([
        dict(row)
        for row in rows
    ])


@app.post("/api/incidents")
def create_incident():

    data = get_json()

    if not data:
        return error(
            "Invalid JSON request",
            400
        )

    title = data.get("title")
    impact = data.get("impact")
    urgency = data.get("urgency")

    incident_type = data.get(
        "type",
        "Other"
    )

    description = data.get(
        "description",
        ""
    )

    if (
        not isinstance(title, str)
        or not title.strip()
    ):

        return error(
            "Incident title is required",
            400
        )

    if len(title.strip()) > 150:

        return error(
            "Title cannot exceed 150 characters",
            400
        )

    if (
        not valid_score(impact)
        or not valid_score(urgency)
    ):

        return error(
            "Impact and urgency must be integers from 1 to 4",
            400
        )

    if incident_type not in ALLOWED_TYPES:

        return error(
            "Invalid incident type",
            400
        )

    if (
        not isinstance(description, str)
        or len(description) > 5000
    ):

        return error(
            "Invalid incident description",
            400
        )

    result = severity(
        impact,
        urgency
    )

    actor = "Local User"

    with db() as c:

        cur = c.execute("""
            INSERT INTO incidents
            (
                title,
                incident_type,
                description,
                impact,
                urgency,
                severity,
                status,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 'Open', ?)
        """, (
            title.strip(),
            incident_type,
            description,
            impact,
            urgency,
            result,
            now()
        ))

        incident_id = cur.lastrowid

        audit(
            c,
            incident_id,
            actor,
            "Incident created"
        )

    return jsonify({

        "message": "Incident created successfully",

        "id": incident_id,

        "severity": result

    }), 201


@app.get("/api/incidents/<int:iid>")
def get_incident(iid):

    with db() as c:

        row = incident_exists(
            c,
            iid
        )

    if not row:

        return error(
            "Incident not found",
            404
        )

    return jsonify(dict(row))


@app.put("/api/incidents/<int:iid>")
def update_incident(iid):

    data = get_json()

    if not data:

        return error(
            "Invalid JSON request",
            400
        )

    with db() as c:

        old = incident_exists(
            c,
            iid
        )

        if not old:

            return error(
                "Incident not found",
                404
            )

        new = dict(old)

        for key in (
            "title",
            "impact",
            "urgency",
            "status"
        ):

            if key in data:
                new[key] = data[key]

        if (
            not isinstance(new["title"], str)
            or not new["title"].strip()
        ):

            return error(
                "Invalid title",
                400
            )

        if len(new["title"].strip()) > 150:

            return error(
                "Title cannot exceed 150 characters",
                400
            )

        if (
            not valid_score(new["impact"])
            or not valid_score(new["urgency"])
        ):

            return error(
                "Impact and urgency must be integers from 1 to 4",
                400
            )

        if new["status"] not in ALLOWED_STATUSES:

            return error(
                "Invalid incident status",
                400
            )

        new_severity = severity(
            new["impact"],
            new["urgency"]
        )

        changes = []

        for key in (
            "title",
            "impact",
            "urgency",
            "status"
        ):

            if old[key] != new[key]:

                changes.append(
                    f"{key}: {old[key]} -> {new[key]}"
                )

        c.execute("""
            UPDATE incidents
            SET
                title = ?,
                impact = ?,
                urgency = ?,
                severity = ?,
                status = ?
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

            audit(
                c,
                iid,
                "Local User",
                "; ".join(changes)
            )

    return jsonify({

        "message": "Incident updated successfully",

        "severity": new_severity

    })


# ==================================================
# DELETE INCIDENT
# ==================================================

@app.delete("/api/incidents/<int:iid>")
def delete_incident(iid):

    stored_files = []
    remaining = 0
    counter_reset = False

    conn = db()

    try:

        # Check whether the incident exists.

        incident = conn.execute(
            "SELECT id FROM incidents WHERE id = ?",
            (iid,)
        ).fetchone()

        if incident is None:

            return error(
                "Incident not found",
                404
            )

        # Collect physical evidence filenames before
        # deleting evidence database records.

        rows = conn.execute("""
            SELECT stored_filename
            FROM evidence
            WHERE incident_id = ?
        """, (iid,)).fetchall()

        stored_files = [
            row["stored_filename"]
            for row in rows
            if row["stored_filename"]
        ]

        # Delete related database records first.

        for table in (
            "investigations",
            "evidence",
            "audit_log"
        ):

            conn.execute(
                f"DELETE FROM {table} WHERE incident_id = ?",
                (iid,)
            )

        # Delete the incident itself.

        conn.execute(
            "DELETE FROM incidents WHERE id = ?",
            (iid,)
        )

        # Count incidents remaining.

        remaining = conn.execute(
            "SELECT COUNT(*) FROM incidents"
        ).fetchone()[0]

        # Reset AUTOINCREMENT only when the incidents
        # table is completely empty.

        if remaining == 0:

            conn.execute("""
                DELETE FROM sqlite_sequence
                WHERE name = 'incidents'
            """)

            counter_reset = True

        # Commit database changes.

        conn.commit()

    except Exception as exc:

        conn.rollback()

        app.logger.exception(
            "Incident deletion failed"
        )

        return jsonify({
            "error": str(exc)
        }), 500

    finally:

        conn.close()

    # Remove physical evidence files after the database
    # transaction has been committed.

    for filename in stored_files:

        try:

            file_path = UPLOAD_DIR / filename
            file_path.unlink(missing_ok=True)

        except OSError:

            app.logger.exception(
                "Could not delete evidence file: %s",
                filename
            )

    return jsonify({

        "message": "Incident deleted successfully",

        "deleted_incident_id": iid,

        "remaining_incidents": remaining,

        "counter_reset": counter_reset

    }), 200


# ==================================================
# INVESTIGATION NOTES
# ==================================================

@app.get("/api/incidents/<int:iid>/notes")
def get_notes(iid):

    with db() as c:

        if not incident_exists(c, iid):

            return error(
                "Incident not found",
                404
            )

        rows = c.execute("""
            SELECT *
            FROM investigations
            WHERE incident_id = ?
            ORDER BY id DESC
        """, (iid,)).fetchall()

    return jsonify([
        dict(row)
        for row in rows
    ])


@app.post("/api/incidents/<int:iid>/notes")
def add_note(iid):

    data = get_json()

    if not data:

        return error(
            "Invalid JSON request",
            400
        )

    notes = data.get("notes")

    if (
        not isinstance(notes, str)
        or not notes.strip()
    ):

        return error(
            "Investigation note is required",
            400
        )

    if len(notes) > 5000:

        return error(
            "Investigation note is too long",
            400
        )

    actor = "Local User"

    with db() as c:

        if not incident_exists(c, iid):

            return error(
                "Incident not found",
                404
            )

        cur = c.execute("""
            INSERT INTO investigations
            (
                incident_id,
                notes,
                investigator,
                created_at
            )
            VALUES (?, ?, ?, ?)
        """, (
            iid,
            notes.strip(),
            actor,
            now()
        ))

        audit(
            c,
            iid,
            actor,
            "Investigation note added"
        )

        note_id = cur.lastrowid

    return jsonify({

        "message": "Investigation note added",

        "id": note_id

    }), 201


# ==================================================
# EVIDENCE MANAGEMENT
# ==================================================

@app.get("/api/incidents/<int:iid>/evidence")
def get_evidence(iid):

    with db() as c:

        if not incident_exists(c, iid):

            return error(
                "Incident not found",
                404
            )

        rows = c.execute("""
            SELECT *
            FROM evidence
            WHERE incident_id = ?
            ORDER BY id DESC
        """, (iid,)).fetchall()

    results = []

    for row in rows:

        item = dict(row)

        item["download_url"] = (
            f"/api/incidents/{iid}/evidence/"
            f"{item['id']}/download"
            if item["stored_filename"]
            else None
        )

        # Do not expose internal storage filenames.

        item.pop(
            "stored_filename",
            None
        )

        results.append(item)

    return jsonify(results)


@app.post("/api/incidents/<int:iid>/evidence")
def add_evidence(iid):

    uploaded_file = request.files.get("file")

    description = request.form.get(
        "description",
        ""
    ).strip()

    actor_name = "Local User"

    if (
        uploaded_file is None
        or not uploaded_file.filename
    ):

        return error(
            "Please select an evidence file",
            400
        )

    if len(description) > 1000:

        return error(
            "Description cannot exceed 1000 characters",
            400
        )

    original_name = secure_filename(
        uploaded_file.filename
    )

    if (
        not original_name
        or len(original_name) > 120
    ):

        return error(
            "Invalid evidence filename",
            400
        )

    extension = Path(
        original_name
    ).suffix.lower()

    if (
        not extension
        or extension[1:] not in ALLOWED_EVIDENCE
    ):

        return error(
            "Evidence file type not allowed",
            400
        )

    with db() as c:

        if not incident_exists(c, iid):

            return error(
                "Incident not found",
                404
            )

    stored_filename = (
        f"{uuid.uuid4().hex}{extension}"
    )

    file_path = UPLOAD_DIR / stored_filename

    try:

        uploaded_file.save(file_path)

        file_size = file_path.stat().st_size

        if file_size == 0:

            file_path.unlink(missing_ok=True)

            return error(
                "Empty files cannot be uploaded",
                400
            )

        if file_size > MAX_FILE_SIZE:

            file_path.unlink(missing_ok=True)

            return error(
                "File exceeds the 10 MB upload limit",
                413
            )

        with db() as c:

            if not incident_exists(c, iid):

                file_path.unlink(missing_ok=True)

                return error(
                    "Incident not found",
                    404
                )

            cur = c.execute("""
                INSERT INTO evidence
                (
                    incident_id,
                    evidence_name,
                    description,
                    created_at,
                    stored_filename
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                iid,
                original_name,
                description,
                now(),
                stored_filename
            ))

            audit(
                c,
                iid,
                actor_name,
                f"Evidence uploaded: {original_name}"
            )

            evidence_id = cur.lastrowid

        return jsonify({

            "message": "Evidence file uploaded successfully",

            "id": evidence_id,

            "evidence_name": original_name

        }), 201

    except Exception:

        file_path.unlink(missing_ok=True)

        app.logger.exception(
            "Evidence upload failed"
        )

        return error(
            "Failed to save evidence file",
            500
        )


@app.get(
    "/api/incidents/<int:iid>/evidence/<int:eid>/download"
)
def download_evidence(iid, eid):

    with db() as c:

        row = c.execute("""
            SELECT evidence_name, stored_filename
            FROM evidence
            WHERE id = ? AND incident_id = ?
        """, (
            eid,
            iid
        )).fetchone()

    if (
        not row
        or not row["stored_filename"]
    ):

        return error(
            "Evidence file not found",
            404
        )

    return send_from_directory(
        UPLOAD_DIR,
        row["stored_filename"],
        as_attachment=True,
        download_name=row["evidence_name"]
    )


# ==================================================
# AUDIT HISTORY
# ==================================================

@app.get("/api/incidents/<int:iid>/audit")
def get_audit(iid):

    with db() as c:

        if not incident_exists(c, iid):

            return error(
                "Incident not found",
                404
            )

        rows = c.execute("""
            SELECT *
            FROM audit_log
            WHERE incident_id = ?
            ORDER BY id DESC
        """, (iid,)).fetchall()

    return jsonify([
        dict(row)
        for row in rows
    ])


# ==================================================
# INVESTIGATION TIMELINE
# ==================================================

@app.get("/api/incidents/<int:iid>/timeline")
def get_incident_timeline(iid):

    with db() as c:

        if not incident_exists(c, iid):

            return error(
                "Incident not found",
                404
            )

        timeline = []

        audit_rows = c.execute("""
            SELECT actor, change, created_at
            FROM audit_log
            WHERE incident_id = ?
        """, (iid,)).fetchall()

        for row in audit_rows:

            timeline.append({

                "event_type": "audit",

                "title": "Incident activity",

                "description": row["change"],

                "actor": row["actor"],

                "created_at": row["created_at"]

            })

        note_rows = c.execute("""
            SELECT investigator, notes, created_at
            FROM investigations
            WHERE incident_id = ?
        """, (iid,)).fetchall()

        for row in note_rows:

            timeline.append({

                "event_type": "note",

                "title": "Investigation note",

                "description": row["notes"],

                "actor": row["investigator"],

                "created_at": row["created_at"]

            })

        timeline.sort(
            key=lambda event: event["created_at"] or "",
            reverse=True
        )

    return jsonify(timeline)


# ==================================================
# APPLICATION START
# ==================================================

if __name__ == "__main__":

    if not app.config["SECRET_KEY"]:

        raise RuntimeError(
            "Set CYBERREPORT_SECRET_KEY before starting CyberReport"
        )

    init()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
