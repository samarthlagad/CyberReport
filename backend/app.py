
import os
import re
import sqlite3
import uuid
import secrets

from pathlib import Path
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask,
    jsonify,
    request,
    send_from_directory,
    session
)

from flask_cors import CORS
from dotenv import load_dotenv
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash, generate_password_hash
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

ALLOWED_ROLES = {
    "Admin",
    "Analyst",
    "Viewer"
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
# ROLE-BASED ACCESS CONTROL
# ==================================================

def require_roles(*allowed_roles):

    def decorator(view_function):

        @wraps(view_function)
        def wrapped(*args, **kwargs):

            user_id = session.get("user_id")

            if not user_id:
                return error(
                    "Authentication required",
                    401
                )

            # Retrieve the current account and role from SQLite.

            with db() as c:

                user = c.execute("""
                    SELECT id, username, role, is_active
                    FROM users
                    WHERE id = ?
                """, (user_id,)).fetchone()

            if not user or not user["is_active"]:

                session.clear()

                return error(
                    "Account unavailable",
                    401
                )

            # Refresh the session identity.

            session["username"] = user["username"]
            session["role"] = user["role"]

            if user["role"] not in allowed_roles:

                return error(
                    "Permission denied",
                    403
                )

            # CSRF protection for state-changing requests.

            if request.method in {
                "POST",
                "PUT",
                "PATCH",
                "DELETE"
            }:

                supplied_token = request.headers.get(
                    "X-CSRF-Token",
                    ""
                )

                expected_token = session.get(
                    "csrf_token",
                    ""
                )

                if (
                    not expected_token
                    or not secrets.compare_digest(
                        supplied_token,
                        expected_token
                    )
                ):

                    return error(
                        "Invalid CSRF token",
                        403
                    )

            return view_function(*args, **kwargs)

        return wrapped

    return decorator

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


@app.route("/api/investigate/virustotal", methods=["POST"])
@require_roles("Admin", "Analyst")
def investigate_virustotal():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "A JSON request body is required"
        }), 400

    indicator_type = data.get("indicator_type")
    value = data.get("value")

    if not isinstance(indicator_type, str):
        return jsonify({
            "error": "Indicator type is required"
        }), 400

    indicator_type = indicator_type.strip().lower()

    if not isinstance(value, str) or not value.strip():
        return jsonify({
            "error": "Indicator value is required"
        }), 400

    value = value.strip()

    try:
        if indicator_type == "url":
            result = check_url(value)

        elif indicator_type == "domain":
            result = check_domain(value)

        elif indicator_type == "hash":
            result = check_file_hash(value)

        else:
            return jsonify({
                "error": "Indicator type must be url, domain or hash"
            }), 400

        return jsonify({
            "message": "VirusTotal lookup completed",
            "provider": "VirusTotal",
            "result": format_virustotal_result(result)
        }), 200

    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    except ThreatIntelError as error:
        return jsonify({
            "error": error.message
        }), error.status_code


@app.route("/api/investigate/abuseipdb", methods=["POST"])
@require_roles("Admin", "Analyst")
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

    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    except AbuseIPDBError as error:
        return jsonify({
            "error": error.message
        }), error.status_code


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
# AUTHENTICATION
# ==================================================

@app.post("/api/auth/login")
def login():

    data = get_json()

    if not data:
        return error(
            "Invalid JSON request",
            400
        )

    username = data.get("username")
    password = data.get("password")

    if (
        not isinstance(username, str)
        or not isinstance(password, str)
        or not username.strip()
        or not password
    ):

        return error(
            "Username and password are required",
            400
        )

    with db() as c:

        user = c.execute("""
            SELECT id, username, email,
                   password_hash, role, is_active
            FROM users
            WHERE username = ?
        """, (
            username.strip().lower(),
        )).fetchone()

    if not user:

        return error(
            "Invalid username or password",
            401
        )

    if not check_password_hash(
        user["password_hash"],
        password
    ):

        return error(
            "Invalid username or password",
            401
        )

    if not user["is_active"]:

        return error(
            "This account is disabled",
            403
        )

    # Prevent session fixation.

    session.clear()

    session.permanent = True

    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]

    session["csrf_token"] = secrets.token_urlsafe(32)

    response = jsonify({

        "message": "Login successful",

        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "role": user["role"]
        },

        "csrf_token": session["csrf_token"]

    })

    response.headers["Cache-Control"] = "no-store"

    return response


@app.get("/api/auth/me")
def current_user():

    user_id = session.get("user_id")

    if not user_id:

        return error(
            "Authentication required",
            401
        )

    with db() as c:

        user = c.execute("""
            SELECT id, username, email, role, is_active
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

    if not user or not user["is_active"]:

        session.clear()

        return error(
            "Account unavailable",
            401
        )

    # Refresh session role from the database.

    session["role"] = user["role"]
    session["username"] = user["username"]

    # Ensure an older session has a CSRF token.

    if not session.get("csrf_token"):

        session["csrf_token"] = secrets.token_urlsafe(32)

    response = jsonify({

        "authenticated": True,

        "user": dict(user),

        "csrf_token": session["csrf_token"]

    })

    response.headers["Cache-Control"] = "no-store"

    return response


@app.post("/api/auth/logout")
def logout():

    if "user_id" not in session:

        return error(
            "You are not logged in",
            401
        )

    supplied_token = request.headers.get(
        "X-CSRF-Token",
        ""
    )

    expected_token = session.get(
        "csrf_token",
        ""
    )

    if (
        not expected_token
        or not secrets.compare_digest(
            supplied_token,
            expected_token
        )
    ):

        return error(
            "Invalid CSRF token",
            403
        )

    session.clear()

    response = jsonify({
        "message": "Logout successful"
    })

    response.headers["Cache-Control"] = "no-store"

    return response


# ==================================================
# ADMIN USER MANAGEMENT
# ==================================================

@app.get("/api/users")
@require_roles("Admin")
def list_users():

    with db() as c:
        rows = c.execute("""
            SELECT id, username, email, role,
                   is_active, created_at
            FROM users
            ORDER BY id ASC
        """).fetchall()

    return jsonify([dict(row) for row in rows])


@app.post("/api/users")
@require_roles("Admin")
def create_user():

    data = get_json()

    if not data:
        return error("Invalid JSON request", 400)

    username = data.get("username")
    email = data.get("email")
    password = data.get("password")
    role = data.get("role", "Analyst")

    if not all(isinstance(v, str) for v in (
        username, email, password, role
    )):
        return error("All account fields must be valid text", 400)

    username = username.strip().lower()
    email = email.strip().lower()

    if not re.fullmatch(r"[a-z0-9_.-]{3,30}", username):
        return error(
            "Username must be 3–30 characters: letters, numbers, dots, underscores or hyphens",
            400
        )

    if len(email) > 254 or not re.fullmatch(
        r"[^@\s]+@[^@\s]+\.[^@\s]+", email
    ):
        return error("Invalid email address", 400)

    if not valid_password(password):
        return error(
            "Password must contain at least 12 characters, uppercase, lowercase and a digit",
            400
        )

    if role not in ALLOWED_ROLES:
        return error("Invalid user role", 400)

    password_hash = generate_password_hash(password)

    try:
        with db() as c:
            cur = c.execute("""
                INSERT INTO users
                (username, email, password_hash, role,
                 is_active, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
            """, (
                username,
                email,
                password_hash,
                role,
                now()
            ))

            user_id = cur.lastrowid

        return jsonify({
            "message": "User created successfully",
            "user": {
                "id": user_id,
                "username": username,
                "email": email,
                "role": role,
                "is_active": 1
            }
        }), 201

    except sqlite3.IntegrityError:
        return error(
            "Username or email already exists",
            409
        )


@app.patch("/api/users/<int:uid>")
@require_roles("Admin")
def update_user(uid):

    data = get_json()

    if not data:
        return error("Invalid JSON request", 400)

    if not data or not set(data).issubset({"role", "is_active"}):
        return error("Only role and is_active can be updated", 400)

    if not data:
        return error("No changes supplied", 400)

    if "role" in data and (
    not isinstance(data["role"], str)
    or data["role"] not in ALLOWED_ROLES
    ):
        return error("Invalid user role", 400)

    if "is_active" in data and type(data["is_active"]) is not bool:
        return error("is_active must be true or false", 400)

    with db() as c:

        c.execute("BEGIN IMMEDIATE")

        target = c.execute("""
            SELECT id, username, email, role, is_active
            FROM users
            WHERE id = ?
        """, (uid,)).fetchone()

        if not target:
            return error("User not found", 404)

        current_id = session["user_id"]

        # Prevent an Admin from disabling or demoting themselves.
        if uid == current_id:
            if data.get("role", target["role"]) != "Admin":
                return error("You cannot demote your own Admin account", 400)

            if data.get("is_active", bool(target["is_active"])) is False:
                return error("You cannot deactivate your own account", 400)

        new_role = data.get("role", target["role"])
        new_active = data.get("is_active", bool(target["is_active"]))

        # Never allow the last active Admin to be demoted or disabled.
        if target["role"] == "Admin" and target["is_active"]:
            if new_role != "Admin" or not new_active:
                active_admins = c.execute("""
                    SELECT COUNT(*) AS total
                    FROM users
                    WHERE role = 'Admin' AND is_active = 1
                """).fetchone()["total"]

                if active_admins <= 1:
                    return error(
                        "Cannot remove the last active Admin account",
                        400
                    )

        c.execute("""
            UPDATE users
            SET role = ?, is_active = ?
            WHERE id = ?
        """, (
            new_role,
            int(new_active),
            uid
        ))

        updated = c.execute("""
            SELECT id, username, email, role, is_active
            FROM users
            WHERE id = ?
        """, (uid,)).fetchone()

    return jsonify({
        "message": "User updated successfully",
        "user": dict(updated)
    })


# ==================================================
# CHANGE OWN PASSWORD
# ==================================================

@app.post("/api/auth/change-password")
@require_roles("Admin", "Analyst", "Viewer")
def change_password():

    data = get_json()

    if not data:
        return error("Invalid JSON request", 400)

    current_password = data.get("current_password")
    new_password = data.get("new_password")

    if not isinstance(current_password, str) or not isinstance(new_password, str):
        return error("Current and new passwords are required", 400)

    if not valid_password(new_password):
        return error(
            "New password must contain at least 12 characters, uppercase, lowercase and a digit",
            400
        )

    with db() as c:
        user = c.execute("""
            SELECT id, password_hash
            FROM users
            WHERE id = ?
        """, (session["user_id"],)).fetchone()

        if not user or not check_password_hash(
            user["password_hash"], current_password
        ):
            return error("Current password is incorrect", 401)

        if check_password_hash(user["password_hash"], new_password):
            return error(
                "New password must be different from the current password",
                400
            )

        new_hash = generate_password_hash(new_password)

        c.execute("""
            UPDATE users
            SET password_hash = ?
            WHERE id = ?
        """, (new_hash, user["id"]))

    # Invalidate the current session after password change.
    session.clear()

    response = jsonify({
        "message": "Password changed successfully. Please sign in again."
    })
    response.headers["Cache-Control"] = "no-store"

    return response


# ==================================================
# INCIDENT MANAGEMENT
# ==================================================

@app.get("/api/incidents")
@require_roles("Admin", "Analyst", "Viewer")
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
@require_roles("Admin", "Analyst")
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

    actor = session["username"]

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
@require_roles("Admin", "Analyst", "Viewer")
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
@require_roles("Admin", "Analyst")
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
                session["username"],
                "; ".join(changes)
            )

    return jsonify({

        "message": "Incident updated successfully",

        "severity": new_severity

    })


@app.delete("/api/incidents/<int:iid>")
@require_roles("Admin")
def delete_incident(iid):

    stored_files = []

    with db() as c:

        if not incident_exists(c, iid):

            return error(
                "Incident not found",
                404
            )

        rows = c.execute("""
            SELECT stored_filename
            FROM evidence
            WHERE incident_id = ?
        """, (iid,)).fetchall()

        stored_files = [
            row["stored_filename"]
            for row in rows
            if row["stored_filename"]
        ]

        for table in (
            "investigations",
            "evidence",
            "audit_log"
        ):

            c.execute(
                f"DELETE FROM {table} WHERE incident_id = ?",
                (iid,)
            )

        c.execute(
            "DELETE FROM incidents WHERE id = ?",
            (iid,)
        )

    # Delete physical evidence files after database deletion.

    for filename in stored_files:

        file_path = UPLOAD_DIR / filename

        file_path.unlink(missing_ok=True)

    return jsonify({
        "message": "Incident deleted successfully"
    })


# ==================================================
# INVESTIGATION NOTES
# ==================================================

@app.get("/api/incidents/<int:iid>/notes")
@require_roles("Admin", "Analyst", "Viewer")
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
@require_roles("Admin", "Analyst")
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

    actor = session["username"]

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
@require_roles("Admin", "Analyst", "Viewer")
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
@require_roles("Admin", "Analyst")
def add_evidence(iid):

    uploaded_file = request.files.get("file")

    description = request.form.get(
        "description",
        ""
    ).strip()

    actor_name = session["username"]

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
@require_roles("Admin", "Analyst", "Viewer")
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
@require_roles("Admin", "Analyst", "Viewer")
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
@require_roles("Admin", "Analyst", "Viewer")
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
