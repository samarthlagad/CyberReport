from flask import Blueprint, request, jsonify

from database import db
from models.incident import Incident
from models.investigation import Investigation


investigations_bp = Blueprint(
    "investigations",
    __name__,
    url_prefix="/api"
)


VALID_TOOLS = [
    "VirusTotal",
    "AbuseIPDB",
    "Wireshark",
    "TShark",
    "Windows Event Viewer",
    "Kali Linux",
    "Manual Analysis"
]

VALID_STATUSES = [
    "Success",
    "Failed",
    "Manual"
]


# CREATE INVESTIGATION RECORD
@investigations_bp.route(
    "/incidents/<int:incident_id>/investigations",
    methods=["POST"]
)
def create_investigation(incident_id):
    incident = db.session.get(Incident, incident_id)

    if not incident:
        return jsonify({
            "error": "Incident not found"
        }), 404

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "JSON request body is required"
        }), 400

    tool_name = data.get("tool_name")
    status = data.get("status", "Manual")
    indicator = data.get("indicator")
    result = data.get("result")

    if tool_name not in VALID_TOOLS:
        return jsonify({
            "error": "Invalid investigation tool"
        }), 400

    if status not in VALID_STATUSES:
        return jsonify({
            "error": "Invalid investigation status"
        }), 400

    if indicator is not None and (
        not isinstance(indicator, str) or len(indicator) > 500
    ):
        return jsonify({
            "error": "Indicator must be a string of at most 500 characters"
        }), 400

    if result is not None and not isinstance(result, dict):
        return jsonify({
            "error": "Result must be a JSON object"
        }), 400

    investigation = Investigation(
        incident_id=incident_id,
        tool_name=tool_name,
        indicator=indicator,
        result=result,
        status=status
    )

    db.session.add(investigation)
    db.session.commit()

    return jsonify({
        "message": "Investigation record created",
        "investigation": investigation.to_dict()
    }), 201


# GET INVESTIGATIONS FOR AN INCIDENT
@investigations_bp.route(
    "/incidents/<int:incident_id>/investigations",
    methods=["GET"]
)
def get_investigations(incident_id):
    incident = db.session.get(Incident, incident_id)

    if not incident:
        return jsonify({
            "error": "Incident not found"
        }), 404

    records = Investigation.query.filter_by(
        incident_id=incident_id
    ).order_by(
        Investigation.investigated_at.desc()
    ).all()

    return jsonify({
        "incident_id": incident_id,
        "count": len(records),
        "investigations": [
            record.to_dict() for record in records
        ]
    }), 200
