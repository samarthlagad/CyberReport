from flask import Blueprint, request, jsonify

from database import db
from models.incident import Incident
from models.evidence import Evidence


evidence_bp = Blueprint(
    "evidence",
    __name__,
    url_prefix="/api"
)


VALID_EVIDENCE_TYPES = [
    "Log File",
    "PCAP",
    "Screenshot",
    "Document",
    "Other"
]


# ADD EVIDENCE
@evidence_bp.route(
    "/incidents/<int:incident_id>/evidence",
    methods=["POST"]
)
def add_evidence(incident_id):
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

    filename = data.get("filename")
    evidence_type = data.get("evidence_type")
    notes = data.get("notes", "")

    if not isinstance(filename, str) or not filename.strip():
        return jsonify({
            "error": "Filename is required"
        }), 400

    if len(filename.strip()) > 255:
        return jsonify({
            "error": "Filename is too long"
        }), 400

    if evidence_type not in VALID_EVIDENCE_TYPES:
        return jsonify({
            "error": "Invalid evidence type"
        }), 400

    if not isinstance(notes, str):
        return jsonify({
            "error": "Notes must be text"
        }), 400

    evidence = Evidence(
        incident_id=incident_id,
        filename=filename.strip(),
        evidence_type=evidence_type,
        notes=notes.strip()
    )

    db.session.add(evidence)
    db.session.commit()

    return jsonify({
        "message": "Evidence record created",
        "evidence": evidence.to_dict()
    }), 201


# GET EVIDENCE FOR AN INCIDENT
@evidence_bp.route(
    "/incidents/<int:incident_id>/evidence",
    methods=["GET"]
)
def get_evidence(incident_id):
    incident = db.session.get(Incident, incident_id)

    if not incident:
        return jsonify({
            "error": "Incident not found"
        }), 404

    records = Evidence.query.filter_by(
        incident_id=incident_id
    ).order_by(
        Evidence.collected_at.desc()
    ).all()

    return jsonify({
        "incident_id": incident_id,
        "count": len(records),
        "evidence": [
            record.to_dict() for record in records
        ]
    }), 200
