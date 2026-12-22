from flask import Blueprint, request, jsonify

from database import db
from models.incident import Incident

from services.severity import calculate_severity
from services.validation import validate_incident_data


incidents_bp = Blueprint(
    "incidents",
    __name__,
    url_prefix="/api/incidents"
)


# CREATE INCIDENT
@incidents_bp.route("", methods=["POST"])
def create_incident():

    data = request.get_json(silent=True)

    errors = validate_incident_data(data, creating=True)

    if errors:
        return jsonify({
            "status": "error",
            "errors": errors
        }), 400

    assessment = calculate_severity(
        data.get("impact", 1),
        data.get("urgency", 1)
    )

    from datetime import datetime

    incident = Incident(
        incident_code=f"CR-{datetime.now().strftime('%Y%m%d%H%M%S%f')}",
        title=data["title"].strip(),
        incident_type=data["incident_type"],
        description=data["description"].strip(),
        impact=assessment["impact"],
        urgency=assessment["urgency"],
        severity=assessment["severity"]
    )

    db.session.add(incident)
    db.session.commit()

    return jsonify({
        "status": "success",
        "message": "Incident created successfully",
        "incident": incident.to_dict(),
        "assessment": assessment
    }), 201


# GET ALL INCIDENTS
@incidents_bp.route("", methods=["GET"])
def get_incidents():

    incidents = Incident.query.order_by(
        Incident.created_at.desc()
    ).all()

    return jsonify({

        "status": "success",
        "count": len(incidents),
        "incidents": [
            incident.to_dict() for incident in incidents
        ]
    }), 200


# GET SINGLE INCIDENT
@incidents_bp.route("/<int:incident_id>", methods=["GET"])
def get_incident(incident_id):

    incident = db.session.get(Incident, incident_id)

    if not incident:
        return jsonify({
            "status": "error",
            "message": "Incident not found"
        }), 404

    return jsonify({
        "status": "success",
        "incident": incident.to_dict()
    }), 200


# UPDATE SINGLE INCIDENT
@incidents_bp.route("/<int:incident_id>", methods=["PUT"])
def update_incident(incident_id):

    incident = db.session.get(Incident, incident_id)

    if not incident:
        return jsonify({
            "status": "error",
            "message": "Incident not found"
        }), 404

    data = request.get_json(silent=True)

    errors = validate_incident_data(data, creating=False)

    if errors:
        return jsonify({
            "status": "error",
            "errors": errors
        }), 400

    if "title" in data:
        incident.title = data["title"].strip()

    if "description" in data:
        incident.description = data["description"].strip()

    if "incident_type" in data:
        incident.incident_type = data["incident_type"]

    if "status" in data:
        incident.status = data["status"]

    if "impact" in data or "urgency" in data:

        impact = data.get("impact", incident.impact)
        urgency = data.get("urgency", incident.urgency)

        assessment = calculate_severity(impact, urgency)

        incident.impact = assessment["impact"]
        incident.urgency = assessment["urgency"]
        incident.severity = assessment["severity"]

    db.session.commit()

    return jsonify({

        "status": "success",
        "message": "Incident updated successfully",
        "incident": incident.to_dict()
    }), 200


# DELETE INCIDENT
@incidents_bp.route("/<int:incident_id>", methods=["DELETE"])
def delete_incident(incident_id):

    incident = db.session.get(Incident, incident_id)

    if not incident:
        return jsonify({
            "status": "error",
            "message": "Incident not found"
        }), 404

    db.session.delete(incident)
    db.session.commit()

    return jsonify({
        "status": "success",
        "message": "Incident deleted successfully"
    }), 200

