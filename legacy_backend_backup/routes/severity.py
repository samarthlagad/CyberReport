from flask import Blueprint, request, jsonify

from services.severity import calculate_severity


severity_bp = Blueprint(
    "severity",
    __name__,
    url_prefix="/api/severity"
)


@severity_bp.route("/assess", methods=["POST"])
def assess_severity():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({

            "status": "error",
            "message": "Request body must be a JSON object."
        }), 400

    try:
        assessment = calculate_severity(
            data.get("impact"),
            data.get("urgency")
        )

        return jsonify({
            "status": "success",
            "assessment": assessment
        }), 200

    except ValueError as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 400
