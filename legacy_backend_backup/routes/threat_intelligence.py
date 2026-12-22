from flask import Blueprint, request, jsonify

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


threat_bp = Blueprint(
    "threat_intelligence",
    __name__,
    url_prefix="/api/investigate"
)


def get_request_data():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return None

    return data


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


@threat_bp.route("/virustotal", methods=["POST"])
def investigate_virustotal():
    data = get_request_data()

    if data is None:
        return jsonify({"error": "JSON request body is required"}), 400

    indicator_type = data.get("indicator_type")
    value = data.get("value")

    if not isinstance(value, str) or not value.strip():
        return jsonify({"error": "Indicator value is required"}), 400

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
        return jsonify({"error": error.message}), error.status_code


@threat_bp.route("/abuseipdb", methods=["POST"])
def investigate_abuseipdb():
    data = get_request_data()

    if data is None:
        return jsonify({"error": "JSON request body is required"}), 400

    ip_address = data.get("ip_address")

    if not isinstance(ip_address, str) or not ip_address.strip():
        return jsonify({"error": "IP address is required"}), 400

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
        return jsonify({"error": error.message}), error.status_code
