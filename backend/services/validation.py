VALID_TYPES = [
    "Phishing",
    "Malware",
    "Network Attack",
    "Unauthorized Access",
    "Data Breach",
    "Other"
]

VALID_STATUSES = [
    "Open",
    "Investigating",
    "Resolved"
]


def validate_incident_data(data, creating=True):
    errors = {}

    if not isinstance(data, dict):
        return {"body": "Request body must be a JSON object."}

    allowed_fields = {
        "title",
        "incident_type",
        "description",
        "impact",
        "urgency",
        "status"
    }

    unknown_fields = set(data.keys()) - allowed_fields

    if unknown_fields:
        errors["fields"] = (
            "Unsupported fields: " + ", ".join(sorted(unknown_fields))
        )

    required_fields = [
        "title",
        "incident_type",
        "description"
    ]

    if creating:
        for field in required_fields:
            if field not in data:
                errors[field] = "This field is required."

    if "title" in data:
        title = data["title"]

        if not isinstance(title, str) or not title.strip():
            errors["title"] = "Title must be a non-empty string."
        elif len(title.strip()) > 150:
            errors["title"] = "Title cannot exceed 150 characters."

    if "description" in data:
        description = data["description"]

        if not isinstance(description, str) or not description.strip():
            errors["description"] = (
                "Description must be a non-empty string."
            )

    if "incident_type" in data:
        if data["incident_type"] not in VALID_TYPES:
            errors["incident_type"] = "Invalid incident type."

    if "status" in data:
        if data["status"] not in VALID_STATUSES:
            errors["status"] = "Invalid incident status."

    for field in ["impact", "urgency"]:
        if field in data:
            value = data[field]

            if not isinstance(value, int) or isinstance(value, bool):
                errors[field] = "Value must be an integer."
            elif not 1 <= value <= 4:
                errors[field] = "Value must be between 1 and 4."

    if not creating and not errors:
        if not data:
            errors["body"] = "Provide at least one field to update."

    return errors
