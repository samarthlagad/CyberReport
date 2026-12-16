def calculate_severity(impact, urgency):
    """
    Calculate incident severity using impact and urgency.

    Both values must be integers between 1 and 4.
    """

    if not isinstance(impact, int) or isinstance(impact, bool):
        raise ValueError("Impact must be an integer.")

    if not isinstance(urgency, int) or isinstance(urgency, bool):
        raise ValueError("Urgency must be an integer.")

    if not 1 <= impact <= 4:
        raise ValueError("Impact must be between 1 and 4.")

    if not 1 <= urgency <= 4:
        raise ValueError("Urgency must be between 1 and 4.")

    score = impact * urgency

    if score <= 2:
        severity = "Low"
    elif score <= 4:
        severity = "Medium"
    elif score <= 9:
        severity = "High"
    else:
        severity = "Critical"

    return {
        "impact": impact,
        "urgency": urgency,
        "score": score,
        "severity": severity
    }
