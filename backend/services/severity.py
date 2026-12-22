
def calculate_severity(impact, urgency):
    """
    Calculate severity using impact and urgency.

    Both values must be integers between 1 and 4.
    Uses the same thresholds as the main application.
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

    if score >= 12:
        severity = "Critical"
    elif score >= 6:
        severity = "High"
    elif score >= 3:
        severity = "Medium"
    else:
        severity = "Low"

    return {
        "impact": impact,
        "urgency": urgency,
        "score": score,
        "severity": severity
    }
