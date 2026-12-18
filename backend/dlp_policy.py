
def determine_action(risk_score: int):
    """
    Determine the recommended DLP action from the risk score.
    """

    if risk_score >= 80:
        return {
            "action": "Block",
            "reason": "Critical risk: sensitive information detected."
        }

    elif risk_score >= 60:
        return {
            "action": "Quarantine",
            "reason": "High risk: document requires security review."
        }

    elif risk_score >= 30:
        return {
            "action": "Warn",
            "reason": "Medium risk: potentially sensitive information detected."
        }

    else:
        return {
            "action": "Allow",
            "reason": "Low risk: no significant sensitive information detected."
        }
