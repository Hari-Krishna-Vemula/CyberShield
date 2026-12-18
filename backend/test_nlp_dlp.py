
from backend.nlp_dlp import (
    detect_confidential_content,
    calculate_nlp_risk
)

sample_text = """
STRICTLY CONFIDENTIAL

Internal company data.
Do not distribute this document.

Organization: Example Technologies
Employee: Rahul Kumar

AWS_ACCESS_KEY_ID: AKIAIOSFODNN7EXAMPLE
"""

findings = detect_confidential_content(sample_text)

risk_score = calculate_nlp_risk(findings)

print("CyberShield NLP Detection Results")
print("---------------------------------")
print("Findings:", findings)
print("Risk Score:", risk_score)
