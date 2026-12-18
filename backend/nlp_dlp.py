
import spacy
import re

# Load English NLP model
nlp = spacy.load("en_core_web_sm")


# Confidential keywords and phrases
CONFIDENTIAL_KEYWORDS = [
    "confidential",
    "strictly confidential",
    "internal use only",
    "restricted information",
    "private document",
    "classified information",
    "do not distribute",
    "unauthorized disclosure",
    "trade secret",
    "proprietary information",
    "internal company data"
]


def detect_confidential_content(text):

    findings = []

    lowered_text = text.lower()

    # Detect confidential keywords
    matched_keywords = []

    for keyword in CONFIDENTIAL_KEYWORDS:
        if keyword in lowered_text:
            matched_keywords.append(keyword)

    if matched_keywords:
        findings.append({
            "data_type": "CONFIDENTIAL_CONTENT",
            "count": len(matched_keywords),
            "details": matched_keywords
        })

    # NLP named entity recognition
    doc = nlp(text[:100000])

    entity_counts = {}

    for entity in doc.ents:

        if entity.label_ in ["PERSON", "ORG", "GPE"]:
            entity_counts[entity.label_] = (
                entity_counts.get(entity.label_, 0) + 1
            )

    if entity_counts:
        findings.append({
            "data_type": "NLP_ENTITIES",
            "count": sum(entity_counts.values()),
            "details": entity_counts
        })

    # Detect common API key patterns
    api_key_patterns = [
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
        r"\bsk-[A-Za-z0-9]{20,}\b"
    ]

    api_key_count = sum(
        len(re.findall(pattern, text))
        for pattern in api_key_patterns
    )

    if api_key_count:
        findings.append({
            "data_type": "API_KEY",
            "count": api_key_count
        })

    return findings


def calculate_nlp_risk(findings):

    weights = {
        "CONFIDENTIAL_CONTENT": 35,
        "NLP_ENTITIES": 10,
        "API_KEY": 60
    }

    score = sum(
        weights.get(item["data_type"], 0) * item["count"]
        for item in findings
    )

    return min(score, 100)
