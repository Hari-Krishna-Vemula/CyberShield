
import re


# -------------------------------
# Sensitive Data Patterns
# -------------------------------

PATTERNS = {
    "EMAIL": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",

    "PHONE": r"\b(?:\+91[- ]?)?[6-9]\d{9}\b",

    "AADHAAR": r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)",

    "CREDIT_CARD": r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)",

    "PASSWORD": r"(?i)\bpassword\s*[:=]\s*\S+"
}


# -------------------------------
# Aadhaar Verhoeff Validation
# -------------------------------

D_TABLE = [
    [0,1,2,3,4,5,6,7,8,9],
    [1,2,3,4,0,6,7,8,9,5],
    [2,3,4,0,1,7,8,9,5,6],
    [3,4,0,1,2,8,9,5,6,7],
    [4,0,1,2,3,9,5,6,7,8],
    [5,9,8,7,6,0,4,3,2,1],
    [6,5,9,8,7,1,0,4,3,2],
    [7,6,5,9,8,2,1,0,4,3],
    [8,7,6,5,9,3,2,1,0,4],
    [9,8,7,6,5,4,3,2,1,0]
]

P_TABLE = [
    [0,1,2,3,4,5,6,7,8,9],
    [1,5,7,6,2,8,3,0,9,4],
    [5,8,0,3,7,9,6,1,4,2],
    [8,9,1,6,0,4,3,5,2,7],
    [9,4,5,3,1,2,6,8,7,0],
    [4,2,8,6,5,7,3,9,0,1],
    [2,7,9,3,8,0,6,4,1,5],
    [7,0,4,6,9,1,3,2,5,8]
]


def validate_aadhaar(number):
    number = re.sub(r"\D", "", number)

    if len(number) != 12:
        return False

    if number[0] in "01":
        return False

    checksum = 0

    for index, digit in enumerate(reversed(number)):
        checksum = D_TABLE[checksum][
            P_TABLE[index % 8][int(digit)]
        ]

    return checksum == 0


# -------------------------------
# Credit Card Luhn Validation
# -------------------------------

def validate_credit_card(number):
    number = re.sub(r"\D", "", number)

    if not 13 <= len(number) <= 19:
        return False

    digits = [int(digit) for digit in number[::-1]]

    total = 0

    for index, digit in enumerate(digits):
        if index % 2 == 1:
            digit *= 2

            if digit > 9:
                digit -= 9

        total += digit

    return total % 10 == 0


# -------------------------------
# Sensitive Data Detection
# -------------------------------

def detect_sensitive_data(text):

    findings = []

    # Email detection
    emails = re.findall(PATTERNS["EMAIL"], text)

    if emails:
        findings.append({
            "data_type": "EMAIL",
            "count": len(emails)
        })

    # Phone detection
    phones = re.findall(PATTERNS["PHONE"], text)

    if phones:
        findings.append({
            "data_type": "PHONE",
            "count": len(phones)
        })

    # Aadhaar detection with checksum validation
    aadhaar_candidates = re.findall(
        PATTERNS["AADHAAR"], text
    )

    valid_aadhaar = [
        number for number in aadhaar_candidates
        if validate_aadhaar(number)
    ]

    if valid_aadhaar:
        findings.append({
            "data_type": "AADHAAR",
            "count": len(valid_aadhaar)
        })

    # Credit card detection with Luhn validation
    card_candidates = re.findall(
        PATTERNS["CREDIT_CARD"], text
    )

    valid_cards = [
        number for number in card_candidates
        if validate_credit_card(number)
    ]

    if valid_cards:
        findings.append({
            "data_type": "CREDIT_CARD",
            "count": len(valid_cards)
        })

    # Password detection
    passwords = re.findall(
        PATTERNS["PASSWORD"], text
    )

    if passwords:
        findings.append({
            "data_type": "PASSWORD",
            "count": len(passwords)
        })

    return findings


# -------------------------------
# Risk Calculation
# -------------------------------

def calculate_risk(findings):

    risk_weights = {
        "EMAIL": 10,
        "PHONE": 20,
        "AADHAAR": 35,
        "CREDIT_CARD": 40,
        "PASSWORD": 50
    }

    risk_score = sum(
        risk_weights[item["data_type"]] * item["count"]
        for item in findings
    )

    return min(risk_score, 100)
