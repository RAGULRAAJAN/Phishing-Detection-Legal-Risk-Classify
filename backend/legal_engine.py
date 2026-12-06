import re

# Metadata documenting rule provenance and review status.
# Note: These regex rules are heuristic indicator mappings authored for research/triage
# and have NOT been certified by qualified legal counsel.
LEGAL_RULE_METADATA = {
    "expert_reviewed": False,
    "review_status": "Heuristic keyword/regex mapping; pending external legal counsel validation.",
    "frameworks": [
        "IT Act 2000 (India) - Sections 66, 66C, 66D",
        "DPDP Act 2023 (India) & GDPR (EU) Art. 5",
        "CCPA (Cal. Civ. Code § 1798.150)",
    ],
}

LEGAL_RULES = [
    {
        "tag": "Identity Theft",
        "title": "IT Act 2000 - Section 66C",
        "description": "Punishment for identity theft. The payload indicates attempts to harvest passwords or spoof identities.",
        "patterns": [
            r"\bpassword\b", r"\blogin\b", r"\bcredentials\b",
            r"verify your account", r"reset.*password",
        ],
    },
    {
        "tag": "Cheating by Personation",
        "title": "IT Act 2000 - Section 66D",
        "description": "Punishment for cheating by personation by using a computer resource. The payload involves financial impersonation.",
        "patterns": [
            r"\burgent\b", r"wire transfer", r"gift card", r"\bbank\b",
            r"account suspended", r"invoice attached",
        ],
    },
    {
        "tag": "Data Privacy Compromise",
        "title": "DPDP Act, 2023 & GDPR (Art. 5)",
        "description": "Violation of principles relating to processing of personal data. The payload demonstrates risks to data privacy by soliciting PII (Personally Identifiable Information).",
        "patterns": [
            r"\bssn\b", r"credit card", r"personal data", r"social security",
            r"\bdob\b", r"date of birth", r"national insurance",
        ],
    },
    {
        "tag": "CCPA Violation Risk",
        "title": "CCPA (Cal. Civ. Code § 1798.150)",
        "description": "Unauthorized access and exfiltration, theft, or disclosure of a consumer's nonencrypted and nonredacted personal information.",
        "patterns": [
            r"driver's license", r"passport number", r"financial account",
        ],
    },
]


def evaluate_legal_risk(text: str, threat_score: float) -> tuple[list[str], list[dict]]:
    """
    Evaluates the input text against heuristic legal compliance rule mappings.
    Returns a tuple of (risk_tags, legal_violations) where legal_violations are dicts with details.
    """
    risk_tags = []
    legal_violations = []

    text_lower = text.lower()

    for rule in LEGAL_RULES:
        if any(re.search(pat, text_lower) for pat in rule["patterns"]):
            risk_tags.append(rule["tag"])
            legal_violations.append({
                "title": rule["title"],
                "description": rule["description"],
            })

    if threat_score > 0.65 and not legal_violations:
        risk_tags.append("General Cyber Threat")
        legal_violations.append({
            "title": "IT Act 2000 - Section 66",
            "description": "Computer related offences and general malicious cyber activity detected.",
        })

    return risk_tags, legal_violations

