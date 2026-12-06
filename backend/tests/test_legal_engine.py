from legal_engine import evaluate_legal_risk, LEGAL_RULE_METADATA


def test_it_act_66c_identity_theft():
    tags, violations = evaluate_legal_risk("Please reset your password and verify your account.", 0.8)
    assert "Identity Theft" in tags
    assert any("66C" in v["title"] for v in violations)


def test_it_act_66d_personation():
    tags, violations = evaluate_legal_risk("Urgent: wire transfer needed for invoice attached.", 0.9)
    assert "Cheating by Personation" in tags
    assert any("66D" in v["title"] for v in violations)


def test_dpdp_gdpr_and_ccpa():
    tags, violations = evaluate_legal_risk("Send SSN and passport number immediately.", 0.9)
    assert "Data Privacy Compromise" in tags
    assert "CCPA Violation Risk" in tags
    assert len(violations) == 2


def test_general_fallback_above_threshold():
    tags, violations = evaluate_legal_risk("Unrecognized suspicious payload.", 0.70)
    assert tags == ["General Cyber Threat"]
    assert violations[0]["title"] == "IT Act 2000 - Section 66"


def test_benign_low_score_no_violations():
    tags, violations = evaluate_legal_risk("Team lunch tomorrow at noon.", 0.05)
    assert tags == []
    assert violations == []


def test_metadata_explicitly_tracks_review_status():
    assert LEGAL_RULE_METADATA["expert_reviewed"] is False
