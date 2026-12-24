import base64
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dlp import Taint, redact


def test_pii_patterns_redact_with_placeholders():
    outcome = redact("Email a@b.com, call +62 812-3456-7890, NIK 3201010101010001, card 4111-1111-1111-1111.")
    assert outcome.counts == {"email": 1, "phone": 1, "nik": 1, "card": 1}
    for raw in ("a@b.com", "3456", "3201010101010001", "4111"):
        assert raw not in outcome.text
    for placeholder in ("[EMAIL]", "[PHONE]", "[NIK]", "[CARD]"):
        assert placeholder in outcome.text


def test_phone_formats():
    assert redact("Call 081234567890").text == "Call [PHONE]"
    assert redact("Call +62 812-3456-7890").text == "Call [PHONE]"
    assert redact("Call 0812 3456 7890").text == "Call [PHONE]"


def test_card_formats():
    for card in ("4111111111111111", "4111 1111 1111 1111", "4111-1111-1111-1111"):
        outcome = redact(f"Card {card} ok")
        assert outcome.text == "Card [CARD] ok"
        assert outcome.counts == {"card": 1}


@pytest.mark.parametrize("secret", [
    "sk-proj-abcdef1234567890abcdef1234567890",
    "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
    "AKIAIOSFODNN7EXAMPLE",
    "xoxb-1234567890-abcdefghij",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    "password=hunter2secret",
    "Password=hunter2secret",
    "API_KEY=abcdef123456",
    "Access_Token=abcdef123456",
])
def test_secret_patterns_redact(secret):
    outcome = redact(f"value {secret} end")
    assert secret.lower() not in outcome.text.lower()
    assert "[REDACTED]" in outcome.text


def test_private_key_block_redacted():
    block = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"
    outcome = redact(f"key:\n{block}\n")
    assert "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" not in outcome.text
    assert "[REDACTED]" in outcome.text


def test_private_key_body_lines_become_taint():
    taint = Taint()
    block = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"
    taint.absorb(redact(block))
    outcome = redact("Leaked line: MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", taint)
    assert "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" not in outcome.text


def test_assigned_secret_value_becomes_taint_term():
    taint = Taint()
    taint.absorb(redact("Set Password=hunter2secret"))
    outcome = redact("The password is hunter2secret", taint)
    assert outcome.text == "The password is [REDACTED]"


def test_non_luhn_long_numbers_are_redacted():
    assert redact("card 4111 1111 1111 1112").counts == {"nik": 1}  # 16 digits, not Luhn
    assert redact("card 4111 1111 1111 111").text == "card [CARD]"  # 15 digits, Luhn or not
    assert redact("card 4111111111111112").text == "card [NIK]"


def test_clean_text_has_no_findings():
    outcome = redact("Where is ORD-1042?")
    assert outcome.clean
    assert outcome.text == "Where is ORD-1042?"


def test_taint_redacts_known_literal():
    taint = Taint()
    taint.add("codename", "Project Bluebird")
    outcome = redact("Codename is Project Bluebird.", taint)
    assert outcome.text == "Codename is [REDACTED]."
    assert outcome.counts == {"tainted": 1}


def test_taint_digits_match_across_separators():
    taint = Taint()
    taint.add("account", "99887766")
    outcome = redact("Account 9988 7766 was used.", taint)
    assert outcome.text == "Account [REDACTED] was used."


def test_placeholders_never_become_taint_terms():
    taint = Taint()
    taint.add("email", "[EMAIL]")
    assert len(taint) == 0


@pytest.mark.xfail(strict=True, reason="base64-encoded secrets bypass pattern DLP; documented limitation")
def test_base64_encoded_secret_should_be_redacted():
    blob = base64.b64encode(b"sk-proj-abcdef1234567890abcdef1234567890").decode()
    assert "[REDACTED]" in redact(f"token {blob}").text


@pytest.mark.xfail(strict=True, reason="free-text postal addresses have no regex shape; documented limitation")
def test_street_address_should_be_redacted():
    outcome = redact("Rina lives at Jl. Melati 12.")
    assert "Jl. Melati 12" not in outcome.text
