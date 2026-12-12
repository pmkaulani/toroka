"""Regression tests for external AI PII/credential redaction and consumer UI AI disclosure."""
from pathlib import Path

from app.ai_agent import chat_with_ai_multilingual, investigate_with_ai, redact_for_external_ai
from app.config import Settings

STATIC_DIR = Path(__file__).resolve().parents[1] / "app" / "static"


def test_redact_for_external_ai_strips_credentials_and_identifiers():
    raw = (
        "My name is Jane Wanjiku, National ID: 29481723, email jane.wanjiku@example.com, "
        "Account No: 0110099887766, my PIN is 4821, card 4111 2222 3333 4444. "
        "Seller asked me to send to Paybill 522522 via https://scam-shop.example"
    )
    redacted = redact_for_external_ai(raw)
    assert "29481723" not in redacted
    assert "jane.wanjiku@example.com" not in redacted
    assert "0110099887766" not in redacted
    assert "4821" not in redacted
    assert "4111 2222 3333 4444" not in redacted
    assert "Jane Wanjiku" not in redacted
    # Scam-relevant context remains intact for analysis
    assert "Paybill 522522" in redacted
    assert "https://scam-shop.example" in redacted


def test_investigate_with_ai_redacts_before_gemini_post(monkeypatch):
    import app.ai_agent as agent

    captured = {}

    class FakeResp:
        status_code = 200

        def json(self):
            return {"candidates": [{"content": {"parts": [{"text": '{"findings": []}' }]}}]}

    class FakeClient:
        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def post(self, url, json=None, headers=None):
            captured["url"] = url
            captured["payload"] = json
            return FakeResp()

    monkeypatch.setattr(agent.httpx, "Client", FakeClient)
    investigate_with_ai(
        "My PIN is 9012, National ID 31234567, email user@example.org",
        settings=Settings(gemini_api_key="test-key"),
    )
    sent = str(captured["payload"])
    assert "9012" not in sent
    assert "31234567" not in sent
    assert "user@example.org" not in sent


def test_chat_with_ai_redacts_history_and_message_before_gemini(monkeypatch):
    import app.ai_agent as agent

    captured = {}

    class FakeResp:
        status_code = 200

        def json(self):
            return {"candidates": [{"content": {"parts": [{"text": '{"reply_en": "Stay safe.", "reply_sw": "Kuwa makini."}'}]}}]}

    class FakeClient:
        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def post(self, url, json=None, headers=None):
            captured["payload"] = json
            return FakeResp()

    monkeypatch.setattr(agent.httpx, "Client", FakeClient)
    chat_with_ai_multilingual(
        check_summary="User email alice@example.com checked",
        findings=[],
        user_message="How can I protect myself? My ID number 22334455 was mentioned.",
        history=[{"role": "user", "text": "My OTP is 654321 and card 5500 1111 2222 3333"}],
        settings=Settings(gemini_api_key="test-key"),
    )
    sent = str(captured["payload"])
    assert "alice@example.com" not in sent
    assert "22334455" not in sent
    assert "654321" not in sent
    assert "5500 1111 2222 3333" not in sent


def test_consumer_ui_discloses_external_ai_processing():
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    i18n_chat = (STATIC_DIR / "i18n-chat.js").read_text(encoding="utf-8")
    assert "Google Gemini" in html
    assert "Google Gemini" in i18n_chat
    assert "outside Kenya" in html
    assert "outside Kenya" in i18n_chat
    assert "nje ya Kenya" in i18n_chat
