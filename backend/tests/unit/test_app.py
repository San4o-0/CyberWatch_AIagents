import pytest
from fastapi.testclient import TestClient

from app.agent.registry import INTENT_TOOLS, TOOLS
from app.enums import Intent


def test_api_routes_registered(client: TestClient) -> None:
    paths = set(client.get("/openapi.json").json()["paths"])
    expected = {
        "/auth/register",
        "/auth/login",
        "/auth/logout",
        "/chat",
        "/actions/{action_id}/confirm",
        "/actions/{action_id}/cancel",
        "/username/check",
        "/checks",
        "/checks/{check_id}",
        "/audit",
        "/audits",
        "/audits/{audit_id}",
        "/health",
        "/metrics",
    }
    assert expected <= paths


def test_email_intent_uses_only_hibp() -> None:
    assert INTENT_TOOLS[Intent.EMAIL] == ("hibp_breaches",)


def test_url_intent_never_uses_hibp() -> None:
    assert "hibp_breaches" not in INTENT_TOOLS[Intent.URL]


def test_username_intent_uses_only_maigret_tool() -> None:
    assert INTENT_TOOLS[Intent.USERNAME] == ("username_search",)
    assert TOOLS["username_search"].server == "username"


def test_side_effect_tools_are_marked() -> None:
    side_effect = {name for name, spec in TOOLS.items() if spec.side_effect}
    assert side_effect == {"vt_submit_url", "urlscan_submit", "vt_upload_file", "triage_submit"}


def test_metrics_endpoint(client: TestClient) -> None:
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "requests_total" in response.json()


def test_health_endpoint(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.api import system

    async def fake_database_status() -> str:
        return "ok"

    monkeypatch.setattr(system, "_database_status", fake_database_status)
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["database"] == "ok"
    assert payload["version"]
    assert "mcp_servers" in payload
