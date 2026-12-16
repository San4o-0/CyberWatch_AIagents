from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.agent.model import ModelClient
from app.config import settings


class FakeCompletions:
    def __init__(self) -> None:
        self.kwargs: dict[str, Any] = {}

    async def create(self, **kwargs: Any) -> Any:
        self.kwargs = kwargs
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content="ok", tool_calls=None))],
            usage=SimpleNamespace(prompt_tokens=1, completion_tokens=1),
        )


class FakeClient:
    def __init__(self) -> None:
        self.chat = SimpleNamespace(completions=FakeCompletions())


async def test_opencode_go_session_header(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "openai_api_key", "oc_sk_test")
    monkeypatch.setattr(settings, "openai_model", "deepseek-v4.1-flash")
    monkeypatch.setattr(
        settings,
        "openai_base_url",
        "https://opencode.ai/inference/go/openai/v1",
    )
    client = ModelClient()
    fake = FakeClient()
    client._client = fake  # noqa: SLF001
    turn = await client.chat(
        [{"role": "user", "content": "hello"}],
        session_id="conversation-1",
    )
    assert turn is not None
    assert turn.content == "ok"
    assert fake.chat.completions.kwargs["extra_headers"] == {
        "x-opencode-session": "ses_conversation-1"
    }


async def test_opencode_go_always_receives_session_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "openai_api_key", "oc_sk_test")
    monkeypatch.setattr(settings, "openai_model", "deepseek-v4.1-flash")
    monkeypatch.setattr(
        settings,
        "openai_base_url",
        "https://opencode.ai/inference/go/openai/v1",
    )
    client = ModelClient()
    fake = FakeClient()
    client._client = fake  # noqa: SLF001
    turn = await client.chat([{"role": "user", "content": "hello"}])
    assert turn is not None
    assert fake.chat.completions.kwargs["extra_headers"] == {"x-opencode-session": "ses_cyberwatch"}


async def test_no_session_header_for_other_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "openai_api_key", "sk-test")
    monkeypatch.setattr(settings, "openai_model", "gpt-4o-mini")
    monkeypatch.setattr(settings, "openai_base_url", None)
    client = ModelClient()
    fake = FakeClient()
    client._client = fake  # noqa: SLF001
    await client.chat([{"role": "user", "content": "hello"}], session_id="conversation-1")
    assert "extra_headers" not in fake.chat.completions.kwargs


@pytest.mark.parametrize("configured", ["", None])
def test_empty_base_url_falls_back_to_openai(
    monkeypatch: pytest.MonkeyPatch, configured: str | None
) -> None:
    monkeypatch.setenv("OPENAI_BASE_URL", "")
    monkeypatch.setattr(settings, "openai_api_key", "sk-test")
    monkeypatch.setattr(settings, "openai_base_url", configured)
    client = ModelClient()._get_client()
    assert client is not None
    assert str(client.base_url).rstrip("/") == "https://api.openai.com/v1"


def test_configured_base_url_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "openai_api_key", "oc_sk_test")
    monkeypatch.setattr(settings, "openai_base_url", "https://opencode.ai/inference/go/openai/v1")
    client = ModelClient()._get_client()
    assert client is not None
    assert str(client.base_url).rstrip("/") == "https://opencode.ai/inference/go/openai/v1"


def test_markdown_is_turned_into_plain_text() -> None:
    from app.agent.model import to_plain_text

    text = "## Підсумок\n1. **SQL Injection** (високий)\n* Додайте __CSP__\n- Оновіть сервер"
    assert to_plain_text(text) == (
        "Підсумок\n1. SQL Injection (високий)\n• Додайте CSP\n• Оновіть сервер"
    )


def test_chat_system_prompt_does_not_ask_for_json() -> None:
    from app.agent.model import CHAT_SYSTEM_PROMPT, SYSTEM_PROMPT

    assert "лише валідний JSON" in SYSTEM_PROMPT
    assert "лише валідний JSON" not in CHAT_SYSTEM_PROMPT
    assert "без JSON" in CHAT_SYSTEM_PROMPT
