from __future__ import annotations

from mcp_servers.username.filtering import (
    filter_username_payload,
    is_russian_host,
    is_russian_site,
)


def test_russian_hosts_are_detected() -> None:
    assert is_russian_host("vk.com")
    assert is_russian_host("m.vk.com")
    assert is_russian_host("example.ru")
    assert is_russian_host("example.su")
    assert is_russian_host("example.xn--p1ai")
    assert is_russian_host("yandex.com")
    assert not is_russian_host("github.com")
    assert not is_russian_host("t.me")


def test_russian_sites_are_detected_by_name() -> None:
    assert is_russian_site("VK")
    assert is_russian_site("Одноклассники")
    assert is_russian_site("Yandex")
    assert not is_russian_site("GitHub")


def test_filter_keeps_only_confirmed_non_russian_accounts() -> None:
    payload = {
        "found": True,
        "count": 5,
        "checked": 300,
        "answered": 42,
        "accounts": [
            {
                "site": "GitHub",
                "url": "https://github.com/soxoj",
                "tags": ["coding"],
                "rank": 10,
            },
            {
                "site": "VK",
                "url": "https://vk.com/soxoj",
                "tags": ["social"],
                "rank": 20,
            },
            {
                "site": "Example RU",
                "url": "https://example.ru/user/soxoj",
                "tags": ["social"],
                "rank": 30,
            },
            {
                "site": "Yandex",
                "url": "https://yandex.com/users/soxoj",
                "tags": ["search"],
                "rank": 40,
            },
        ],
        "unresolved": [
            {"site": "Instagram", "status": "Login required", "rank": 4},
            {"site": "VK", "status": "Rate limited", "rank": 20},
        ],
    }

    filtered = filter_username_payload(payload)

    assert [item["site"] for item in filtered["accounts"]] == ["GitHub"]
    assert filtered["count"] == 1
    assert filtered["found"] is True
    assert filtered["unresolved"] == []
    assert filtered["excluded_russian"] == 3
    assert filtered["checked"] == 300
    assert filtered["answered"] == 42


def test_filter_marks_empty_payload_as_not_found() -> None:
    filtered = filter_username_payload(
        {
            "found": True,
            "count": 1,
            "accounts": [{"site": "VK", "url": "https://vk.com/x"}],
            "unresolved": [],
        }
    )
    assert filtered["accounts"] == []
    assert filtered["count"] == 0
    assert filtered["found"] is False
