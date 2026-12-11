"""Group raw ZAP alerts into findings a person can act on.

ZAP reports one alert per URL and parameter, so a single missing header on 70 pages shows up
70 times. Grouping by rule and risk turns that into one finding with a count and examples.
"""

from __future__ import annotations

from typing import Any

RISK_ORDER = {"high": 0, "medium": 1, "low": 2, "informational": 3}
RISK_UA = {"high": "високий", "medium": "середній", "low": "низький", "informational": "інфо"}


def _first_sentence(text: str, limit: int = 220) -> str:
    cleaned = " ".join(str(text or "").split())
    for stop in (". ", "\n"):
        if stop in cleaned:
            cleaned = cleaned.split(stop, 1)[0] + "."
            break
    return cleaned[:limit]


def group_alerts(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge alerts of the same rule and risk; keep the count and up to three example URLs."""
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for alert in alerts:
        name = str(alert.get("name") or "ZAP alert")
        risk = str(alert.get("risk") or "Informational")
        key = (str(alert.get("plugin_id") or name), risk.lower())
        group = groups.get(key)
        if group is None:
            group = groups[key] = {
                "name": name,
                "risk": risk,
                "plugin_id": alert.get("plugin_id"),
                "cwe_id": alert.get("cwe_id"),
                "confidence": alert.get("confidence"),
                "description": _first_sentence(alert.get("description") or ""),
                "solution": _first_sentence(alert.get("solution") or ""),
                "count": 0,
                "urls": [],
                "parameters": [],
            }
        group["count"] += int(alert.get("count") or 1)
        for url in [alert.get("url"), *(alert.get("urls") or [])]:
            if url and url not in group["urls"] and len(group["urls"]) < 3:
                group["urls"].append(url)
        parameter = alert.get("parameter")
        if parameter and parameter not in group["parameters"] and len(group["parameters"]) < 3:
            group["parameters"].append(parameter)
    return sorted(
        groups.values(),
        key=lambda item: (RISK_ORDER.get(item["risk"].lower(), 9), -item["count"], item["name"]),
    )


def lab_context(
    target: str, status: str, risk_level: str, alerts: list[dict[str, Any]]
) -> dict[str, Any]:
    """Compact, model-safe view of a scan: grouped findings without raw evidence or HTML."""
    findings = group_alerts(alerts)
    actionable = [item for item in findings if item["risk"].lower() != "informational"]
    return {
        "target": target,
        "status": status,
        "risk_level": risk_level,
        "findings": [
            {
                "name": item["name"],
                "risk": item["risk"],
                "count": item["count"],
                "cwe_id": item["cwe_id"],
                "solution": item["solution"],
                "example_urls": item["urls"],
                "parameters": item["parameters"],
            }
            for item in actionable[:12]
        ],
        "informational_types": len(findings) - len(actionable),
    }


def lab_template(context: dict[str, Any]) -> str:
    findings = context.get("findings") or []
    head = f"Останній скан {context.get('target')}: "
    if not findings:
        return head + (
            "ZAP не знайшов вразливостей рівня low і вище. Це не гарантує, що їх немає: "
            "автоматичний скан бачить лише частину сайту."
        )
    lines = [head + f"знайдено {len(findings)} типів проблем."]
    for item in findings[:6]:
        risk = RISK_UA.get(str(item["risk"]).lower(), item["risk"])
        line = f"• [{risk}] {item['name']} — {item['count']} раз(ів)."
        if item.get("solution"):
            line += f" Що зробити: {item['solution']}"
        lines.append(line)
    if context.get("status") == "partial":
        lines.append("Скан не встиг завершитися повністю, тож список може бути неповним.")
    return "\n".join(lines)
