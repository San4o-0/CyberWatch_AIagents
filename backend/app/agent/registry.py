from dataclasses import dataclass

from app.enums import Intent


@dataclass(frozen=True)
class ToolSpec:
    name: str
    server: str
    side_effect: bool = False


TOOLS: dict[str, ToolSpec] = {
    spec.name: spec
    for spec in (
        ToolSpec("vt_url_report", "virustotal"),
        ToolSpec("vt_domain_report", "virustotal"),
        ToolSpec("vt_submit_url", "virustotal", side_effect=True),
        ToolSpec("urlscan_search", "urlscan"),
        ToolSpec("urlscan_submit", "urlscan", side_effect=True),
        ToolSpec("urlscan_result", "urlscan"),
        ToolSpec("hibp_breaches", "hibp"),
        ToolSpec("domain_rdap", "domain"),
        ToolSpec("domain_dns", "domain"),
    )
}

DOMAIN_TOOLS = ("vt_domain_report", "domain_rdap", "domain_dns", "lookalike_check")

INTENT_TOOLS: dict[Intent, tuple[str, ...]] = {
    Intent.URL: ("vt_url_report", "urlscan_search", "urlscan_result", *DOMAIN_TOOLS),
    Intent.DOMAIN: DOMAIN_TOOLS,
    Intent.EMAIL: ("hibp_breaches",),
    Intent.MESSAGE: ("extract_links", "message_cues"),
    Intent.ADVICE: (),
    Intent.HISTORY: (),
}
