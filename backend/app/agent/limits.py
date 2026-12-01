from dataclasses import dataclass

from app.config import settings


@dataclass(frozen=True)
class RunLimits:
    max_tool_calls: int
    max_model_steps: int
    request_timeout_s: int
    tool_timeout_s: int
    urlscan_poll_timeout_s: int
    max_cost_usd: float

    @classmethod
    def from_settings(cls) -> "RunLimits":
        return cls(
            max_tool_calls=settings.agent_max_tool_calls,
            max_model_steps=settings.agent_max_model_steps,
            request_timeout_s=settings.agent_request_timeout_s,
            tool_timeout_s=settings.tool_timeout_s,
            urlscan_poll_timeout_s=settings.urlscan_poll_timeout_s,
            max_cost_usd=settings.agent_max_cost_usd,
        )
