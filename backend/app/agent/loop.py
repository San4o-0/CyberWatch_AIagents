import uuid

from app.agent.limits import RunLimits
from app.schemas.chat import ChatResponse


class AgentRunner:
    def __init__(self, limits: RunLimits | None = None) -> None:
        self.limits = limits or RunLimits.from_settings()

    async def run(self, user_id: uuid.UUID, message: str) -> ChatResponse:
        raise NotImplementedError

    async def resume(self, run_id: uuid.UUID) -> ChatResponse:
        raise NotImplementedError
