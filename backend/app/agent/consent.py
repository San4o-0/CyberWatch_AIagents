import uuid
from typing import Any


def action_fingerprint(tool: str, args: dict[str, Any]) -> str:
    raise NotImplementedError


async def propose_action(run_id: uuid.UUID, tool: str, args: dict[str, Any]) -> uuid.UUID:
    raise NotImplementedError


async def confirm_action(action_id: uuid.UUID, user_id: uuid.UUID) -> None:
    raise NotImplementedError
