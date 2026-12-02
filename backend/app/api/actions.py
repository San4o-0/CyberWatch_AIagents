import uuid

from fastapi import APIRouter, HTTPException, status

from app.agent.actions import (
    ActionExpiredError,
    ActionNotFoundError,
    ActionStateError,
    cancel_pending_action,
    confirm_pending_action,
)
from app.api.deps import CurrentUser, DbSession
from app.schemas.chat import ChatResponse

router = APIRouter(prefix="/actions", tags=["actions"])


@router.post("/{action_id}/confirm")
async def confirm_action(
    action_id: uuid.UUID,
    user: CurrentUser,
    session: DbSession,
) -> ChatResponse:
    try:
        return await confirm_pending_action(session, action_id, user.id)
    except ActionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ActionExpiredError as exc:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail=str(exc)) from exc
    except ActionStateError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post("/{action_id}/cancel", status_code=status.HTTP_204_NO_CONTENT)
async def cancel_action(
    action_id: uuid.UUID,
    user: CurrentUser,
    session: DbSession,
) -> None:
    try:
        await cancel_pending_action(session, action_id, user.id)
    except ActionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
