import uuid

from fastapi import APIRouter, HTTPException, status

from app.schemas.chat import ChatResponse

router = APIRouter(prefix="/actions", tags=["actions"])


@router.post("/{action_id}/confirm")
async def confirm_action(action_id: uuid.UUID) -> ChatResponse:
    raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED)


@router.post("/{action_id}/cancel", status_code=status.HTTP_204_NO_CONTENT)
async def cancel_action(action_id: uuid.UUID) -> None:
    raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED)
