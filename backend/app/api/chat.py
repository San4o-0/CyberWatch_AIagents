from fastapi import APIRouter, HTTPException, status

from app.agent.loop import AgentRunner, QuotaExceededError
from app.api.deps import CurrentUserId, DbSession
from app.schemas.chat import ChatRequest, ChatResponse
from app.services.conversations import ConversationNotFoundError

router = APIRouter(tags=["chat"])


@router.post("/chat")
async def chat(
    payload: ChatRequest,
    user_id: CurrentUserId,
    session: DbSession,
) -> ChatResponse:
    runner = AgentRunner()
    try:
        return await runner.run(
            session,
            user_id,
            payload.message,
            payload.conversation_id,
        )
    except QuotaExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Перевищено ліміт запитів на годину. Спробуйте пізніше.",
            headers={"Retry-After": "3600"},
        ) from exc
    except ConversationNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
