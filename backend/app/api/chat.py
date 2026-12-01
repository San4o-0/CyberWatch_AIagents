from fastapi import APIRouter, HTTPException, status

from app.schemas.chat import ChatRequest, ChatResponse

router = APIRouter(tags=["chat"])


@router.post("/chat")
async def chat(payload: ChatRequest) -> ChatResponse:
    raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED)
