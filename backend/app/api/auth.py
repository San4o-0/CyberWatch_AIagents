from fastapi import APIRouter, HTTPException, status

from app.schemas.auth import LoginRequest, RegisterRequest, TokenResponse

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(payload: RegisterRequest) -> TokenResponse:
    raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED)


@router.post("/login")
async def login(payload: LoginRequest) -> TokenResponse:
    raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout() -> None:
    raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED)
