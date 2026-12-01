import uuid

from fastapi import APIRouter, HTTPException, status

from app.schemas.checks import CheckDetail, CheckSummary

router = APIRouter(prefix="/checks", tags=["checks"])


@router.get("")
async def list_checks() -> list[CheckSummary]:
    raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED)


@router.get("/{check_id}")
async def get_check(check_id: uuid.UUID) -> CheckDetail:
    raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED)


@router.delete("/{check_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_check(check_id: uuid.UUID) -> None:
    raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED)
