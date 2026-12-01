import uuid

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analysis.masking import hash_target
from app.db.models import Check
from app.enums import CheckKind, RiskLevel
from app.schemas.chat import Finding, Report


async def register(client: AsyncClient, email: str, password: str = "StrongPass123!") -> dict:
    response = await client.post("/auth/register", json={"email": email, "password": password})
    assert response.status_code == 201, response.text
    return response.json()


def auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def make_report(level: RiskLevel) -> Report:
    return Report(
        risk_level=level,
        summary="Тестовий звіт",
        findings=[
            Finding(
                signal_id="lookalike_brand",
                text="Домен схожий на бренд",
                source="lookalike_check",
            )
        ],
        recommendations=["Не вводьте пароль."],
        limitations="Це тестовий звіт.",
        sources=["VirusTotal", "lookalike_check"],
    )


async def test_register_login_and_me(api_client: AsyncClient) -> None:
    data = await register(api_client, "user@example.com")
    assert data["token_type"] == "bearer"
    assert data["expires_in"] > 0
    assert data["user"]["email"] == "user@example.com"
    assert "password" not in data["user"]

    me = await api_client.get("/auth/me", headers=auth_headers(data["access_token"]))
    assert me.status_code == 200
    assert me.json()["email"] == "user@example.com"

    login = await api_client.post(
        "/auth/login", json={"email": "USER@example.com", "password": "StrongPass123!"}
    )
    assert login.status_code == 200
    assert login.json()["user"]["id"] == data["user"]["id"]


async def test_duplicate_email_is_rejected(api_client: AsyncClient) -> None:
    await register(api_client, "duplicate@example.com")
    response = await api_client.post(
        "/auth/register", json={"email": "DUPLICATE@example.com", "password": "StrongPass123!"}
    )
    assert response.status_code == 409


async def test_wrong_password_is_rejected(api_client: AsyncClient) -> None:
    await register(api_client, "wrong@example.com")
    response = await api_client.post(
        "/auth/login", json={"email": "wrong@example.com", "password": "WrongPass123!"}
    )
    assert response.status_code == 401


async def test_checks_are_isolated_between_users(
    api_client: AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    first = await register(api_client, "first@example.com")
    second = await register(api_client, "second@example.com")
    first_id = uuid.UUID(first["user"]["id"])
    second_id = uuid.UUID(second["user"]["id"])

    async with session_factory() as session:
        first_check = Check(
            user_id=first_id,
            kind=CheckKind.URL.value,
            target_display="https://first.example",
            target_hash=hash_target("https://first.example"),
            risk_level=RiskLevel.HIGH.value,
            report=make_report(RiskLevel.HIGH).model_dump(mode="json"),
            sources=["VirusTotal"],
        )
        second_check = Check(
            user_id=second_id,
            kind=CheckKind.DOMAIN.value,
            target_display="second.example",
            target_hash=hash_target("second.example"),
            risk_level=RiskLevel.LOW.value,
            report=make_report(RiskLevel.LOW).model_dump(mode="json"),
            sources=["RDAP"],
        )
        session.add_all([first_check, second_check])
        await session.commit()
        await session.refresh(first_check)
        await session.refresh(second_check)
        first_check_id = first_check.id
        second_check_id = second_check.id

    first_headers = auth_headers(first["access_token"])

    listing = await api_client.get("/checks", headers=first_headers)
    assert listing.status_code == 200
    ids = {item["id"] for item in listing.json()}
    assert ids == {str(first_check_id)}
    assert listing.json()[0]["sources"] == ["VirusTotal"]

    own = await api_client.get(f"/checks/{first_check_id}", headers=first_headers)
    assert own.status_code == 200
    assert own.json()["report"]["risk_level"] == "high"

    foreign = await api_client.get(f"/checks/{second_check_id}", headers=first_headers)
    assert foreign.status_code == 404

    foreign_delete = await api_client.delete(f"/checks/{second_check_id}", headers=first_headers)
    assert foreign_delete.status_code == 404

    deleted = await api_client.delete(f"/checks/{first_check_id}", headers=first_headers)
    assert deleted.status_code == 204
    after_delete = await api_client.get(f"/checks/{first_check_id}", headers=first_headers)
    assert after_delete.status_code == 404

    empty = await api_client.get("/checks", headers=first_headers)
    assert empty.status_code == 200
    assert empty.json() == []


async def test_checks_require_authentication(api_client: AsyncClient) -> None:
    assert (await api_client.get("/checks")).status_code == 401
    assert (await api_client.get("/auth/me")).status_code == 401
