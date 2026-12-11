"""Create the demo account (role user), a lab operator and a couple of history records.

Run after migrations:

    python -m app.seed
"""

from __future__ import annotations

import asyncio

from sqlalchemy import select

from app.analysis.masking import hash_target
from app.config import settings
from app.db.models import Check, User
from app.db.session import SessionLocal
from app.enums import CheckKind, RiskLevel, UserRole
from app.schemas.chat import Finding, Report
from app.services.auth import hash_password


def _demo_report(level: RiskLevel, summary: str) -> Report:
    findings: list[Finding] = []
    if level is RiskLevel.HIGH:
        findings.append(
            Finding(
                signal_id="lookalike_brand",
                text="Домен схожий на назву відомого банку, але йому не належить.",
                source="lookalike_check",
            )
        )
    return Report(
        risk_level=level,
        summary=summary,
        findings=findings,
        recommendations=[
            "Не вводьте пароль, код з SMS або дані картки на цій сторінці.",
            "Перейдіть на сайт банку, набравши адресу вручну.",
            "Повідомте про підозріле посилання близьким.",
        ],
        limitations=(
            "Перевірка використовує зовнішні бази та не гарантує виявлення всіх загроз. "
            "Відсутність спрацювань не означає, що сайт безпечний."
        ),
        sources=["VirusTotal", "URLScan", "lookalike_check"],
    )


async def seed() -> None:
    if not settings.demo_enabled:
        print("Demo account is disabled (DEMO_ENABLED=false), nothing to seed.")
        return
    async with SessionLocal() as session:
        email = settings.demo_email.strip().lower()
        user = await session.scalar(select(User).where(User.email == email))
        if user is None:
            user = User(email=email, password_hash=hash_password(settings.demo_password))
            session.add(user)
            await session.commit()
            await session.refresh(user)
            print(f"Created demo user: {email} / {settings.demo_password}")
        else:
            print(f"Demo user already exists: {email}")

        examples = [
            (
                "https://example.com",
                RiskLevel.LOW,
                "Сервіси не знайшли ознак шкідливості для цього сайту.",
            ),
            (
                "http://privat-bank24.com/login",
                RiskLevel.HIGH,
                "Домен імітує назву банку. Не вводьте там пароль або дані картки.",
            ),
        ]
        for target, level, summary in examples:
            target_hash = hash_target(target)
            existing = await session.scalar(
                select(Check).where(
                    Check.user_id == user.id,
                    Check.target_hash == target_hash,
                    Check.kind == CheckKind.URL.value,
                )
            )
            if existing is not None:
                continue
            report = _demo_report(level, summary)
            session.add(
                Check(
                    user_id=user.id,
                    kind=CheckKind.URL.value,
                    target_display=target,
                    target_hash=target_hash,
                    risk_level=level.value,
                    report=report.model_dump(mode="json"),
                    sources=report.sources,
                )
            )
        await session.commit()
        print("Demo checks are ready.")

        operator_email = settings.demo_operator_email.strip().lower()
        operator = await session.scalar(select(User).where(User.email == operator_email))
        if operator is None:
            session.add(
                User(
                    email=operator_email,
                    password_hash=hash_password(settings.demo_password),
                    role=UserRole.LAB_OPERATOR.value,
                )
            )
            await session.commit()
            print(f"Created lab operator: {operator_email} / {settings.demo_password}")
        else:
            print(f"Lab operator already exists: {operator_email} (role {operator.role})")


if __name__ == "__main__":
    asyncio.run(seed())
