"""Manage user roles from the command line.

python -m app.users set-role operator@example.com lab_operator
python -m app.users show operator@example.com
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from sqlalchemy import select

from app.db.models import User
from app.db.session import SessionLocal
from app.enums import UserRole


async def set_role(email: str, role: UserRole) -> int:
    async with SessionLocal() as session:
        user = await session.scalar(select(User).where(User.email == email.strip().lower()))
        if user is None:
            print(f"User not found: {email}", file=sys.stderr)
            return 1
        user.role = role.value
        await session.commit()
        print(f"{user.email}: role set to {role.value}")
        return 0


async def show(email: str) -> int:
    async with SessionLocal() as session:
        user = await session.scalar(select(User).where(User.email == email.strip().lower()))
        if user is None:
            print(f"User not found: {email}", file=sys.stderr)
            return 1
        print(f"{user.email}: role {user.role}")
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m app.users")
    commands = parser.add_subparsers(dest="command", required=True)
    grant = commands.add_parser("set-role", help="change the role of an existing user")
    grant.add_argument("email")
    grant.add_argument("role", choices=[role.value for role in UserRole])
    info = commands.add_parser("show", help="print the role of a user")
    info.add_argument("email")
    args = parser.parse_args()
    if args.command == "set-role":
        return asyncio.run(set_role(args.email, UserRole(args.role)))
    return asyncio.run(show(args.email))


if __name__ == "__main__":
    raise SystemExit(main())
