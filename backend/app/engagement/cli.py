from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
import uuid
from pathlib import Path

from app.engagement.agent import EngagementAgent
from app.engagement.ledger import AuditLedger, LedgerError
from app.engagement.roe import DEFAULT_SECRET_ENV, RoeError, load_roe, sign_roe, write_roe
from app.engagement.scope import ScopeError
from app.engagement.tools import GuardedHttp, RequestBudget


def _default_ledger() -> Path:
    base = Path(tempfile.gettempdir()) / "cyberwatch-engagement"
    return base / f"{uuid.uuid4().hex}.jsonl"


def _sign(args: argparse.Namespace) -> int:
    secret = os.environ.get(DEFAULT_SECRET_ENV)
    if not secret:
        print(f"error: {DEFAULT_SECRET_ENV} is not set", file=sys.stderr)
        return 2
    payload = json.loads(Path(args.roe).read_text(encoding="utf-8"))
    write_roe(Path(args.out), sign_roe(payload, secret))
    print(f"signed RoE written to {args.out}")
    return 0


def _verify_ledger(args: argparse.Namespace) -> int:
    ledger = AuditLedger(Path(args.ledger))
    count = ledger.verify()
    print(f"ok: {count} records, head {ledger.head()}")
    return 0


async def _run(args: argparse.Namespace) -> int:
    roe = load_roe(Path(args.roe))
    ledger = AuditLedger(Path(args.ledger) if args.ledger else _default_ledger())
    budget = RequestBudget(roe.limits.max_requests, roe.limits.requests_per_second)
    http = GuardedHttp(roe.scope(), budget, ledger)
    async with http:
        report = await EngagementAgent(roe, ledger, http).run(args.url)
    print(report.to_markdown())
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.engagement.cli")
    subparsers = parser.add_subparsers(dest="command", required=True)

    sign_parser = subparsers.add_parser("sign", help="sign a live RoE with the server secret")
    sign_parser.add_argument("--roe", required=True)
    sign_parser.add_argument("--out", required=True)
    sign_parser.set_defaults(func=_sign)

    verify_parser = subparsers.add_parser("verify-ledger", help="verify the audit ledger chain")
    verify_parser.add_argument("--ledger", required=True)
    verify_parser.set_defaults(func=_verify_ledger)

    run_parser = subparsers.add_parser("run", help="run a scoped read-only assessment")
    run_parser.add_argument("--roe", required=True)
    run_parser.add_argument("--url", required=True)
    run_parser.add_argument("--ledger")
    run_parser.set_defaults(func=lambda args: asyncio.run(_run(args)))

    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (RoeError, LedgerError, ScopeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
