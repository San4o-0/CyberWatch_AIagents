from typing import Any


def cache_key(service: str, normalized_target: str) -> str:
    return f"{service}:{normalized_target}"


async def get_cached(key: str) -> dict[str, Any] | None:
    raise NotImplementedError


async def put_cached(key: str, response: dict[str, Any]) -> None:
    raise NotImplementedError
