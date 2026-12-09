import pytest

from mcp_servers.common.errors import ToolError
from mcp_servers.common.validation import normalize_username


def test_normalize_username_accepts_at_prefix() -> None:
    assert normalize_username(" @soxoj ") == "soxoj"
    assert normalize_username("test_user") == "test_user"


@pytest.mark.parametrize("value", ["", "a", "bad name", "bad/name", "user.", "-user"])
def test_normalize_username_rejects_invalid(value: str) -> None:
    with pytest.raises(ToolError):
        normalize_username(value)
