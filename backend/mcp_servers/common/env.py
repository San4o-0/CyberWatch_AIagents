import os

from dotenv import dotenv_values


def load_api_key(name: str) -> str | None:
    env_file = os.environ.get("MCP_ENV_FILE")
    if env_file and os.path.exists(env_file):
        value = dotenv_values(env_file).get(name)
        if value:
            return value
    return os.environ.get(name) or None
