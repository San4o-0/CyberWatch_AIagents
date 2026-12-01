import uuid


def hash_password(password: str) -> str:
    raise NotImplementedError


def verify_password(password: str, password_hash: str) -> bool:
    raise NotImplementedError


def create_access_token(user_id: uuid.UUID) -> str:
    raise NotImplementedError
