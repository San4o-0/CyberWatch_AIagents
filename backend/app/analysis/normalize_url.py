from dataclasses import dataclass


@dataclass(frozen=True)
class NormalizedUrl:
    url: str
    scheme: str
    host: str
    host_unicode: str
    was_defanged: bool


class InvalidUrlError(ValueError):
    pass


def normalize_url(raw: str) -> NormalizedUrl:
    raise NotImplementedError
