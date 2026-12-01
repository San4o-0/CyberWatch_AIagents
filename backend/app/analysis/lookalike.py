from dataclasses import dataclass


@dataclass(frozen=True)
class LookalikeMatch:
    brand: str
    brand_domain: str
    distance: int
    homoglyphs: bool
    punycode: bool


def lookalike_check(domain: str) -> LookalikeMatch | None:
    raise NotImplementedError
