ALLOWED_SCHEMES = frozenset({"http", "https"})

FORBIDDEN_NETWORKS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
)


def is_forbidden_target(scheme: str, host: str) -> bool:
    raise NotImplementedError
