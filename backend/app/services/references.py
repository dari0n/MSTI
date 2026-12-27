"""Validate citations without fetching their targets."""

import re
from urllib.parse import urlsplit

HOST = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}\.?", re.I | re.ASCII
)


def reference(url, kind):
    if (
        not isinstance(url, str)
        or len(url) > 2048
        or re.search(r"[\s\\\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", url)
    ):
        return None
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if (
            parts.scheme not in ("http", "https")
            or parts.username is not None
            or not HOST.fullmatch(host)
            or parts.port == 0
            or parts.netloc.endswith(":")
        ):
            return None
    except ValueError:
        return None
    return dict(url=url, kind=kind, onion=host.rstrip(".").endswith(".onion"))


def publication_links(urls):
    return [
        ("🧅 Onion-ссылка · " if ref["onion"] else "") + url
        for url in dict.fromkeys(urls)
        if (ref := reference(url, ""))
    ]
