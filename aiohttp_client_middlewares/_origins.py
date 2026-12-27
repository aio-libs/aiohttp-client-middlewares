"""The origins that an authentication middleware sends its credentials to."""

from collections.abc import Iterable

from yarl import URL


def _parse_origin(value: str | URL) -> str:
    """Return the normalized origin of *value*, which must be nothing more."""
    url = URL(value)
    origin = url.origin()
    if url != origin:
        raise ValueError(
            "origins must have only a scheme, a host and an optional port, "
            f"got a longer URL for {str(origin)!r}"
        )
    # Not the URL: yarl compares "https://host:443" and "https://host" as
    # different, although both turn into the same string.
    return str(origin)


def parse_origins(origins: Iterable[str | URL]) -> frozenset[str]:
    """Return the normalized *origins*, to look up ``str(url.origin())`` in.

    :raises TypeError: if ``origins`` is a single string or URL.
    :raises ValueError: if ``origins`` is empty or has an item that is not an
        origin.
    """
    if isinstance(origins, (str, URL)):
        raise TypeError("origins must be an iterable of origins, not a single one")
    parsed = frozenset(_parse_origin(origin) for origin in origins)
    if not parsed:
        raise ValueError("origins must not be empty")
    return parsed
