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


class Origins:
    """A set of origins, to check with ``in`` whether a URL has one of them.

    :raises TypeError: if ``origins`` is a single string or URL.
    :raises ValueError: if ``origins`` is empty or has an item that is not an
        origin.
    """

    def __init__(self, origins: Iterable[str | URL]) -> None:
        if isinstance(origins, (str, URL)):
            raise TypeError("origins must be an iterable of origins, not a single one")
        self._origins = frozenset(_parse_origin(origin) for origin in origins)
        if not self._origins:
            raise ValueError("origins must not be empty")

    def __contains__(self, url: URL) -> bool:
        """Whether the scheme, host and port of *url* match one of the origins."""
        return str(url.origin()) in self._origins
