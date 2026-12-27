"""Tests for the origins that the authentication middlewares share."""

import pytest
from yarl import URL

from aiohttp_client_middlewares._origins import Origins


@pytest.mark.parametrize(
    "origin",
    (
        "https://api.example",
        "https://api.example/",
        "https://api.example:443",
        "https://API.example",
        URL("https://api.example"),
    ),
    ids=repr,
)
@pytest.mark.parametrize(
    ("url", "is_listed"),
    (
        ("https://api.example/items", True),
        ("https://api.example:443/items", True),
        ("https://user:secret@api.example/items", True),
        ("http://api.example/items", False),
        ("https://api.example:8443/items", False),
        ("https://sub.api.example/items", False),
        ("https://api.example.other/items", False),
        ("https://api.example@other.example/items", False),
        ("wss://api.example/items", False),
    ),
)
def test_origin_matching(origin: str | URL, url: str, is_listed: bool) -> None:
    """Origins match by scheme, host and port, however they are written."""
    assert (URL(url) in Origins([origin])) is is_listed


def test_each_origin_matches() -> None:
    """The scheme, host and port have to come from the same origin."""
    origins = Origins(["https://api.example", "http://other.example:8080"])
    assert URL("https://api.example/items") in origins
    assert URL("http://other.example:8080/items") in origins
    assert URL("https://other.example/items") not in origins
    assert URL("http://api.example:8080/items") not in origins


@pytest.mark.parametrize("origins", ("https://api.example", URL("https://api.example")))
def test_single_origin_is_refused(origins: str | URL) -> None:
    """A bare string is not taken for an iterable of one-letter origins."""
    with pytest.raises(TypeError, match=r"^origins must be an iterable of origins"):
        Origins(origins)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("origins", "message"),
    (
        pytest.param([], r"^origins must not be empty$", id="empty"),
        pytest.param(["api.example"], r"^URL should be absolute$", id="no-scheme"),
        pytest.param(
            ["https://api.example/v1"], r"for 'https://api\.example'$", id="path"
        ),
        pytest.param(
            ["https://api.example/?q=1"], r"for 'https://api\.example'$", id="query"
        ),
        pytest.param(
            ["https://user:hunter2@api.example"],
            r"^(?!.*hunter2).* for 'https://api\.example'$",
            id="credentials",
        ),
    ),
)
def test_invalid_origins(origins: list[str], message: str) -> None:
    """Anything but an origin is refused, without repeating credentials."""
    with pytest.raises(ValueError, match=message):
        Origins(origins)
