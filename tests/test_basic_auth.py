"""Tests for the basic authentication middleware."""

import pytest
from aiohttp import ClientSession, hdrs, web
from pytest_aiohttp import AiohttpServer
from yarl import URL

from aiohttp_client_middlewares import (
    BasicAuthMiddleware,
    BearerAuthMiddleware,
    BearerToken,
)

# The example of RFC 7617, section 2.
_LOGIN = "Aladdin"
_PASSWORD = "open sesame"
_HEADER = "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="


class _Api:
    """A server that records the ``Authorization`` header of each request."""

    def __init__(self) -> None:
        self.seen: list[str | None] = []
        self.redirect_to = ""
        self.app = web.Application()
        self.app.router.add_get("/items", self.items)
        self.app.router.add_get("/redirect", self.redirect)
        self.app.router.add_post("/token", self.token)

    async def items(self, request: web.Request) -> web.Response:
        self.seen.append(request.headers.get(hdrs.AUTHORIZATION))
        return web.Response()

    async def redirect(self, request: web.Request) -> web.Response:
        self.seen.append(request.headers.get(hdrs.AUTHORIZATION))
        raise web.HTTPFound(self.redirect_to)

    async def token(self, request: web.Request) -> web.Response:
        self.seen.append(request.headers.get(hdrs.AUTHORIZATION))
        return web.json_response({"access_token": "token"})


@pytest.fixture
def api() -> _Api:
    """A server that the credentials are meant for."""
    return _Api()


@pytest.fixture
async def base(aiohttp_server: AiohttpServer, api: _Api) -> URL:
    """Run the server and return its origin."""
    return (await aiohttp_server(api.app)).make_url("/").origin()


@pytest.fixture
def other_api() -> _Api:
    """A server that belongs to somebody else."""
    return _Api()


@pytest.fixture
async def other_base(aiohttp_server: AiohttpServer, other_api: _Api) -> URL:
    """Run the other server and return its origin."""
    return (await aiohttp_server(other_api.app)).make_url("/").origin()


async def test_listed_origin_gets_the_credentials(api: _Api, base: URL) -> None:
    """The first request already has the header that the RFC gives."""
    auth = BasicAuthMiddleware(_LOGIN, _PASSWORD, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        async with session.get(base / "items") as resp:
            assert resp.status == 200

    assert api.seen == [_HEADER]


async def test_other_origin_gets_no_credentials(
    base: URL, other_api: _Api, other_base: URL
) -> None:
    """A session can also be used for servers that must not see them."""
    auth = BasicAuthMiddleware(_LOGIN, _PASSWORD, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        async with session.get(other_base / "items") as resp:
            assert resp.status == 200

    assert other_api.seen == [None]


async def test_redirect_to_another_origin_gets_no_credentials(
    api: _Api, base: URL, other_api: _Api, other_base: URL
) -> None:
    """The credentials stay behind when a listed origin redirects elsewhere."""
    api.redirect_to = str(other_base / "items")
    auth = BasicAuthMiddleware(_LOGIN, _PASSWORD, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        async with session.get(base / "redirect") as resp:
            assert resp.status == 200

    assert api.seen == [_HEADER]
    assert other_api.seen == [None]


async def test_header_of_the_caller_is_replaced(api: _Api, base: URL) -> None:
    """The middleware decides what a listed origin gets."""
    auth = BasicAuthMiddleware(_LOGIN, _PASSWORD, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        async with session.get(
            base / "items", headers={hdrs.AUTHORIZATION: "Bearer other"}
        ) as resp:
            assert resp.status == 200

    assert api.seen == [_HEADER]


async def test_one_middleware_for_each_origin(
    api: _Api, base: URL, other_api: _Api, other_base: URL
) -> None:
    """Two of them on a session do not mix their credentials up."""
    first = BasicAuthMiddleware(_LOGIN, _PASSWORD, origins=[base])
    second = BasicAuthMiddleware("user", "", origins=[other_base])
    async with ClientSession(middlewares=(first, second)) as session:
        for origin in (base, other_base):
            async with session.get(origin / "items") as resp:
                assert resp.status == 200

    assert api.seen == [_HEADER]
    assert other_api.seen == ["Basic dXNlcjo="]


async def test_credentials_for_a_token_endpoint(
    api: _Api, base: URL, other_api: _Api, other_base: URL
) -> None:
    """A bearer token can be fetched with client credentials."""

    async def fetch_token(session: ClientSession) -> BearerToken:
        async with session.post(base / "token") as resp:
            return BearerToken(value=(await resp.json())["access_token"])

    basic = BasicAuthMiddleware(_LOGIN, _PASSWORD, origins=[base])
    bearer = BearerAuthMiddleware(fetch_token, origins=[other_base])
    async with ClientSession(middlewares=(basic, bearer)) as session:
        async with session.get(other_base / "items") as resp:
            assert resp.status == 200

    assert api.seen == [_HEADER]
    assert other_api.seen == ["Bearer token"]


async def test_credentials_are_encoded_as_utf_8(api: _Api, base: URL) -> None:
    """The second example of the RFC, with a pound sign in the password."""
    auth = BasicAuthMiddleware("test", "123\N{POUND SIGN}", origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        async with session.get(base / "items") as resp:
            assert resp.status == 200

    assert api.seen == ["Basic dGVzdDoxMjPCow=="]


@pytest.mark.parametrize(
    ("login", "password", "message"),
    (
        pytest.param(
            None, "secret", r"^login must be a string, got NoneType$", id="login"
        ),
        pytest.param(
            "user", None, r"^password must be a string, got NoneType$", id="password"
        ),
        pytest.param(
            "user", b"secret", r"^password must be a string, got bytes$", id="bytes"
        ),
    ),
)
def test_credentials_must_be_strings(login: str, password: str, message: str) -> None:
    """An unset environment variable is not sent as the word "None"."""
    with pytest.raises(TypeError, match=message):
        BasicAuthMiddleware(login, password, origins=["https://api.example"])


def test_colon_in_the_login_is_refused() -> None:
    """The server would take the rest of the login for the password."""
    with pytest.raises(ValueError, match=r"^login must not have a colon$"):
        BasicAuthMiddleware("us:er", "secret", origins=["https://api.example"])


def test_single_origin_is_refused() -> None:
    """The origins are checked in the same way as for a bearer token."""
    with pytest.raises(TypeError, match=r"^origins must be an iterable of origins"):
        BasicAuthMiddleware("user", "secret", origins="https://api.example")
