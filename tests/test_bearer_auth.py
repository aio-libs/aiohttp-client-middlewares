"""Tests for the bearer token authentication middleware."""

import asyncio
import gc
import io
import math
import sys
from collections.abc import AsyncIterator, Callable, Coroutine
from types import SimpleNamespace

import pytest
from aiohttp import (
    ClientConnectionError,
    ClientResponseError,
    ClientSession,
    ClientTimeout,
    MultipartWriter,
    TCPConnector,
    hdrs,
    web,
)
from pytest_aiohttp import AiohttpServer
from yarl import URL

from aiohttp_client_middlewares import BearerAuthMiddleware, BearerToken, bearer_auth


class _Api:
    """A server that accepts one token at a time and issues new ones."""

    def __init__(self) -> None:
        self.valid = "token-0"
        self.issued = 0
        self.issues_valid_tokens = True
        self.seen: list[tuple[str | None, bytes]] = []
        self.expires_in: float | None = None
        self.redirect_to = ""
        self.rejection = b"rejected"
        self.rejection_status = 401
        self.app = web.Application()
        self.app.router.add_route("*", "/items", self.items)
        self.app.router.add_post("/token", self.token)
        self.app.router.add_get("/redirect", self.redirect)

    async def items(self, request: web.Request) -> web.Response:
        authorization = request.headers.get(hdrs.AUTHORIZATION)
        self.seen.append((authorization, await request.read()))
        if authorization != f"Bearer {self.valid}":
            return web.Response(status=self.rejection_status, body=self.rejection)
        return web.Response(text="OK")

    async def token(self, request: web.Request) -> web.Response:
        # A token request that carries a token went through the middleware.
        assert hdrs.AUTHORIZATION not in request.headers
        self.issued += 1
        token = f"token-{self.issued}"
        self.valid = token if self.issues_valid_tokens else "revoked"
        return web.json_response({"access_token": token, "expires_in": self.expires_in})

    async def redirect(self, request: web.Request) -> web.Response:
        raise web.HTTPFound(self.redirect_to)

    @property
    def tokens_seen(self) -> list[str | None]:
        return [authorization for authorization, _ in self.seen]


class _FakeFetch:
    """A ``fetch_token`` that can be made to fail, and counts its calls."""

    def __init__(self, api: _Api, *, expires_in: float | None = None) -> None:
        self._api = api
        self._expires_in = expires_in
        self.calls = 0
        self.error: BaseException | None = None

    async def __call__(self, session: ClientSession) -> BearerToken:
        self.calls += 1
        # Let the other requests join this call.
        await asyncio.sleep(0)
        if self.error is not None:
            raise self.error
        return BearerToken(value=self._api.valid, expires_in=self._expires_in)


class _FakeClock:
    """A controllable stand-in for the middleware's ``time.monotonic``."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> _FakeClock:
    """Control the middleware's clock without freezing the event loop's."""
    fake = _FakeClock()
    monkeypatch.setattr(bearer_auth, "time", SimpleNamespace(monotonic=fake))
    return fake


@pytest.fixture
def api() -> _Api:
    """Provide the state of a server that has not issued a token yet."""
    return _Api()


@pytest.fixture
async def base(api: _Api, aiohttp_server: AiohttpServer) -> URL:
    """Run the server and return its origin."""
    server = await aiohttp_server(api.app)
    return server.make_url("/").origin()


@pytest.fixture
def middleware(base: URL) -> BearerAuthMiddleware:
    """Return a middleware that gets its tokens from the server under test."""

    async def fetch_token(session: ClientSession) -> BearerToken:
        async with session.post(base / "token") as resp:
            data = await resp.json()
        return BearerToken(value=data["access_token"], expires_in=data["expires_in"])

    return BearerAuthMiddleware(fetch_token, origins=[base])


@pytest.fixture
async def session(middleware: BearerAuthMiddleware) -> AsyncIterator[ClientSession]:
    """Provide a session that uses the middleware for every request.

    The timeout turns a request that waits for itself into a quick failure.
    """
    async with ClientSession(
        middlewares=(middleware,), timeout=ClientTimeout(total=10)
    ) as client:
        yield client


# What the middleware needs of a session when nothing is sent.
_OPEN_SESSION = SimpleNamespace(closed=False)


async def _status(session: ClientSession, url: URL) -> int:
    async with session.get(url) as resp:
        await resp.read()
        return resp.status


async def test_token_is_fetched_once_and_reused(
    api: _Api, base: URL, session: ClientSession
) -> None:
    """The first request fetches a token and later ones reuse it."""
    assert [await _status(session, base / "items") for _ in range(3)] == [200] * 3
    assert api.tokens_seen == ["Bearer token-1"] * 3
    assert api.issued == 1


async def test_concurrent_requests_share_one_fetch(
    api: _Api, base: URL, session: ClientSession
) -> None:
    """Requests that need a token at the same time wait for the same one."""
    statuses = await asyncio.gather(
        *(_status(session, base / "items") for _ in range(10))
    )
    assert statuses == [200] * 10
    assert api.issued == 1


async def test_authorization_header_is_replaced(
    api: _Api, base: URL, session: ClientSession
) -> None:
    """A header set by the caller does not reach a listed origin."""
    async with session.get(base / "items", headers={"Authorization": "Basic x"}) as r:
        assert r.status == 200
    assert api.tokens_seen == ["Bearer token-1"]


@pytest.mark.parametrize(
    ("elapsed", "issued"),
    (
        pytest.param(69.9, 1, id="before-leeway"),
        pytest.param(70.0, 2, id="within-leeway"),
        pytest.param(200.0, 2, id="expired"),
    ),
)
async def test_token_is_replaced_before_it_expires(
    api: _Api,
    base: URL,
    session: ClientSession,
    clock: _FakeClock,
    elapsed: float,
    issued: int,
) -> None:
    """A token is replaced ``leeway`` seconds before its expiry, not after a 401."""
    api.expires_in = 100.0
    await _status(session, base / "items")
    clock.now += elapsed
    assert await _status(session, base / "items") == 200
    assert api.issued == issued
    assert api.tokens_seen == ["Bearer token-1", f"Bearer token-{issued}"]


@pytest.mark.parametrize(
    ("leeway", "expires_in", "elapsed", "calls"),
    (
        pytest.param(10.0, 100.0, 89.9, 1, id="before-leeway"),
        pytest.param(10.0, 100.0, 90.0, 2, id="within-leeway"),
        pytest.param(0.0, 0, 0.0, 2, id="no-lifetime"),
    ),
)
async def test_leeway(
    api: _Api,
    base: URL,
    clock: _FakeClock,
    leeway: float,
    expires_in: float,
    elapsed: float,
    calls: int,
) -> None:
    """The leeway can be set, and a lifetime of zero is not an unknown one."""
    fetch_token = _FakeFetch(api, expires_in=expires_in)
    auth = BearerAuthMiddleware(fetch_token, origins=[base], leeway=leeway)
    async with ClientSession(middlewares=(auth,)) as session:
        await _status(session, base / "items")
        clock.now += elapsed
        await _status(session, base / "items")
    assert fetch_token.calls == calls


async def test_token_without_a_lifetime_is_kept(
    api: _Api, base: URL, session: ClientSession, clock: _FakeClock
) -> None:
    """A token with an unknown lifetime is used until it is rejected."""
    await _status(session, base / "items")
    clock.now += 1e9
    assert await _status(session, base / "items") == 200
    assert api.issued == 1


async def test_unknown_lifetime_replaces_a_known_one(
    api: _Api, base: URL, session: ClientSession, clock: _FakeClock
) -> None:
    """The expiry of an old token does not apply to a new one without any."""
    api.expires_in = 100.0
    await _status(session, base / "items")
    clock.now += 100.0
    api.expires_in = None
    for _ in range(3):
        assert await _status(session, base / "items") == 200
    assert api.issued == 2


async def test_lifetime_counts_from_the_start_of_the_fetch(
    api: _Api, base: URL, clock: _FakeClock
) -> None:
    """Time spent fetching a token is taken off its lifetime."""
    calls = 0

    async def slow_fetch(session: ClientSession) -> BearerToken:
        nonlocal calls
        calls += 1
        clock.now += 60.0
        return BearerToken(value=api.valid, expires_in=100.0)

    auth = BearerAuthMiddleware(slow_fetch, origins=[base], leeway=0)
    async with ClientSession(middlewares=(auth,)) as session:
        await _status(session, base / "items")
        clock.now += 40.0
        await _status(session, base / "items")
    assert calls == 2


async def test_rejected_token_is_replaced(
    api: _Api, base: URL, session: ClientSession
) -> None:
    """A revoked token is replaced and the request is sent again with its body."""
    await _status(session, base / "items")
    api.valid = "revoked"
    async with session.post(base / "items", json={"a": 1}) as resp:
        assert resp.status == 200
    assert api.seen[1:] == [
        ("Bearer token-1", b'{"a": 1}'),
        ("Bearer token-2", b'{"a": 1}'),
    ]


@pytest.mark.parametrize("status", (400, 403, 407, 500))
async def test_other_statuses_are_returned(
    api: _Api, base: URL, session: ClientSession, status: int
) -> None:
    """Only a 401 response replaces the token and sends the request again."""
    await _status(session, base / "items")
    api.valid = "revoked"
    api.rejection_status = status
    async with session.post(base / "items", data=b"data") as resp:
        assert resp.status == status
    assert api.tokens_seen == ["Bearer token-1"] * 2
    assert api.issued == 1


async def test_concurrent_rejections_share_one_fetch(
    api: _Api, base: URL, session: ClientSession
) -> None:
    """Requests rejected together do not each replace the token."""
    await _status(session, base / "items")
    api.valid = "revoked"
    statuses = await asyncio.gather(
        *(_status(session, base / "items") for _ in range(10))
    )
    assert statuses == [200] * 10
    assert api.issued == 2


@pytest.mark.parametrize(
    "tokens",
    (
        pytest.param([BearerToken(value=value) for value in "12"], id="other-token"),
        # A server can reject a token for a while only.
        pytest.param([BearerToken(value="1")] * 2, id="same-token"),
    ),
)
async def test_late_rejection_uses_the_token_fetched_meanwhile(
    aiohttp_server: AiohttpServer, tokens: list[BearerToken]
) -> None:
    """A 401 for an old token does not discard the new one."""
    release = asyncio.Event()
    arrived = asyncio.Event()
    seen: list[tuple[str, str]] = []

    async def handler(request: web.Request) -> web.Response:
        is_resend = request.path in dict(seen)
        seen.append((request.path, request.headers[hdrs.AUTHORIZATION]))
        if is_resend or request.path == "/first":
            return web.Response()
        if request.path == "/slow":
            arrived.set()
            await release.wait()
        return web.Response(status=401)

    app = web.Application()
    app.router.add_get("/{name}", handler)
    base = (await aiohttp_server(app)).make_url("/")
    unused = list(tokens)

    async def fetch_token(session: ClientSession) -> BearerToken:
        # This fails if there is a third call.
        return unused.pop(0)

    auth = BearerAuthMiddleware(fetch_token, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        assert await _status(session, base / "first") == 200
        slow = asyncio.create_task(_status(session, base / "slow"))
        await arrived.wait()
        assert await _status(session, base / "fast") == 200
        release.set()
        assert await slow == 200
    assert seen[-1] == ("/slow", f"Bearer {tokens[1].value}")


async def test_second_rejection_is_returned(
    api: _Api, base: URL, session: ClientSession
) -> None:
    """A server that rejects every token gets two attempts per request at most."""
    await _status(session, base / "items")
    api.valid = "revoked"
    api.issues_valid_tokens = False
    async with session.get(base / "items") as resp:
        assert (resp.status, await resp.read()) == (401, b"rejected")
    assert api.tokens_seen == ["Bearer token-1", "Bearer token-1", "Bearer token-2"]
    assert api.issued == 2


@pytest.mark.parametrize(
    "is_resend", (pytest.param(False, id="first-send"), pytest.param(True, id="resend"))
)
async def test_rejected_new_token_is_not_reused(
    api: _Api, base: URL, session: ClientSession, is_resend: bool
) -> None:
    """A body that can be sent only once does not go out with a rejected token."""
    if is_resend:
        await _status(session, base / "items")
        api.valid = "revoked"
    api.issues_valid_tokens = False
    assert await _status(session, base / "items") == 401

    api.issues_valid_tokens = True
    async with session.post(base / "items", data=_stream()) as resp:
        assert resp.status == 200
    assert api.issued == 2 + is_resend


async def _stream() -> AsyncIterator[bytes]:
    yield b"data"


def _multipart() -> MultipartWriter:
    writer = MultipartWriter("form-data", boundary="x")
    writer.append("data")
    return writer


@pytest.mark.parametrize(
    ("make_data", "headers"),
    (
        pytest.param(_stream, {}, id="async-iterable"),
        pytest.param(lambda: io.BytesIO(b"data"), {}, id="file"),
        pytest.param(_multipart, {}, id="multipart"),
        pytest.param(
            lambda: b"data", {"Expect": "100-Continue"}, id="expect-100-continue"
        ),
    ),
)
async def test_request_that_cannot_be_resent_is_sent_once(
    api: _Api,
    base: URL,
    session: ClientSession,
    make_data: Callable[[], object],
    headers: dict[str, str],
) -> None:
    """The caller gets the 401 and the next request gets a new token."""
    await _status(session, base / "items")
    api.valid = "revoked"
    api.seen.clear()

    async with session.post(base / "items", data=make_data(), headers=headers) as resp:
        assert (resp.status, await resp.read()) == (401, b"rejected")
    assert api.tokens_seen == ["Bearer token-1"]
    assert b"data" in api.seen[0][1]

    assert await _status(session, base / "items") == 200
    assert api.tokens_seen[1:] == ["Bearer token-2"]


async def test_connection_is_released_before_the_fetch(
    api: _Api, base: URL, middleware: BearerAuthMiddleware
) -> None:
    """An unread 401 does not hold the only connection while a token is fetched."""
    # Too long to have arrived in full by the time the middleware sees it.
    api.rejection = b"x" * 10_000_000
    async with ClientSession(
        middlewares=(middleware,), connector=TCPConnector(limit=1)
    ) as session:
        await _status(session, base / "items")
        api.valid = "revoked"
        async with asyncio.timeout(10):
            assert await _status(session, base / "items") == 200


async def test_redirect_to_another_origin_gets_no_token(
    api: _Api, base: URL, session: ClientSession, aiohttp_server: AiohttpServer
) -> None:
    """The token stays behind when a listed origin redirects elsewhere."""
    other = _Api()
    api.redirect_to = str((await aiohttp_server(other.app)).make_url("/items"))
    assert await _status(session, base / "redirect") == 401
    assert other.tokens_seen == [None]
    assert api.issued == 1


async def test_redirect_to_a_listed_origin_gets_a_token(
    api: _Api, base: URL, session: ClientSession, aiohttp_server: AiohttpServer
) -> None:
    """Origins are checked for each request, not once for a redirect chain."""
    other = _Api()
    other.redirect_to = str(base / "items")
    server = await aiohttp_server(other.app)
    assert await _status(session, server.make_url("/redirect")) == 200
    assert api.tokens_seen == ["Bearer token-1"]


async def test_every_listed_origin_gets_the_token(
    api: _Api, base: URL, aiohttp_server: AiohttpServer
) -> None:
    """One token serves all the origins."""
    other = _Api()
    other_base = (await aiohttp_server(other.app)).make_url("/").origin()
    fetch_token = _FakeFetch(api)
    auth = BearerAuthMiddleware(fetch_token, origins=[base, other_base])
    async with ClientSession(middlewares=(auth,)) as session:
        assert await _status(session, base / "items") == 200
        assert await _status(session, other_base / "items") == 200
    assert fetch_token.calls == 1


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
        ("http://api.example/items", False),
        ("https://api.example:8443/items", False),
        ("https://sub.api.example/items", False),
        ("https://api.example.other/items", False),
        ("wss://api.example/items", False),
    ),
)
async def test_origin_matching(origin: str | URL, url: str, is_listed: bool) -> None:
    """Origins match by scheme, host and port, however they are written."""

    async def fetch_token(session: ClientSession) -> BearerToken:
        return BearerToken(value="secret")

    auth = BearerAuthMiddleware(fetch_token, origins=[origin])
    headers: dict[str, str] = {}
    response = SimpleNamespace(status=200)

    async def handler(request: object) -> object:
        return response

    request = SimpleNamespace(url=URL(url), headers=headers, session=_OPEN_SESSION)
    result: object = await auth(request, handler)  # type: ignore[arg-type]
    assert result is response
    assert headers == ({"Authorization": "Bearer secret"} if is_listed else {})


async def test_fetch_can_use_the_session_from_other_tasks(api: _Api, base: URL) -> None:
    """Token requests skip the middleware in tasks that ``fetch_token`` starts."""

    async def post(session: ClientSession) -> str:
        async with session.post(base / "token") as resp:
            return str((await resp.json())["access_token"])

    async def fetch_token(session: ClientSession) -> BearerToken:
        return BearerToken(value=await asyncio.create_task(post(session)))

    auth = BearerAuthMiddleware(fetch_token, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        async with asyncio.timeout(10):
            assert await _status(session, base / "items") == 200


async def test_rejected_token_request_does_not_recurse(base: URL) -> None:
    """A 401 from the token endpoint reaches ``fetch_token`` and no further."""
    statuses: list[int] = []

    async def fetch_token(session: ClientSession) -> BearerToken:
        # The server rejects this one, as it carries no token.
        async with session.get(base / "items") as resp:
            statuses.append(resp.status)
            resp.raise_for_status()
        raise AssertionError("not reached")  # pragma: no cover

    auth = BearerAuthMiddleware(fetch_token, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        async with asyncio.timeout(10):
            with pytest.raises(ClientResponseError, match=r"^401, "):
                await session.get(base / "items")
    assert statuses == [401]


async def test_two_middlewares_that_need_each_other(
    api: _Api, base: URL, aiohttp_server: AiohttpServer
) -> None:
    """Fetching for one middleware through another one does not deadlock."""
    other = (await aiohttp_server(_Api().app)).make_url("/").origin()

    async def fetch_token(session: ClientSession) -> BearerToken:
        await _status(session, other / "items")
        async with session.post(base / "token") as resp:
            return BearerToken(value=(await resp.json())["access_token"])

    async def fetch_other(session: ClientSession) -> BearerToken:
        assert await _status(session, base / "items") == 401
        return BearerToken(value="token-0")

    first = BearerAuthMiddleware(fetch_token, origins=[base])
    second = BearerAuthMiddleware(fetch_other, origins=[other])
    async with ClientSession(middlewares=(first, second)) as session:
        async with asyncio.timeout(10):
            assert await _status(session, base / "items") == 200


async def test_fetch_can_use_the_token_of_another_middleware(
    api: _Api, base: URL, aiohttp_server: AiohttpServer
) -> None:
    """Only the middleware that fetches is skipped, as a login may need a token."""
    login = _Api()
    login_base = (await aiohttp_server(login.app)).make_url("/").origin()

    async def fetch_token(session: ClientSession) -> BearerToken:
        assert await _status(session, login_base / "items") == 200
        return BearerToken(value=api.valid)

    first = BearerAuthMiddleware(fetch_token, origins=[base])
    second = BearerAuthMiddleware(_FakeFetch(login), origins=[login_base])
    async with ClientSession(middlewares=(first, second)) as session:
        assert await _status(session, base / "items") == 200
    assert login.tokens_seen == ["Bearer token-0"]


async def test_task_that_outlives_its_fetch(api: _Api, base: URL) -> None:
    """A task that a fetch leaves behind gets a token like any other."""
    is_done = asyncio.Event()
    workers: list[asyncio.Task[int]] = []

    async def work(session: ClientSession) -> int:
        await is_done.wait()
        return await _status(session, base / "items")

    async def fetch_token(session: ClientSession) -> BearerToken:
        workers.append(asyncio.create_task(work(session)))
        return BearerToken(value=api.valid)

    auth = BearerAuthMiddleware(fetch_token, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        assert await _status(session, base / "items") == 200
        is_done.set()
        assert await workers[0] == 200
    assert len(workers) == 1


if sys.version_info >= (3, 12):  # For mypy, which does not read skip marks.

    async def test_eager_tasks(api: _Api, base: URL, session: ClientSession) -> None:
        """A fetch that starts to run while its task is being created works too."""
        asyncio.get_running_loop().set_task_factory(asyncio.eager_task_factory)
        statuses = await asyncio.gather(
            *(_status(session, base / "items") for _ in range(3))
        )
        assert statuses == [200] * 3
        assert api.issued == 1


async def test_fetch_error_reaches_every_waiter(api: _Api, base: URL) -> None:
    """All waiting requests fail with the error, and the next one tries again."""
    calls = 0

    async def fetch_token(session: ClientSession) -> BearerToken:
        nonlocal calls
        calls += 1
        await asyncio.sleep(0)
        if calls == 1:
            raise ValueError("no token")
        return BearerToken(value=api.valid)

    auth = BearerAuthMiddleware(fetch_token, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        errors = await asyncio.gather(
            *(_status(session, base / "items") for _ in range(3)),
            return_exceptions=True,
        )
        assert [str(error) for error in errors] == ["no token"] * 3
        assert calls == 1
        assert await _status(session, base / "items") == 200


@pytest.mark.parametrize(
    "error",
    (ValueError("no token"), ClientConnectionError("lost"), asyncio.CancelledError()),
    ids=repr,
)
async def test_failed_renewal_keeps_a_valid_token(
    api: _Api, base: URL, clock: _FakeClock, error: BaseException
) -> None:
    """A renewal can fail within the leeway, and each new request repeats it."""
    fetch_token = _FakeFetch(api, expires_in=100.0)
    auth = BearerAuthMiddleware(fetch_token, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        await _status(session, base / "items")
        fetch_token.error = error

        clock.now += 99.9
        statuses = await asyncio.gather(
            *(_status(session, base / "items") for _ in range(3))
        )
        assert statuses == [200] * 3
        assert fetch_token.calls == 2
        assert await _status(session, base / "items") == 200
        assert fetch_token.calls == 3

        clock.now += 0.1
        with pytest.raises(
            (ValueError, ClientConnectionError),
            match=r"^(no token|lost|The token request was cancelled)$",
        ):
            await _status(session, base / "items")

        fetch_token.error = None
        assert await _status(session, base / "items") == 200


async def test_failed_renewal_does_not_keep_a_rejected_token(
    api: _Api, base: URL, clock: _FakeClock
) -> None:
    """A token that is kept after a failed renewal can still be rejected."""
    fetch_token = _FakeFetch(api, expires_in=100.0)
    auth = BearerAuthMiddleware(fetch_token, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        await _status(session, base / "items")
        fetch_token.error = ValueError("no token")
        clock.now += 80.0
        api.valid = "token-1"

        with pytest.raises(ValueError, match=r"^no token$"):
            await _status(session, base / "items")
        # One call for the renewal and one for the rejection.
        assert fetch_token.calls == 3
        assert api.tokens_seen == ["Bearer token-0"] * 2

        fetch_token.error = None
        assert await _status(session, base / "items") == 200
    assert api.tokens_seen[2:] == ["Bearer token-1"]


async def test_failed_renewal_does_not_keep_a_token_rejected_meanwhile(
    aiohttp_server: AiohttpServer, clock: _FakeClock
) -> None:
    """A rejection that arrives during the renewal counts too."""
    is_sent, is_renewing, reject, fail = (asyncio.Event() for _ in range(4))

    async def handler(request: web.Request) -> web.Response:
        if request.path == "/slow":
            is_sent.set()
            await reject.wait()
            return web.Response(status=401)
        return web.Response()

    app = web.Application()
    app.router.add_route("*", "/{name}", handler)
    base = (await aiohttp_server(app)).make_url("/")
    calls = 0

    async def fetch_token(session: ClientSession) -> BearerToken:
        nonlocal calls
        calls += 1
        if calls == 1:
            return BearerToken(value="token-0", expires_in=100.0)
        is_renewing.set()
        await fail.wait()
        raise ValueError("no token")

    auth = BearerAuthMiddleware(fetch_token, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        await _status(session, base / "first")
        slow = asyncio.create_task(session.post(base / "slow", data=_stream()))
        await is_sent.wait()
        clock.now += 80.0
        waiting = asyncio.create_task(_status(session, base / "waiting"))
        await is_renewing.wait()
        reject.set()
        # Its body cannot be sent again, so it does not wait for the renewal.
        assert (await slow).status == 401
        fail.set()
        with pytest.raises(ValueError, match=r"^no token$"):
            await waiting
    assert calls == 2


@pytest.mark.parametrize(
    "has_valid_token",
    (pytest.param(True, id="valid-token"), pytest.param(False, id="no-token")),
)
async def test_closed_session_does_not_cancel_other_requests(
    aiohttp_server: AiohttpServer, clock: _FakeClock, has_valid_token: bool
) -> None:
    """Closing the session that fetches is an error for others, or no problem.

    A task group ignores a task that raises ``CancelledError``, so a request
    that did so would disappear without an error.
    """
    is_connected, is_fetching, finish = (asyncio.Event() for _ in range(3))

    async def handler(request: web.Request) -> web.Response:
        if request.path == "/hang":
            is_connected.set()
            await finish.wait()
        return web.json_response({"access_token": "token-0"})

    app = web.Application()
    app.router.add_get("/{name}", handler)
    base = (await aiohttp_server(app)).make_url("/")

    async def fetch_token(session: ClientSession) -> BearerToken:
        is_fetching.set()
        async with session.get(base / "token") as resp:
            data = await resp.json()
        return BearerToken(value=data["access_token"], expires_in=100.0)

    auth = BearerAuthMiddleware(fetch_token, origins=[base])
    statuses: list[int] = []

    async def send(session: ClientSession) -> None:
        statuses.append(await _status(session, base / "items"))

    async with ClientSession(middlewares=(auth,)) as other:
        # With its only connection in use, the token request has to queue.
        session = ClientSession(middlewares=(auth,), connector=TCPConnector(limit=1))
        if has_valid_token:
            await send(other)
            clock.now += 80.0
            is_fetching.clear()
        hanging = asyncio.create_task(session.get(base / "hang", middlewares=()))
        await is_connected.wait()
        closed = asyncio.create_task(send(session))
        await is_fetching.wait()

        async def close() -> None:
            await asyncio.sleep(0)
            await session.close()

        try:
            async with asyncio.timeout(10), asyncio.TaskGroup() as group:
                group.create_task(send(other))
                group.create_task(close())
        except* ClientConnectionError as group_err:
            errors = [str(error) for error in group_err.exceptions]
        else:
            errors = []
        with pytest.raises(ClientConnectionError):
            await closed
        finish.set()
        await asyncio.wait({hanging})
        assert hanging.exception() is not None
    if has_valid_token:
        assert (statuses, errors) == ([200, 200], [])
    else:
        assert (statuses, errors) == ([], ["The token request was cancelled"])


async def test_session_closed_while_a_request_waits(base: URL) -> None:
    """The request fails with the error that :mod:`aiohttp` uses for this."""
    started = asyncio.Event()
    finish = asyncio.Event()

    async def fetch_token(session: ClientSession) -> BearerToken:
        started.set()
        await finish.wait()
        return BearerToken(value="token-0")

    auth = BearerAuthMiddleware(fetch_token, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        waiting = asyncio.create_task(_status(session, base / "items"))
        await started.wait()
    finish.set()
    with pytest.raises(ClientConnectionError, match=r"^Session is closed$"):
        await waiting


async def test_cancelled_request_does_not_interrupt_the_fetch(
    api: _Api, base: URL
) -> None:
    """The token still arrives for the others when a waiting request is cancelled."""
    started = asyncio.Event()
    finish = asyncio.Event()
    calls = 0

    async def fetch_token(session: ClientSession) -> BearerToken:
        nonlocal calls
        calls += 1
        started.set()
        await finish.wait()
        return BearerToken(value=api.valid)

    auth = BearerAuthMiddleware(fetch_token, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        first = asyncio.create_task(_status(session, base / "items"))
        await started.wait()
        first.cancel()
        await asyncio.wait({first})
        assert first.cancelled()

        second = asyncio.create_task(_status(session, base / "items"))
        await asyncio.sleep(0)
        finish.set()
        assert await second == 200
    assert calls == 1


async def test_fetch_error_without_waiters_is_not_logged(base: URL) -> None:
    """A fetch that fails after its last request has gone stays silent."""
    logged: list[dict[str, object]] = []
    asyncio.get_running_loop().set_exception_handler(
        lambda loop, context: logged.append(context)
    )
    finish = asyncio.Event()
    calls = 0

    async def fetch_token(session: ClientSession) -> BearerToken:
        nonlocal calls
        calls += 1
        if calls == 1:
            await finish.wait()
            raise ValueError("no token")
        return BearerToken(value="token-0")

    auth = BearerAuthMiddleware(fetch_token, origins=[base])
    async with ClientSession(middlewares=(auth,)) as session:
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.01):
                await _status(session, base / "items")
        finish.set()
        await asyncio.sleep(0.01)
        # This replaces the failed task, which asyncio logs when it is collected.
        assert await _status(session, base / "items") == 200
    gc.collect()
    assert not logged


def _run_and_close(main: Coroutine[object, object, object]) -> object:
    """Run *main* like code that does not cancel the tasks that are left."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(main)
    finally:
        loop.close()


@pytest.mark.parametrize("run", (asyncio.run, _run_and_close))
def test_middleware_survives_its_event_loop(
    caplog: pytest.LogCaptureFixture,
    run: Callable[[Coroutine[object, object, object]], object],
) -> None:
    """A fetch cut short by the end of a loop does not block the next loop."""
    hang = True
    response = SimpleNamespace(status=200)

    async def fetch_token(session: ClientSession) -> BearerToken:
        if hang:
            await asyncio.sleep(3600)
        return BearerToken(value="secret")

    async def handler(request: object) -> object:
        return response

    auth = BearerAuthMiddleware(fetch_token, origins=["https://api.example"])

    async def send() -> object:
        request = SimpleNamespace(
            url=URL("https://api.example"), headers={}, session=_OPEN_SESSION
        )
        async with asyncio.timeout(0.01 if hang else 10):
            return await auth(request, handler)  # type: ignore[arg-type]

    with pytest.raises(TimeoutError):
        run(send())
    assert not caplog.records
    hang = False
    assert run(send()) is response


async def _no_fetch(session: ClientSession) -> BearerToken:
    raise AssertionError("not called")  # pragma: no cover


@pytest.mark.parametrize("origins", ("https://api.example", URL("https://api.example")))
def test_single_origin_is_refused(origins: str | URL) -> None:
    """A bare string is not taken for an iterable of one-letter origins."""
    with pytest.raises(TypeError, match=r"^origins must be an iterable of origins"):
        BearerAuthMiddleware(_no_fetch, origins=origins)  # type: ignore[arg-type]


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
        BearerAuthMiddleware(_no_fetch, origins=origins)


@pytest.mark.parametrize("leeway", (-1.0, math.inf, math.nan))
def test_invalid_leeway(leeway: float) -> None:
    """The leeway must be usable in arithmetic with a lifetime."""
    with pytest.raises(ValueError, match=r"^leeway must be a finite number >= 0"):
        BearerAuthMiddleware(_no_fetch, origins=["https://api.example"], leeway=leeway)


def test_token_repr_hides_the_value() -> None:
    """Logging a token does not reveal it."""
    token = BearerToken(value="secret", expires_in=60)
    assert repr(token) == "BearerToken(expires_in=60)"


@pytest.mark.parametrize(
    ("kwargs", "error", "message"),
    (
        pytest.param(
            {"value": None},
            TypeError,
            r"^value must be a string, got NoneType$",
            id="missing-value",
        ),
        pytest.param(
            {"value": ""},
            ValueError,
            r"^value must be printable ASCII without spaces, and not empty$",
            id="empty-value",
        ),
        *(
            pytest.param(
                {"value": value},
                ValueError,
                r"^(?!.*secret)value must be printable ASCII without spaces",
                id=name,
            )
            for name, value in (
                ("newline", "secret\n"),
                ("prefix", "Bearer secret"),
                ("control-character", "secret\x7f"),
                ("non-ascii", "secret\xe9"),
            )
        ),
        pytest.param(
            {"value": "secret", "expires_in": "3600"},
            TypeError,
            r"^expires_in must be a number of seconds or None, got str$",
            id="string-lifetime",
        ),
        pytest.param(
            {"value": "secret", "expires_in": math.nan},
            ValueError,
            r"^expires_in must not be NaN$",
            id="nan-lifetime",
        ),
    ),
)
def test_invalid_token(
    kwargs: dict[str, object], error: type[Exception], message: str
) -> None:
    """A token that cannot work is refused, without repeating its value."""
    with pytest.raises(error, match=message):
        BearerToken(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ("a.b-c_d~e+f/g==", "1|abc:def"))
def test_token_characters(value: str) -> None:
    """Punctuation is accepted, including some that RFC 6750 does not list."""
    assert BearerToken(value=value).value == value
