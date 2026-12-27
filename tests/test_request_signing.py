"""Tests for the request signing middleware."""

import hashlib
import hmac
import io
import os
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from typing import IO

import pytest
from aiohttp import (
    ClientConnectionError,
    ClientHandlerType,
    ClientRequest,
    ClientResponse,
    ClientResponseError,
    ClientSession,
    FormData,
    MultipartWriter,
    web,
)
from pytest_aiohttp import AiohttpServer
from yarl import URL

from aiohttp_client_middlewares import RequestSigningMiddleware

_Sign = Callable[[ClientRequest, bytes], None]

_needs_update_body = pytest.mark.skipif(
    not hasattr(ClientRequest, "update_body"),
    reason="aiohttp 3.12.0 cannot replace the body of a request",
)


def _digest(message: bytes) -> str:
    return hmac.new(b"secret", message, hashlib.sha256).hexdigest()


def _sign_in_header(request: ClientRequest, body: bytes) -> None:
    message = f"{request.method}{request.url.raw_path_qs}".encode() + body
    # Not an assignment, which would hide a signature that is already there.
    request.headers.add("X-Signature", _digest(message))


def _sign_in_url(request: ClientRequest, body: bytes) -> None:
    signature = _digest(request.url.raw_query_string.encode() + body)
    request.url = request.url.extend_query(signature=signature)


async def _retry(request: ClientRequest, handler: ClientHandlerType) -> ClientResponse:
    """Send the request again until the server is available."""
    while (resp := await handler(request)).status == 503:
        pass
    return resp


class _Api:
    """A server that checks the signature of what it receives, byte by byte."""

    def __init__(self) -> None:
        # What each request had: "header", "url", "none", "repeated" or "wrong".
        self.seen: list[str] = []
        self.bodies: list[bytes] = []
        self.failures = 0
        self.redirect_to = ""
        self.app = web.Application(client_max_size=0)
        self.app.router.add_route("*", "/items", self.items)
        self.app.router.add_get("/redirect", self.redirect)
        self.app.router.add_get("/ws", self.websocket)

    async def _check(self, request: web.Request) -> None:
        body = await request.read()
        self.bodies.append(body)
        query = request.raw_path.partition("?")[2]
        signed, in_url, signature = query.rpartition("signature=")
        headers = request.headers.getall("X-Signature", [])
        expected = _digest(f"{request.method}{request.raw_path}".encode() + body)
        if not headers and not in_url:
            self.seen.append("none")
        elif headers == [expected]:
            self.seen.append("header")
        elif "signature=" in signed:
            self.seen.append("repeated")
        elif signature == _digest(signed.removesuffix("&").encode() + body):
            self.seen.append("url")
        else:
            self.seen.append("wrong")

    async def items(self, request: web.Request) -> web.Response:
        await self._check(request)
        if self.failures:
            self.failures -= 1
            return web.Response(status=503)
        return web.Response()

    async def redirect(self, request: web.Request) -> web.Response:
        await self._check(request)
        raise web.HTTPFound(self.redirect_to)

    async def websocket(self, request: web.Request) -> web.WebSocketResponse:
        await self._check(request)
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.close()
        return ws


@pytest.fixture
def api() -> _Api:
    """A server that expects signed requests."""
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


_both_places = pytest.mark.parametrize(
    ("sign", "place"),
    (
        pytest.param(_sign_in_header, "header", id="header"),
        pytest.param(_sign_in_url, "url", id="url"),
    ),
)


@_both_places
@pytest.mark.parametrize(
    "query",
    (
        pytest.param("", id="no-query"),
        pytest.param("symbol=BTC/USDT&limit=10", id="slash"),
        pytest.param("name=a%20(b)%20%C3%A9%2Bc", id="encoded"),
        pytest.param("f=%28x%29&g=a%2Fb", id="needlessly-encoded"),
    ),
)
async def test_url_is_signed_as_it_is_sent(
    api: _Api, base: URL, sign: _Sign, place: str, query: str
) -> None:
    """The signature covers the encoding that the server gets."""
    signing = RequestSigningMiddleware(sign, origins=[base])
    url = URL(f"{base}/items?{query}", encoded=True)
    async with ClientSession(middlewares=(signing,)) as session:
        async with session.get(url) as resp:
            assert resp.status == 200

    assert api.seen == [place]


async def _generate() -> AsyncIterator[bytes]:
    yield b"first "
    yield b"second"


async def _generate_much() -> AsyncIterator[bytes]:
    yield b"a" * 2**21


def _form() -> FormData:
    form = FormData()
    form.add_field("file", io.BytesIO(b"content"), filename="name.txt")
    return form


def _encoded_parts() -> MultipartWriter:
    parts = MultipartWriter("mixed")
    parts.append(b"part", {"Content-Transfer-Encoding": "base64"})
    return parts


@_both_places
@pytest.mark.parametrize(
    ("make_body", "expected"),
    (
        pytest.param(lambda: {"data": b"raw"}, b"raw", id="bytes"),
        pytest.param(lambda: {"json": {"a": 1}}, b'{"a": 1}', id="json"),
        pytest.param(lambda: {"data": {"a": "b c"}}, b"a=b+c", id="form"),
        pytest.param(
            lambda: {"data": io.BytesIO(b"file")},
            b"file",
            id="file",
            marks=_needs_update_body,
        ),
        pytest.param(
            lambda: {"data": _generate()},
            b"first second",
            id="generator",
            marks=_needs_update_body,
        ),
        # aiohttp warns when more than 1 MiB is sent as bytes.
        pytest.param(
            lambda: {"data": _generate_much()},
            b"a" * 2**21,
            id="large",
            marks=_needs_update_body,
        ),
        pytest.param(
            lambda: {"data": _form()},
            b"content",
            id="multipart",
            marks=_needs_update_body,
        ),
        pytest.param(
            lambda: {"data": _encoded_parts()},
            b"cGFydA==",
            id="base64",
            marks=_needs_update_body,
        ),
        # The server gets it decompressed.
        pytest.param(
            lambda: {"data": b"raw", "compress": "deflate"}, b"raw", id="compress"
        ),
    ),
)
async def test_body_is_signed_and_sent(
    api: _Api,
    base: URL,
    sign: _Sign,
    place: str,
    make_body: Callable[[], Mapping[str, object]],
    expected: bytes,
) -> None:
    """Reading the body for the signature leaves it there to send."""
    signing = RequestSigningMiddleware(sign, origins=[base])
    async with ClientSession(middlewares=(signing,)) as session:
        async with session.request(
            "POST", base / "items", **make_body()  # type: ignore[arg-type]
        ) as resp:
            assert resp.status == 200

    assert api.seen == [place]
    assert expected in api.bodies[0]


@pytest.mark.parametrize(
    "make_body",
    (
        pytest.param(lambda: b"0123456789", id="bytes"),
        pytest.param(
            lambda: io.BytesIO(b"0123456789"), id="file", marks=_needs_update_body
        ),
    ),
)
async def test_content_length_limits_the_body(
    api: _Api, base: URL, make_body: Callable[[], object]
) -> None:
    """The middleware does not send, or sign, more than the caller asked for."""
    signing = RequestSigningMiddleware(_sign_in_header, origins=[base])
    async with ClientSession(middlewares=(signing,)) as session:
        async with session.post(
            base / "items", data=make_body(), headers={"Content-Length": "5"}
        ) as resp:
            assert resp.status == 200

    assert api.seen == ["header"]
    assert api.bodies == [b"01234"]


async def test_response_url_has_no_signature(api: _Api, base: URL) -> None:
    """Code that logs the URL or an exception does not log the signature."""
    api.failures = 1
    signing = RequestSigningMiddleware(_sign_in_url, origins=[base])
    async with ClientSession(middlewares=(signing,)) as session:
        async with session.get(base / "items") as resp:
            assert resp.url == base / "items"
            assert "signature" in resp.request_info.url.query
            with pytest.raises(ClientResponseError) as error:
                resp.raise_for_status()

    assert "signature" not in str(error.value)
    assert api.seen == ["url"]


@_both_places
@pytest.mark.parametrize(
    "make_body",
    (
        pytest.param(lambda: b"raw", id="bytes"),
        pytest.param(lambda: io.BytesIO(b"file"), id="file", marks=_needs_update_body),
        pytest.param(_generate, id="generator", marks=_needs_update_body),
        pytest.param(_form, id="multipart", marks=_needs_update_body),
    ),
)
async def test_retry_is_signed_again(
    api: _Api, base: URL, sign: _Sign, place: str, make_body: Callable[[], object]
) -> None:
    """Every attempt has one signature, over the request without the old one."""
    api.failures = 2
    signing = RequestSigningMiddleware(sign, origins=[base])
    async with ClientSession(middlewares=(_retry, signing)) as session:
        async with session.post(
            base / "items", params={"a": "b"}, data=make_body()
        ) as resp:
            assert resp.status == 200

    assert api.seen == [place] * 3
    assert api.bodies[0]
    assert api.bodies == [api.bodies[0]] * 3


@pytest.fixture
def pipe() -> Iterator[IO[bytes]]:
    """A file that can only be read once."""
    reader, writer = os.pipe()
    os.write(writer, b"piped")
    os.close(writer)
    with os.fdopen(reader, "rb") as file:
        yield file


@_needs_update_body
@pytest.mark.parametrize("in_form", (False, True), ids=("alone", "in-form"))
async def test_pipe_is_sent_with_every_attempt(
    api: _Api, base: URL, pipe: IO[bytes], in_form: bool
) -> None:
    """Reading a pipe for the signature does not leave the request empty."""
    api.failures = 1
    data: object = pipe
    if in_form:
        data = FormData()
        data.add_field("file", pipe, filename="name.txt")
    signing = RequestSigningMiddleware(_sign_in_header, origins=[base])
    async with ClientSession(middlewares=(_retry, signing)) as session:
        async with session.post(base / "items", data=data) as resp:
            assert resp.status == 200

    assert api.seen == ["header", "header"]
    assert [b"piped" in body for body in api.bodies] == [True, True]


def _sign_and_fail(request: ClientRequest, body: bytes) -> None:
    _sign_in_header(request, body)
    _sign_in_url(request, body)
    raise ClientConnectionError("lost")


@pytest.mark.parametrize(
    "sign",
    (_sign_in_header, _sign_in_url, _sign_and_fail),
    ids=("header", "url", "sign-fails"),
)
async def test_request_is_restored_after_an_error(base: URL, sign: _Sign) -> None:
    """A retry after a lost connection starts from the original request, too."""
    states: list[tuple[URL, dict[str, str]]] = []

    async def record(
        request: ClientRequest, handler: ClientHandlerType
    ) -> ClientResponse:
        states.append((request.url, dict(request.headers)))
        try:
            return await handler(request)
        finally:
            states.append((request.url, dict(request.headers)))

    async def disconnect(
        request: ClientRequest, handler: ClientHandlerType
    ) -> ClientResponse:
        raise ClientConnectionError("lost")

    signing = RequestSigningMiddleware(sign, origins=[base])
    middlewares = (record, signing, disconnect)
    async with ClientSession(middlewares=middlewares) as session:
        with pytest.raises(ClientConnectionError, match=r"^lost$"):
            await session.get(base / "items", params={"a": "b"})

    before, after = states
    assert after == before


async def test_other_origin_gets_no_signature(
    base: URL, other_api: _Api, other_base: URL
) -> None:
    """A session can also be used for servers that must not get one."""
    signing = RequestSigningMiddleware(_sign_in_header, origins=[base])
    async with ClientSession(middlewares=(signing,)) as session:
        async with session.post(other_base / "items", data=b"raw") as resp:
            assert resp.status == 200

    assert other_api.seen == ["none"]


@_both_places
async def test_redirect_to_another_origin_gets_no_signature(
    api: _Api, base: URL, other_api: _Api, other_base: URL, sign: _Sign, place: str
) -> None:
    """The other server does not get anything that the first one accepts."""
    api.redirect_to = str(other_base / "items")
    signing = RequestSigningMiddleware(sign, origins=[base])
    async with ClientSession(middlewares=(signing,)) as session:
        async with session.get(base / "redirect") as resp:
            assert resp.status == 200

    assert api.seen == [place]
    assert other_api.seen == ["none"]


@_both_places
async def test_redirect_to_the_same_origin_is_signed_again(
    api: _Api, base: URL, sign: _Sign, place: str
) -> None:
    """The signature covers the URL of the redirect."""
    api.redirect_to = "/items?a=b"
    signing = RequestSigningMiddleware(sign, origins=[base])
    async with ClientSession(middlewares=(signing,)) as session:
        async with session.get(base / "redirect") as resp:
            assert resp.status == 200

    assert api.seen == [place, place]


@pytest.mark.parametrize(
    ("scheme", "seen"), (("ws", "header"), ("http", "none")), ids=("ws", "http")
)
async def test_websocket_origins_are_listed_separately(
    api: _Api, base: URL, scheme: str, seen: str
) -> None:
    """The handshake of a WebSocket is signed for a ``ws://`` origin only."""
    origins = [base.with_scheme(scheme)]
    signing = RequestSigningMiddleware(_sign_in_header, origins=origins)
    async with ClientSession(middlewares=(signing,)) as session:
        async with session.ws_connect(base.with_scheme("ws") / "ws"):
            pass

    assert api.seen == [seen]


async def test_sign_must_not_change_the_origin(
    api: _Api, base: URL, other_api: _Api, other_base: URL
) -> None:
    """The headers of the request were meant for the first server."""

    def sign(request: ClientRequest, body: bytes) -> None:
        request.url = other_base / "items"

    signing = RequestSigningMiddleware(sign, origins=[base, other_base])
    async with ClientSession(middlewares=(signing,)) as session:
        with pytest.raises(ValueError, match=r"^sign must not change the origin"):
            await session.get(base / "items")

    assert not api.seen
    assert not other_api.seen


async def test_exception_of_sign_reaches_the_caller(api: _Api, base: URL) -> None:
    """A request that cannot be signed is not sent."""

    def sign(request: ClientRequest, body: bytes) -> None:
        raise LookupError("no key")

    signing = RequestSigningMiddleware(sign, origins=[base])
    async with ClientSession(middlewares=(signing,)) as session:
        with pytest.raises(LookupError, match=r"^no key$"):
            await session.get(base / "items")

    assert not api.seen


async def _coroutine_sign(request: ClientRequest, body: bytes) -> None:
    raise AssertionError("never awaited")  # pragma: no cover


@pytest.mark.filterwarnings("ignore:coroutine '_coroutine_sign' was never awaited")
@pytest.mark.parametrize(
    ("sign", "name"),
    (
        pytest.param(lambda request, body: {"X-Signature": ""}, "dict", id="headers"),
        pytest.param(lambda request, body: {}, "dict", id="no-headers"),
        pytest.param(_coroutine_sign, "coroutine", id="coroutine"),
    ),
)
async def test_result_of_sign_is_refused(
    api: _Api, base: URL, sign: _Sign, name: str
) -> None:
    """A function that does not sign the request does not go unnoticed."""
    signing = RequestSigningMiddleware(sign, origins=[base])
    message = rf"^sign must change the request and return None, got {name}$"
    async with ClientSession(middlewares=(signing,)) as session:
        with pytest.raises(TypeError, match=message):
            await session.get(base / "items")

    assert not api.seen


async def test_body_that_is_not_in_memory_needs_a_newer_aiohttp(
    api: _Api, base: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With aiohttp 3.12.0, the body cannot be replaced after reading it."""
    monkeypatch.delattr(ClientRequest, "update_body", raising=False)
    signing = RequestSigningMiddleware(_sign_in_header, origins=[base])
    async with ClientSession(middlewares=(signing,)) as session:
        async with session.post(base / "items", data=b"raw") as resp:
            assert resp.status == 200
        with pytest.raises(NotImplementedError, match=r"needs aiohttp 3\.12\.1"):
            await session.post(base / "items", data=io.BytesIO(b"file"))

    assert api.seen == ["header"]


def test_single_origin_is_refused() -> None:
    """The origins are checked in the same way as for a bearer token."""
    with pytest.raises(TypeError, match=r"^origins must be an iterable of origins"):
        RequestSigningMiddleware(_sign_in_header, origins="https://api.example")
