"""Bearer token authentication middleware for aiohttp.

This middleware adds an ``Authorization: Bearer`` header to requests and
fetches a new token when the current one expires or is rejected.

Features:
- One fetch shared by every request that is waiting for a token
- Tokens sent only to an explicit list of origins, redirects included
- Token requests can use the same session without recursion
"""

import asyncio
import math
import time
from collections.abc import Awaitable, Callable, Iterable
from contextvars import ContextVar
from dataclasses import dataclass, field

from aiohttp import (
    BytesPayload,
    ClientHandlerType,
    ClientRequest,
    ClientResponse,
    ClientSession,
    hdrs,
)
from yarl import URL

# The middlewares whose ``fetch_token`` is running in the current context.
# Their own requests must not wait for the token that they are fetching.
_FETCHING: ContextVar[frozenset["BearerAuthMiddleware"]] = ContextVar(
    "_FETCHING", default=frozenset()
)


@dataclass(frozen=True, kw_only=True, slots=True)
class BearerToken:
    """An access token and how long it lasts.

    :param value: The token, without the ``Bearer`` prefix. It is left out of
        the ``repr()``, so that it does not end up in logs.
    :param expires_in: Lifetime in seconds, as in the ``expires_in`` field of
        an :brand:`OAuth` 2.0 token response. ``None`` means that it is unknown: the
        token is then used until a server rejects it.
    """

    value: str = field(repr=False)
    expires_in: float | None = None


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


def _can_resend(request: ClientRequest) -> bool:
    """Whether aiohttp sends this request the same way a second time.

    An async iterable is already consumed by then and would be sent empty.
    Before aiohttp 3.14.4 the same goes for a file. With ``Expect:
    100-continue``, a response that comes instead of ``100 Continue`` leaves
    aiohttp unable to write the body of a second send.
    """
    return (
        # ``b""`` is how aiohttp 3 represents a request without a body.
        isinstance(request.body, (bytes, BytesPayload))
        and request.headers.get(hdrs.EXPECT, "").lower() != "100-continue"
    )


class BearerAuthMiddleware:
    """Client middleware that authenticates requests with a bearer token.

    The token comes from *fetch_token*, which is called when the first request
    needs one, shortly before the current token expires, and after a server
    rejects it with a 401 response. Requests that need a token at the same time
    share one call.

    A request that is rejected is sent once more with a new token, and the
    second response is returned whatever its status. The 401 response is
    returned right away when a second attempt would not help or is not safe:

    - The token was fetched for this very request.
    - The body cannot be sent twice, which is the case for a file or an
      asynchronous generator, or the request uses ``Expect: 100-continue``. The
      next request still gets a new token.

    An exception raised by *fetch_token* reaches every request that is waiting
    for that token, and the next request calls *fetch_token* again. A request
    that is cancelled or times out while waiting does not interrupt the call,
    because losing the answer could also lose a single-use refresh token.

    **Origins**

    The token is sent only to *origins*. Requests to any other origin pass
    through unchanged, including those that follow a redirect. The scheme is
    part of the origin, so list ``wss://`` origins separately.

    For the listed origins the middleware replaces any ``Authorization``
    header. Pass ``middlewares=()`` to send a single request without it.

    **Fetching tokens**

    *fetch_token* receives the session of the request that needs the token.
    Requests that it makes skip this middleware, even to a listed origin, so
    the session can be used as it is. Give those requests a timeout that suits
    the token endpoint, as every waiting request depends on them.
    :mod:`aiohttp` repeats an idempotent request once after a dropped connection.
    When the connection that dropped was the one to the token endpoint, that
    calls *fetch_token* again.

    The middleware may be shared between sessions, and between event loops that
    run one after the other. It is not thread-safe.

    :param fetch_token: An asynchronous callable that takes a
        :class:`aiohttp.ClientSession` and returns a :class:`BearerToken`.
    :param origins: The origins that the token may be sent to, for example
        ``["https://api.example.com"]``.
    :param leeway: How many seconds before its expiry a token is replaced. Keep
        it well below the lifetime of the tokens: one that lasts no longer than
        this is fetched again for each new request.
    :raises TypeError: if ``origins`` is a single string or URL.
    :raises ValueError: if ``origins`` is empty or has an item that is not an
        origin, or if ``leeway`` is negative or not finite.
    """

    def __init__(
        self,
        fetch_token: Callable[[ClientSession], Awaitable[BearerToken]],
        *,
        origins: Iterable[str | URL],
        leeway: float = 30.0,
    ) -> None:
        if isinstance(origins, (str, URL)):
            raise TypeError("origins must be an iterable of origins, not a single one")
        self._origins = frozenset(_parse_origin(origin) for origin in origins)
        if not self._origins:
            raise ValueError("origins must not be empty")
        if not math.isfinite(leeway) or leeway < 0:
            raise ValueError(f"leeway must be a finite number >= 0, got {leeway!r}")
        self._fetch_token = fetch_token
        self._leeway = leeway
        self._token: BearerToken | None = None
        # When to replace the token, on the clock of time.monotonic().
        self._replace_at = math.inf
        self._fetch_task: asyncio.Task[BearerToken] | None = None

    def _current_token(self) -> BearerToken | None:
        """Return the stored token unless it is about to expire."""
        return self._token if time.monotonic() < self._replace_at else None

    async def _fetch(self, session: ClientSession) -> BearerToken:
        """Fetch and store a token. Runs in a task, so in its own context."""
        _FETCHING.set(_FETCHING.get() | {self})
        # The lifetime starts somewhere between the request and its response.
        # Counting from the request can only replace the token too early.
        started = time.monotonic()
        token = await self._fetch_token(session)
        self._replace_at = (
            math.inf
            if token.expires_in is None
            else started + token.expires_in - self._leeway
        )
        self._token = token
        return token

    async def _wait_for_token(self, session: ClientSession) -> BearerToken:
        """Join the fetch in progress, or start one."""
        task = self._fetch_task
        if task is None or task.done():
            task = self._fetch_task = asyncio.create_task(self._fetch(session))
        # Unlike awaiting the task, wait() leaves it running on cancellation.
        await asyncio.wait({task})
        return task.result()

    async def __call__(
        self,
        request: ClientRequest,
        handler: ClientHandlerType,
    ) -> ClientResponse:
        """Send the request with a token, replacing a rejected one once."""
        if str(request.url.origin()) not in self._origins or self in _FETCHING.get():
            return await handler(request)

        token = self._current_token()
        is_new = token is None
        if token is None:
            token = await self._wait_for_token(request.session)
        request.headers[hdrs.AUTHORIZATION] = f"Bearer {token.value}"
        response = await handler(request)
        if response.status != 401 or is_new:
            return response

        # Another request may have replaced the token in the meantime. Compare
        # the objects, as an endpoint can return an equal token again.
        if self._token is token:
            self._token = None
        if not _can_resend(request):
            return response

        # Free the connection first: the fetch may need it.
        response.release()
        token = self._current_token()
        if token is None:
            token = await self._wait_for_token(request.session)
        request.headers[hdrs.AUTHORIZATION] = f"Bearer {token.value}"
        return await handler(request)
