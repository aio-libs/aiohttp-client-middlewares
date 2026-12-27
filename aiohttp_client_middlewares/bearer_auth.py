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
import re
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from types import MappingProxyType

from aiohttp import (
    BytesPayload,
    ClientConnectionError,
    ClientHandlerType,
    ClientRequest,
    ClientResponse,
    ClientSession,
    hdrs,
)
from yarl import URL

# The fetches that the current context is part of. Their own requests must not
# wait for the token that they are fetching.
_FETCHES: ContextVar[Mapping["BearerAuthMiddleware", asyncio.Task[object] | None]] = (
    ContextVar("_FETCHES", default=MappingProxyType({}))
)

# Wider than the grammar of RFC 6750, as some servers issue tokens with other
# punctuation, such as "|".
_TOKEN_PATTERN = re.compile(r"[!-~]+")


@dataclass(frozen=True, kw_only=True, slots=True)
class BearerToken:
    """An access token and how long it lasts.

    :param value: The token, without the ``Bearer`` prefix. It is left out of
        the ``repr()``, so that it does not end up in logs.
    :param expires_in: Lifetime in seconds, as in the ``expires_in`` field of
        an :brand:`OAuth` 2.0 token response. ``None`` means that it is unknown: the
        token is then used until a server rejects it.
    :raises TypeError: if ``value`` is not a string or ``expires_in`` is not a
        number, for example a number that the token response holds as a string.
    :raises ValueError: if ``value`` is empty or has anything but printable
        ASCII characters without spaces, or if ``expires_in`` is ``nan``.
    """

    value: str = field(repr=False)
    expires_in: float | None = None

    def __post_init__(self) -> None:
        """Refuse what an unchecked token response or file may contain."""
        # The messages leave the value out, as an exception may be logged.
        if not isinstance(self.value, str):
            raise TypeError(f"value must be a string, got {type(self.value).__name__}")
        if not _TOKEN_PATTERN.fullmatch(self.value):
            raise ValueError(
                "value must be printable ASCII without spaces, and not empty"
            )
        if self.expires_in is None:
            return
        if not isinstance(self.expires_in, (int, float)):
            raise TypeError(
                "expires_in must be a number of seconds or None, "
                f"got {type(self.expires_in).__name__}"
            )
        if math.isnan(self.expires_in):
            raise ValueError("expires_in must not be NaN")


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

    An async iterable is already consumed by then and would be sent empty. A
    file cannot be sent again with every supported version of aiohttp. With
    ``Expect: 100-continue``, a response that comes instead of ``100 Continue``
    leaves aiohttp unable to write the body of a second send.
    """
    return (
        # ``b""`` is how aiohttp 3 represents a request without a body.
        isinstance(request.body, (bytes, BytesPayload))
        and request.headers.get(hdrs.EXPECT, "").lower() != "100-continue"
    )


@dataclass(frozen=True, eq=False, repr=False, slots=True)
class _StoredToken:
    """The result of one fetch.

    Compared by identity, as ``fetch_token`` can return an equal token again.
    """

    header: str
    # On the clock of time.monotonic().
    expires_at: float


def _drop_exception(task: asyncio.Task[_StoredToken]) -> None:
    """Mark the exception of a fetch as seen, as nobody may be waiting for it."""
    if not task.cancelled():
        task.exception()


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
    - The body cannot be sent twice, which is the case for a file, an
      asynchronous generator or a multipart form, or the request uses
      ``Expect: 100-continue``.

    A rejected token is not used again, so the next request gets a new one.

    When *fetch_token* raises an exception, the next request calls it again.
    The requests that are waiting use the current token if it has not expired
    or been rejected yet, and the exception is dropped. Otherwise it reaches
    each of them, if there are any left. If the call was cancelled, they get a
    :exc:`aiohttp.ClientConnectionError`. A request that is cancelled or times
    out while waiting does not interrupt the call, because losing the answer
    could also lose a single-use refresh token.

    **Origins**

    The token is sent only to *origins*. Requests to any other origin pass
    through unchanged, including those that follow a redirect. The scheme is
    part of the origin, so list ``wss://`` origins separately.

    For the listed origins the middleware replaces any ``Authorization``
    header. To send a single request without it, pass the other middlewares of
    the session as the ``middlewares`` argument, or ``()`` if there are none.

    **Fetching tokens**

    *fetch_token* receives the session of the request that needs the token. It
    must return a newly issued token and not one that it has cached, as
    ``expires_in`` counts from the start of the call.

    Until it returns, the requests that it makes skip this middleware, even to a
    listed origin, so the session can be used as it is. Give them a timeout, as
    every waiting request depends on them. If a renewal fails, the current token
    is used until it expires, so a timeout well below *leeway* usually leaves time
    for that.

    With several of these middlewares on a session, those requests still go
    through the others. List the origin of a token endpoint in another middleware
    only if that endpoint needs the token of the other one. Otherwise the two may
    wait for each other until a request times out, and client credentials in the
    ``Authorization`` header are replaced.

    :mod:`aiohttp` repeats an idempotent request once after a dropped connection.
    When the connection that dropped was the one to the token endpoint, that
    calls *fetch_token* again.

    The middleware may be shared between sessions, and between event loops that
    run one after the other. It is not thread-safe. Closing a session interrupts
    a token request that uses it, even if requests of other sessions are waiting
    for the token. When some of the sessions are short-lived, let *fetch_token*
    use a session of its own that outlives them.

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
        self._token: _StoredToken | None = None
        # The latest call of fetch_token, running or not.
        self._fetch: asyncio.Task[_StoredToken] | None = None

    def _current_token(self) -> _StoredToken | None:
        """Return the stored token unless it is about to expire."""
        token = self._token
        if token is None or time.monotonic() >= token.expires_at - self._leeway:
            return None
        return token

    def _discard(self, token: _StoredToken) -> None:
        """Forget a rejected token unless it has been replaced already."""
        if self._token is token:
            self._token = None

    async def _run_fetch(self, session: ClientSession) -> _StoredToken:
        """Fetch and store a token, or fall back to one that is still valid.

        Runs in a task, so in its own context.
        """
        # Not self._fetch, which is not set yet if the task starts eagerly.
        _FETCHES.set({**_FETCHES.get(), self: asyncio.current_task()})
        # The lifetime starts somewhere between the request and its response.
        # Counting from the request can only replace the token too early.
        started = time.monotonic()
        try:
            token = await self._fetch_token(session)
        # aiohttp cancels a request that waits for a connection when its session
        # is closed. The token may still be good for the other sessions.
        except (Exception, asyncio.CancelledError):
            # The leeway is there so that a renewal can fail and be repeated. A
            # token that was rejected in the meantime is no longer stored.
            if self._token is not None and time.monotonic() < self._token.expires_at:
                return self._token
            raise
        self._token = _StoredToken(
            header=f"Bearer {token.value}",
            expires_at=(
                math.inf if token.expires_in is None else started + token.expires_in
            ),
        )
        return self._token

    async def _wait_for_token(self, session: ClientSession) -> _StoredToken:
        """Join the fetch in progress, or start one."""
        fetch = self._fetch
        if (
            fetch is None
            or fetch.done()
            # A loop that is closed without cancelling its tasks leaves them pending.
            or fetch.get_loop() is not asyncio.get_running_loop()
        ):
            fetch = self._fetch = asyncio.create_task(self._run_fetch(session))
            fetch.add_done_callback(_drop_exception)
        # Unlike awaiting the task, wait() leaves it running on cancellation.
        await asyncio.wait({fetch})
        if fetch.cancelled():
            # A CancelledError would look as if this request had been cancelled.
            raise ClientConnectionError("The token request was cancelled")
        token = fetch.result()
        if session.closed:
            # aiohttp only checks this before it calls the middlewares.
            raise ClientConnectionError("Session is closed")
        return token

    async def __call__(
        self,
        request: ClientRequest,
        handler: ClientHandlerType,
    ) -> ClientResponse:
        """Send the request with a token, replacing a rejected one once."""
        fetch = _FETCHES.get().get(self)
        is_token_request = fetch is not None and not fetch.done()
        if is_token_request or str(request.url.origin()) not in self._origins:
            return await handler(request)

        stored = self._token
        token = self._current_token()
        if token is None:
            token = await self._wait_for_token(request.session)
        request.headers[hdrs.AUTHORIZATION] = token.header
        response = await handler(request)
        if response.status != 401:
            return response

        self._discard(token)
        # Replacing a token that was fetched for this request would not help.
        if token is not stored or not _can_resend(request):
            return response

        # Free the connection first: the fetch may need it.
        response.release()
        # Another request may have replaced the token in the meantime.
        token = self._current_token()
        if token is None:
            token = await self._wait_for_token(request.session)
        request.headers[hdrs.AUTHORIZATION] = token.header
        response = await handler(request)
        if response.status == 401:
            self._discard(token)
        return response
