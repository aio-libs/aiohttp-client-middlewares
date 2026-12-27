"""Request signing middleware for aiohttp.

This middleware lets a function sign every attempt to send a request, for an
explicit list of origins.
"""

import io
from collections.abc import Callable, Iterable

from aiohttp import (
    BytesPayload,
    ClientHandlerType,
    ClientRequest,
    ClientResponse,
    Payload,
    hdrs,
)
from yarl import URL

from ._origins import Origins


class _BodyCollector:
    """The part of a stream writer that a payload needs to write itself."""

    def __init__(self) -> None:
        self.body = bytearray()

    async def write(self, chunk: bytes | bytearray | memoryview) -> None:
        """Keep the chunk instead of sending it."""
        self.body += chunk


async def _read_body(request: ClientRequest) -> bytes:
    """Return the body as it will be sent, before any compression."""
    payload = request.body
    if not isinstance(payload, Payload):
        # ``b""`` is how aiohttp 3 represents a request without a body.
        return payload
    if not isinstance(payload, BytesPayload) and not hasattr(request, "update_body"):
        raise NotImplementedError(
            "signing a body that is not in memory needs aiohttp 3.12.1 or later"
        )
    # Not as_bytes(), which leaves out the encodings of the parts of a multipart
    # body.
    collector = _BodyCollector()
    await payload.write(collector)  # type: ignore[arg-type]
    # aiohttp sends no more than this, whatever the size of the body.
    length = request.headers.get(hdrs.CONTENT_LENGTH)
    limit = None if length is None else int(length)
    # The view saves a second copy of the body.
    body = bytes(memoryview(collector.body)[:limit])
    if not isinstance(payload, BytesPayload):
        # A pipe or a generator can only be read once. BytesIO is sent in chunks,
        # and unlike bytes it does not cause a warning when it is large.
        await request.update_body(io.BytesIO(body))
    return body


class RequestSigningMiddleware:
    """Client middleware that signs requests with a function.

    What to sign, how, and where to put the signature differs for each API, so
    that part is up to *sign*. It gets the request and its body, and either sets
    headers on ``request.headers`` or replaces ``request.url``.

    Every attempt is signed again. The headers and the URL are restored when an
    attempt ends, so a middleware that sends the request once more does not send
    an old timestamp or two signatures.

    Requests to any origin that is not in *origins* are not signed, including
    those that follow a redirect. The scheme is part of the origin, so list
    ``wss://`` origins separately.

    List this middleware last. One after it that sends the request again would
    repeat the signature. Others could change what was signed, or delay a request
    that already has its timestamp, as :class:`RateLimitMiddleware` does. The
    time that a request waits for a free connection also comes after the signing.

    The whole body is read into memory, even if it comes from a file or an
    asynchronous generator, and *sign* gets the bytes that are sent. With the
    ``compress`` argument of a request, it gets them as they were before the
    compression. With :mod:`aiohttp` 3.12.0, only a body that is already in
    memory can be signed, and any other raises a :exc:`NotImplementedError`.

    :mod:`aiohttp` adds a few headers when it sends the request, for example the
    ``Content-Type`` of a ``POST`` request without a body. *sign* does not see
    them, so set those that are part of the signature.

    :param sign: A function that takes the :class:`~aiohttp.ClientRequest` and
        the body as :class:`bytes`, which are empty if there is no body. It must
        be a regular function, not an ``async`` one, and return ``None``:
        anything else raises a :exc:`TypeError`. It must not change the origin of
        the URL, which raises a :exc:`ValueError`. The request is not sent if
        there is an exception.
    :param origins: The origins to sign requests for, for example
        ``["https://api.example.com"]``.
    :raises TypeError: if ``origins`` is a single string or URL.
    :raises ValueError: if ``origins`` is empty or has an item that is not an
        origin.
    """

    def __init__(
        self,
        sign: Callable[[ClientRequest, bytes], None],
        *,
        origins: Iterable[str | URL],
    ) -> None:
        # The result is typed as an object to be able to check it.
        self._sign: Callable[[ClientRequest, bytes], object] = sign
        self._origins = Origins(origins)

    async def __call__(
        self,
        request: ClientRequest,
        handler: ClientHandlerType,
    ) -> ClientResponse:
        """Send the request, signed if its origin is listed."""
        if request.url not in self._origins:
            return await handler(request)

        body = await _read_body(request)
        url, headers = request.url, request.headers
        request.headers = headers.copy()
        try:
            result = self._sign(request, body)
            if result is not None:
                # A coroutine or new headers: the request would not be signed.
                raise TypeError(
                    "sign must change the request and return None, "
                    f"got {type(result).__name__}"
                )
            if str(request.url.origin()) != str(url.origin()):
                raise ValueError("sign must not change the origin of the URL")
            return await handler(request)
        finally:
            request.url, request.headers = url, headers
