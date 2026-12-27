"""Basic authentication middleware for aiohttp.

This middleware adds an ``Authorization: Basic`` header to the requests for an
explicit list of origins, redirects included.
"""

import base64
from collections.abc import Iterable

from aiohttp import ClientHandlerType, ClientRequest, ClientResponse, hdrs
from yarl import URL

from ._origins import parse_origins


class BasicAuthMiddleware:
    """Client middleware that authenticates requests with a login and password.

    The credentials are sent with every request to *origins*, without waiting
    for a 401 response. They are encoded as :rfc:`7617` describes, in UTF-8,
    but not encrypted, so use ``https://`` origins outside of a trusted network.

    Requests to any other origin pass through unchanged, including those that
    follow a redirect. The scheme is part of the origin, so list ``wss://``
    origins separately.

    For the listed origins the middleware replaces any ``Authorization``
    header. To send a single request without it, pass the other middlewares of
    the session as the ``middlewares`` argument, or ``()`` if there are none.

    To use different credentials for different origins, add one middleware for
    each to the session.

    :param login: The user name.
    :param password: The password, which may be empty.
    :param origins: The origins that the credentials may be sent to, for example
        ``["https://api.example.com"]``.
    :raises TypeError: if ``login`` or ``password`` is not a string, for example
        ``None`` from an environment variable that is not set, or if ``origins``
        is a single string or URL.
    :raises ValueError: if ``login`` has a colon, or if ``origins`` is empty or
        has an item that is not an origin.
    """

    def __init__(
        self,
        login: str,
        password: str,
        *,
        origins: Iterable[str | URL],
    ) -> None:
        # The messages leave the values out, as an exception may be logged.
        for name, value in (("login", login), ("password", password)):
            if not isinstance(value, str):
                raise TypeError(f"{name} must be a string, got {type(value).__name__}")
        if ":" in login:
            raise ValueError("login must not have a colon")
        self._origins = parse_origins(origins)
        credentials = base64.b64encode(f"{login}:{password}".encode())
        self._header = f"Basic {credentials.decode()}"

    async def __call__(
        self,
        request: ClientRequest,
        handler: ClientHandlerType,
    ) -> ClientResponse:
        """Send the request, with the credentials if its origin is listed."""
        if str(request.url.origin()) in self._origins:
            request.headers[hdrs.AUTHORIZATION] = self._header
        return await handler(request)
