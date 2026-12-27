"""Usage examples for the API reference."""

import hashlib
import hmac
import time

from aiohttp import ClientRequest, ClientSession

from aiohttp_client_middlewares import (
    RateLimitMiddleware,
    RequestSigningMiddleware,
    TokenBucket,
)


async def request_signing_usage() -> None:
    def sign(request: ClientRequest, body: bytes) -> None:
        url = request.url.extend_query(timestamp=int(time.time() * 1000))
        message = url.raw_query_string.encode() + body
        signature = hmac.new(b"secret", message, hashlib.sha256).hexdigest()
        request.url = url.extend_query(signature=signature)

    signing = RequestSigningMiddleware(sign, origins=["https://api.example.com"])
    async with ClientSession(middlewares=(signing,)) as session:
        async with session.get(
            "https://api.example.com/orders", params={"symbol": "BTCUSDT"}
        ) as resp:
            assert resp.status == 200


async def rate_limit_usage() -> None:
    # At most 5 requests/second, bursting up to 2.
    rate_limit = RateLimitMiddleware(TokenBucket(rate=5.0, burst=2))
    async with ClientSession(middlewares=(rate_limit,)) as session:
        async with session.get("http://example.com") as resp:
            assert resp.status == 200
