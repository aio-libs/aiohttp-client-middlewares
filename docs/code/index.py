"""Quickstart examples included into the index page."""

import hashlib
import hmac
import time

from aiohttp import ClientRequest, ClientSession

from aiohttp_client_middlewares import (
    BasicAuthMiddleware,
    BearerAuthMiddleware,
    BearerToken,
    DigestAuthMiddleware,
    RateLimitMiddleware,
    RequestSigningMiddleware,
    TokenBucket,
)


async def digest_auth_example() -> None:
    digest_auth = DigestAuthMiddleware(login="user", password="secret")
    async with ClientSession(middlewares=(digest_auth,)) as session:
        url = "https://httpbin.org/digest-auth/auth/user/secret"
        async with session.get(url) as resp:
            resp.raise_for_status()
            print(await resp.json())


async def basic_auth_example() -> None:
    basic_auth = BasicAuthMiddleware(
        "user", "secret", origins=["https://api.example.com"]
    )
    async with ClientSession(middlewares=(basic_auth,)) as session:
        async with session.get("https://api.example.com/items") as resp:
            resp.raise_for_status()
            print(await resp.json())


async def bearer_auth_example() -> None:
    refresh_token = "secret"

    async def fetch_token(session: ClientSession) -> BearerToken:
        nonlocal refresh_token
        async with session.post(
            "https://auth.example.com/token",
            data={"grant_type": "refresh_token", "refresh_token": refresh_token},
            raise_for_status=True,
        ) as resp:
            data = await resp.json()
        # Some servers replace the refresh token each time.
        refresh_token = data.get("refresh_token", refresh_token)
        return BearerToken(
            value=data["access_token"], expires_in=data.get("expires_in")
        )

    bearer_auth = BearerAuthMiddleware(fetch_token, origins=["https://api.example.com"])
    async with ClientSession(middlewares=(bearer_auth,)) as session:
        async with session.get("https://api.example.com/items") as resp:
            resp.raise_for_status()
            print(await resp.json())


async def request_signing_example() -> None:
    def sign(request: ClientRequest, body: bytes) -> None:
        timestamp = str(int(time.time()))
        message = f"{timestamp}{request.method}{request.url.raw_path_qs}".encode()
        signature = hmac.new(b"secret", message + body, hashlib.sha256)
        request.headers["X-Timestamp"] = timestamp
        request.headers["X-Signature"] = signature.hexdigest()

    signing = RequestSigningMiddleware(sign, origins=["https://api.example.com"])
    async with ClientSession(middlewares=(signing,)) as session:
        async with session.post("https://api.example.com/items", json={"a": 1}) as resp:
            resp.raise_for_status()
            print(await resp.json())


async def rate_limit_example() -> None:
    # At most 5 requests per second, allowing bursts of up to 2.
    rate_limit = RateLimitMiddleware(TokenBucket(rate=5.0, burst=2))
    async with ClientSession(middlewares=(rate_limit,)) as session:
        async with session.get("http://example.com") as resp:
            resp.raise_for_status()
            print(await resp.text())
