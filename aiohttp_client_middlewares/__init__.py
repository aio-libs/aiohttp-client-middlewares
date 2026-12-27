"""Client middlewares for :mod:`aiohttp`.

This package is the canonical home for reusable aiohttp *client* middlewares,
starting with HTTP Digest, basic and bearer token authentication, request signing
and client-side rate limiting.
"""

from .basic_auth import BasicAuthMiddleware
from .bearer_auth import BearerAuthMiddleware, BearerToken
from .digest_auth import DigestAuthMiddleware
from .rate_limit import RateLimiter, RateLimitMiddleware, TokenBucket
from .request_signing import RequestSigningMiddleware

__version__ = "0.2.0"

__all__ = (
    "BasicAuthMiddleware",
    "BearerAuthMiddleware",
    "BearerToken",
    "DigestAuthMiddleware",
    "RateLimiter",
    "RequestSigningMiddleware",
    "RateLimitMiddleware",
    "TokenBucket",
)
