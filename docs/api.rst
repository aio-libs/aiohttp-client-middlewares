API reference
=============

.. module:: aiohttp_client_middlewares

This page documents the public API of ``aiohttp-client-middlewares``.


Digest authentication
---------------------

.. autoclass:: DigestAuthMiddleware


Rate limiting
-------------

.. autoclass:: RateLimiter

.. autoclass:: TokenBucket

.. autoclass:: RateLimitMiddleware

   **Usage**

   .. literalinclude:: code/api.py
      :pyobject: rate_limit_usage
      :lines: 2-
      :dedent:
