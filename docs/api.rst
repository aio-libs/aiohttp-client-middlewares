API reference
=============

.. module:: aiohttp_client_middlewares

This page documents the public API of ``aiohttp-client-middlewares``.


Digest authentication
---------------------

.. autoclass:: DigestAuthMiddleware
   :no-show-inheritance:


Rate limiting
-------------

.. autoclass:: RateLimiter
   :no-show-inheritance:

.. autoclass:: TokenBucket

.. autoclass:: RateLimitMiddleware
   :no-show-inheritance:

   **Usage**

   .. literalinclude:: code/api.py
      :pyobject: rate_limit_usage
      :lines: 2-
      :dedent:
