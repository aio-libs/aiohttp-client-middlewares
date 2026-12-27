API reference
=============

.. module:: aiohttp_client_middlewares

This page documents the public API of ``aiohttp-client-middlewares``.


Digest authentication
---------------------

.. autoclass:: DigestAuthMiddleware


Basic authentication
--------------------

.. autoclass:: BasicAuthMiddleware


Bearer token authentication
---------------------------

.. autoclass:: BearerAuthMiddleware

.. autoclass:: BearerToken


Request signing
---------------

.. autoclass:: RequestSigningMiddleware

   **Signature in the URL**

   Some APIs take the signature as the last query parameter.
   :meth:`yarl.URL.extend_query` adds it without changing how the rest of the
   query is encoded:

   .. literalinclude:: code/api.py
      :pyobject: request_signing_usage
      :lines: 2-
      :dedent:

   The signature is in the URL that is sent, which is
   :attr:`request_info.url <aiohttp.RequestInfo.url>` of the response.
   :attr:`ClientResponse.url <aiohttp.ClientResponse.url>` and the errors of
   :meth:`~aiohttp.ClientResponse.raise_for_status` have the URL without it. Other
   errors can show it, for example when the connection is lost during an upload.

   The server sees the whole URL. If it redirects to one with the same query,
   the old signature is part of it, even if the redirect goes to another origin.

   Do not combine such a signature with :class:`DigestAuthMiddleware`, which has
   to know the final URL before it is signed.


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
