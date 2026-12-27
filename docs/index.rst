:brand:`aiohttp-client-middlewares`
===================================

Reusable client middlewares for :mod:`aiohttp`.

This package collects ready-to-use middlewares for
:class:`aiohttp.ClientSession`. Available middlewares:

- :class:`~aiohttp_client_middlewares.DigestAuthMiddleware` -- HTTP Digest
  authentication.
- :class:`~aiohttp_client_middlewares.BasicAuthMiddleware` -- basic
  authentication for a list of origins.
- :class:`~aiohttp_client_middlewares.BearerAuthMiddleware` -- bearer token
  authentication with automatic token refresh.
- :class:`~aiohttp_client_middlewares.RequestSigningMiddleware` -- request
  signing with your own function for a list of origins.
- :class:`~aiohttp_client_middlewares.RateLimitMiddleware` -- client-side
  token-bucket rate limiting.


Installation
------------

.. code-block:: console

   $ pip install aiohttp-client-middlewares


Quick start
-----------

Attach one or more middlewares to a session through the ``middlewares``
argument. HTTP Digest authentication:

.. literalinclude:: code/index.py
   :pyobject: digest_auth_example
   :lines: 2-
   :dedent:

Basic authentication, limited to the origins that may see the password:

.. literalinclude:: code/index.py
   :pyobject: basic_auth_example
   :lines: 2-
   :dedent:

Bearer token authentication, here with the :brand:`OAuth` 2.0 refresh token grant:

.. literalinclude:: code/index.py
   :pyobject: bearer_auth_example
   :lines: 2-
   :dedent:

Request signing, for an API that takes the signature in a header:

.. literalinclude:: code/index.py
   :pyobject: request_signing_example
   :lines: 2-
   :dedent:

Client-side rate limiting (when combined with other middlewares, list the
limiter last so that internal replays, such as digest's 401 handshake, are
throttled too; only request signing goes after it):

.. literalinclude:: code/index.py
   :pyobject: rate_limit_example
   :lines: 2-
   :dedent:


Contents
--------

.. toctree::
   :maxdepth: 2

   api


Indices and tables
------------------

* :ref:`genindex`
* :ref:`modindex`
* :ref:`search`
