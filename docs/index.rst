:brand:`aiohttp-client-middlewares`
===================================

Reusable client middlewares for :mod:`aiohttp`.

This package collects ready-to-use middlewares for
:class:`aiohttp.ClientSession`. Available middlewares:

- :class:`~aiohttp_client_middlewares.DigestAuthMiddleware` -- HTTP Digest
  authentication.
- :class:`~aiohttp_client_middlewares.RateLimitMiddleware` -- client-side
  token-bucket rate limiting.
- :class:`~aiohttp_client_middlewares.SSRFConnector` -- server-side request
  forgery (SSRF) protection. It is a connector rather than a middleware, so
  that it sees what hostnames resolve to and no request can skip it.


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

Client-side rate limiting (when combined with other middlewares, list the
limiter last so that internal replays, such as digest's 401 handshake, are
throttled too):

.. literalinclude:: code/index.py
   :pyobject: rate_limit_example
   :lines: 2-
   :dedent:

For SSRF protection, pass the connector to the session:

.. literalinclude:: code/index.py
   :pyobject: ssrf_example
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
