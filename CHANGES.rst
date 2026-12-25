=========
Changelog
=========

..
    You should *NOT* be adding new change log entries to this file, this
    file is managed by towncrier. You *may* edit previous change logs to
    fix problems like typo corrections or such.
    To add a new change log entry, please see the instructions in
    ``CHANGES/README.rst``.

    WARNING: Don't drop the next directive!

.. towncrier release notes start

0.2.0 (2026-12-25)
==================

Bug fixes
---------

- Fixed ``DigestAuthMiddleware`` raising an ``IndexError`` on empty domain -- by :user:`Dreamsorcerer`.


  *Related issues and pull requests on GitHub:*
  :issue:`8`.



- Fixed :class:`~aiohttp_client_middlewares.DigestAuthMiddleware` corrupting the
  ``Digest`` challenge when a ``WWW-Authenticate`` response offered more than one
  authentication scheme -- by :user:`Dreamsorcerer`.


  *Related issues and pull requests on GitHub:*
  :issue:`9`.



- Fixed ``escape_quotes`` in ``DigestAuthMiddleware`` not escaping backslashes, so a ``WWW-Authenticate`` challenge value containing a backslash could break out of its quoted-string in the generated ``Authorization`` header -- by :user:`dxbjavid`.


  *Related issues and pull requests on GitHub:*
  :issue:`17`.



- Fixed ``DigestAuthMiddleware`` letting an origin admitted through the anchor origin's ``domain`` directive admit further origins with its own ``domain``; only the anchor origin's challenges can now extend the protection space to other origins -- by :user:`rodrigobnogueira`.


  *Related issues and pull requests on GitHub:*
  :issue:`38`.




Features
--------

- Added :class:`~aiohttp_client_middlewares.RateLimitMiddleware`, a client-side
  rate limiter with a pluggable algorithm (the ``RateLimiter`` base class, with
  a token bucket included) and optional per-domain limiters
  -- by :user:`rodrigobnogueira`.


  *Related issues and pull requests on GitHub:*
  :issue:`12`.



- :class:`~aiohttp_client_middlewares.DigestAuthMiddleware` now accepts any hash
  algorithm available in :mod:`hashlib` (resolved through :func:`hashlib.new`),
  such as ``SHA-512-256`` from :rfc:`7616` or ``SHA3-256``, instead of a fixed
  set of algorithms -- by :user:`rodrigobnogueira`.


  *Related issues and pull requests on GitHub:*
  :issue:`16`, :issue:`19`.




Improved documentation
----------------------

- Documented ``per_domain`` of ``RateLimitMiddleware`` as keyword-only and the digest middleware as accepting the fixed-length hash algorithms that OpenSSL provides through :mod:`hashlib`
  -- by :user:`rodrigobnogueira`.


  *Related issues and pull requests on GitHub:*
  :issue:`35`.



- Generated the API reference from the docstrings with ``autoclass``, so the documented signatures always match the code
  -- by :user:`rodrigobnogueira`.


  *Related issues and pull requests on GitHub:*
  :issue:`37`.




Packaging updates and notes for downstreams
-------------------------------------------

- Dropped support for Python 3.10 and added Python 3.15
  -- by :user:`rodrigobnogueira`.


  *Related issues and pull requests on GitHub:*
  :issue:`30`.




Contributor-facing changes
--------------------------

- Added a GitHub Release step to the release workflow: tagged ``v*`` releases now
  create a GitHub Release with the changelog notes and the Sigstore-signed
  distributions attached, alongside the existing PyPI publish
  -- by :user:`rodrigobnogueira`.


  *Related issues and pull requests on GitHub:*
  :issue:`7`.



- Added a workflow that enables auto-merge on Dependabot pull requests, so
  routine dependency bumps merge themselves once CI passes
  -- by :user:`rodrigobnogueira`.


  *Related issues and pull requests on GitHub:*
  :issue:`13`.



- Set ``asyncio_default_fixture_loop_scope`` so the test suite runs under pytest 9.2
  -- by :user:`rodrigobnogueira`.


  *Related issues and pull requests on GitHub:*
  :issue:`34`.




----


0.1.0 (2026-06-17)
==================

Features
--------

- Initial release providing :class:`~aiohttp_client_middlewares.DigestAuthMiddleware`, vendored from aiohttp core -- by :user:`rodrigobnogueira`.


  *Related issues and pull requests on GitHub:*
  :issue:`1`.
