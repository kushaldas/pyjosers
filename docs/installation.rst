Installation and builds
=======================

Python 3.10 or newer is required. Source builds require Rust 1.89 or newer and
its platform linker. The extension targets CPython's stable ABI from 3.10.
The repository uses maturin, following the pybergshamra build structure, with
an additional ``python/pyjosers`` package for the compatibility API.

From a checkout::

   uv venv
   uv pip install -e '.[dev]'
   uv run pytest

Or with pip::

   python -m venv .venv
   . .venv/bin/activate
   python -m pip install -e '.[dev]'

Build a wheel and source distribution::

   maturin build --release --locked
   maturin sdist

Source builds use published crates.io jose-rs 0.13.1, Kryptering 0.7.1 and PyO3
0.30.1. ``Cargo.lock`` pins their versions and registry checksums.

Features
--------

Default builds enable ``post-quantum``, ``pkcs11`` and SHA-1-based
``rsa-oaep`` interoperability. To build only classical software operations::

   maturin build --release --locked --no-default-features

To build only SHA-1-based RSA-OAEP interoperability::

   maturin build --release --locked --no-default-features --features rsa-oaep

The broader ``legacy`` feature remains available for upstream deprecated
support, but the public Python API still rejects unsigned ``alg=none`` tokens.
New deployments should use ``RSA-OAEP-256``. ``pyjosers.algorithms`` reflects
the compiled features; ``pyjosers.POST_QUANTUM``, ``pyjosers.PKCS11`` and
``pyjosers.RSA_OAEP`` expose capabilities.

A PKCS#11 build does not require a hardware token or vendor library at build
time. The vendor shared library is loaded only when creating a provider.

Documentation
-------------

Build HTML with warnings treated as errors::

   sphinx-build -W --keep-going -b html docs docs/_build/html
   sphinx-build -W -b doctest docs docs/_build/doctest

The extension must be installed first so autodoc can import the public API.
