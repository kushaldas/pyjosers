Dependency status for 0.4.2
===========================

Checked against crates.io and PyPI on 2026-11-29. All Rust dependencies
come from the registry. Source builds require Rust 1.89 or later.

Direct Rust dependencies
------------------------

.. list-table::
   :header-rows: 1

   * - Crate
     - Selected
     - Latest stable
   * - jose-rs
     - 0.13.1
     - 0.13.1
   * - kryptering
     - 0.7.1
     - 0.7.1
   * - pyo3
     - 0.30.1
     - 0.30.1
   * - serde
     - 1.0.229
     - 1.0.229
   * - serde_json
     - 1.0.154
     - 1.0.154
   * - pkcs8
     - 0.11.0
     - 0.11.0
   * - zeroize
     - 1.9.2
     - 1.9.2

RSA security
------------

The locked RSA 0.10.0 contains the fix for RUSTSEC-2023-0071 for private-key
operations, including signing and decryption. The audit requires no advisory
exception. See :doc:`hsm` for signing with token-resident authority keys.

Python tooling
--------------

Builds require maturin >=1.16,<2. Development extras require pytest >=9.2 and
jwcrypto >=1.6.2; documentation uses Furo >=2025.12.19. Sphinx is selected by
interpreter. The minimum versions are 8.1.3 for Python 3.10, 9.0.4 for
Python 3.11, 9.1.1 for Python 3.12 and 9.2.0 for Python 3.13 and newer.

Release 0.4.2
-------------

The release updates jose-rs from 0.12.1 to 0.13.1. Its dedicated ``rsa-oaep``
feature is enabled in default wheels, providing RSA-OAEP with SHA-1 for legacy
interoperability without also enabling all deprecated identifiers. The existing
``legacy`` build feature remains available. No backend patches or vendored code
are needed.

The token size limit is now 4 MiB, and the default JWK Set import budget is
16 MiB. Applications accepting large inputs should account for these higher
memory budgets.

``cargo update`` also refreshed curve25519-dalek 5.0.0 to 5.1.0, sha2 0.11.1
to 0.11.2, and zerocopy/zerocopy-derive 0.8.63 to 0.8.66. All direct Rust
dependencies are current according to ``cargo outdated --depth 1``; no
trait-version upgrades are blocked. Python tooling is current, with the
jwcrypto minimum updated to 1.6.2.

The interoperability fixtures use integer timestamps because jwcrypto 1.6.2
rejects fractional registered time claims. pyjosers timestamp handling is
unchanged.

Validation on Python 3.14 passed 420 tests with one external admin checkout
skip, plus all 90 documentation examples. Strict HTML documentation, Rust
formatting, all-feature Clippy and Rust library tests, minimal, RSA-OAEP-only
and legacy feature checks, and the Rust 1.89 all-feature check passed.
``cargo audit --deny warnings`` reported no vulnerabilities. The locked
release wheel and source distribution built successfully.
