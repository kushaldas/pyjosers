Dependency status
=================

Checked against crates.io and PyPI on 2026-12-07. All Rust dependencies
come from the registry. Source builds require Rust 1.89 or later.

Direct Rust dependencies
------------------------

.. list-table::
   :header-rows: 1

   * - Crate
     - Selected
     - Latest stable
   * - jose-rs
     - 0.14.0
     - 0.14.0
   * - kryptering
     - 0.8.0
     - 0.8.0
   * - pyo3
     - 0.30.1
     - 0.30.1
   * - serde
     - 1.0.229
     - 1.0.229
   * - serde_json
     - 1.0.157
     - 1.0.157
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
jwcrypto >=1.6.3; documentation uses Furo >=2025.12.19. Sphinx is selected by
interpreter. The minimum versions are 8.1.3 for Python 3.10, 9.0.4 for
Python 3.11, 9.1.1 for Python 3.12 and 9.2.0 for Python 3.13 and newer.

Backend upgrade
---------------

jose-rs 0.14.0 and Kryptering 0.8.0 are upgraded together because the bindings
pass Kryptering key and algorithm types across the jose-rs boundary. Both
resolve to one Kryptering version. The sibling Kryptering checkout's 0.8.1 is
not a published registry release at the time of this check. No local patches,
path dependencies or vendored backend code are used.

``cargo outdated --depth 1`` reports all direct dependencies current.
The existing RustCrypto family remains compatible: digest 0.11, cipher 0.5,
signature 3, rand_core 0.10 and pkcs8 0.11. No direct trait-family upgrades are
blocked. Transitive sha3 0.11 remains required by Kryptering's HMAC/DSA paths;
ML-KEM separately uses sha3 0.12. The backend pins ed448-goldilocks
0.14.0-pre.15 and x448 0.14.0-pre.12; these are not independently overridden.

``cargo update`` refreshed block-buffer 0.12.1 to 0.12.2, crypto-bigint 0.7.11
to 0.7.12, ctutils 0.4.8 to 0.4.9, getrandom 0.4.3 to 0.4.4, memchr 2.8.3
to 2.8.4, r-efi 6.0.0 to 7.2.0, serde_json 1.0.154 to 1.0.157, sha2 0.11.2
to 0.11.3 and SLH-DSA 0.2.0-rc.5 to stable 0.2.0. SLH-DSA is a backend
primitive dependency, not an exposed JOSE algorithm.

The Python development environment was upgraded against PyPI, including
jwcrypto 1.6.3, cryptography 51.0.1, docutils 0.23.1, idna 3.21,
snowballstemmer 3.2.1 and soupsieve 4.1.4. Maturin, pytest, Sphinx and Furo
were already current. Python tooling remains interpreter-dependent and is
not locked in this library repository.

See :ref:`composite-draft07-migration` for the breaking composite-key migration.
The Python signatures and native stubs are unchanged; existing generic AKP
and JWS paths dispatch to the new backend algorithms. Private AKP DER/PEM
exports now consistently refuse seeds/aggregates rather than returning raw
bytes through the low-level DER API. Pure ML-DSA public SPKI export works,
but import remains unavailable upstream; use JWK JSON for PQC interchange.

Validation
----------

Regression tests were added before the backend upgrade. Against jose-rs
0.13.1, the initial run produced 11 failures and five setup errors (the new
algorithm was absent); 36 tests passed. Tests now explicitly enumerate the
three pure ML-DSA and five composite algorithms rather than deriving expected
coverage from the implementation. All five Appendix A.1 vectors are stored
with source/snapshot provenance, and included in source distributions.

``cargo audit --deny warnings`` reports no vulnerabilities or advisory ignores.

Default builds pass 483 tests on each of Python 3.10, 3.14 and 3.15, with one
external admin-checkout skip per run. Minimal builds pass 411 tests (60 skips),
PQC-only builds pass 476 (two skips), and legacy builds pass 483 (one skip).
The default release wheel was installed into clean Python 3.10 and 3.15
environments and explicitly checked for PQC support, including
``ML-DSA-65-ES384``. Release CI now requires this check for wheel and sdist
builds, so feature-dependent skips cannot conceal a missing default feature.

Rust formatting, all-feature Clippy, library tests and the Rust 1.89
all-feature check pass. Strict HTML documentation and all 95 documentation
examples pass. Default features remain enabled in the development environment.
