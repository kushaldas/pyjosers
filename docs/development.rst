Development and maintenance
===========================

Repository layout
-----------------

.. code-block:: text

   Cargo.toml / Cargo.lock     Native crate and pinned dependencies
   pyproject.toml             Python metadata and maturin configuration
   src/lib.rs                 Owned JSON/bytes boundary, errors, GIL release
   src/envelopes.rs           Native parsed JWE and recipient operations
   src/reports.rs             Batched signature verification and reports
   src/extensions.rs          Key formats, diagnostics and capability reports
   src/hsm.rs                 Native PKCS#11 provider/session/operation handles
   python/pyjosers/            Public compatibility API and annotations
   tests/                     Interoperability, policy and migration tests
   docs/                      Sphinx guides and reference
   examples/                  Runnable usage examples

JSON and byte buffers cross the PyO3 boundary as owned values. Native code
constructs keys and checks operation metadata before invoking jose-rs.
Cryptographic work releases the GIL using ``Python.detach``; it does not retain
borrowed Python references. Native errors are translated into Python exception
classes. A Rust SoftwareKey is never exposed as a Python cryptography object.

The JWS Python layer handles object lifecycle and general-serialization
aggregation. Each signature is produced/verified by the Rust flattened-JWS
implementation, preserving the original protected-header encoding. JWE envelopes remain native objects across parsing, decryption and serialization;
metadata access does not clone ciphertext. Software single-signature verification
avoids constructing a general report. Multi-signature operations cache prepared
verifiers for each key/algorithm pair within that operation.

Validation commands
-------------------

.. code-block:: sh

   uv pip install -e '.[dev]'
   cargo +1.89.0 check --locked --all-features
   cargo fmt --check
   cargo clippy --all-features -- -D warnings
   pytest -q
   sphinx-build -W --keep-going -b html docs docs/_build/html
   sphinx-build -W -b doctest docs docs/_build/doctest
   maturin build --release --locked
   maturin sdist

The interop suite requires jwcrypto as a **test** dependency, not a runtime
fallback. Tests use newly generated keys and do not read the admin application's
key files. Optional HSM tests provision a disposable software token.

Feature checks
--------------

.. code-block:: sh

   maturin develop --no-default-features
   pytest -q
   maturin develop --no-default-features --features pkcs11
   pytest -q
   maturin develop --no-default-features --features post-quantum
   pytest -q
   maturin develop --no-default-features --features rsa-oaep
   pytest -q
   maturin develop --features legacy
   pytest -q
   maturin develop

The last command restores the default feature build. Tests for post-quantum and
HSM operations skip when their corresponding feature is unavailable.

Updating the upstream dependencies
----------------------------------

jose-rs 0.14.0, Kryptering 0.8.0 and PyO3 0.30.1 are registry dependencies.
Sibling checkouts are useful for inspection only; do not vendor them or add a
path dependency to a release. Review the backend capability report, operation
restrictions and cryptographic trait family before changing versions. Update the
lockfile deliberately and check the Rust 1.89 minimum as well as stable Rust.
See :doc:`algorithms` for feature coverage and :doc:`encryption` for JWE limits.

Package verification
--------------------

A source distribution must build after extraction without either sibling project.
A wheel should import and run tests from a fresh virtual environment.
Keep generated extension binaries and documentation
output out of source control. The ``.github/workflows/pr.yml`` workflow has one
``PR checks`` job, running
Python tests, executable examples, Rust formatting/linting and strict Sphinx
checks. Branch pushes do not start another copy of CI. The full
``.github/workflows/ci.yml`` workflow runs on pushes to ``main``, manual dispatch
and release calls. It tests
Python 3.10, 3.14 and 3.15, Rust 1.89,
minimal/PKCS#11-only/post-quantum-only/RSA-OAEP-only/legacy features,
executable examples, and strict documentation.
The reusable ``wheels.yml`` workflow builds and tests manylinux x86_64 and
aarch64, macOS aarch64, and Windows x86_64 and aarch64 wheels. It also builds
and tests the source distribution outside the checkout. Linux jobs provision
SoftHSM and OpenSC for the PKCS#11 integration tests.
The Windows ARM64 job provisions statically linked ARM64 OpenSSL through
vcpkg so that the test-only ``jwcrypto`` dependency can build ``cryptography``
when no compatible binary wheel is available. This is not a pyjosers runtime
dependency; the job still builds and tests a native ARM64 pyjosers wheel.

Read the Docs hosts branch/tag documentation. Its repository configuration
cancels pull-request builds before installation because Sphinx is already checked
in the PR job. To remove the external GitHub status entirely, disable
**Build pull requests for this project** under the project's Read the Docs
**Settings > Pull request builds**; this setting is outside the repository.

Releases
--------

``release.yml`` checks that Cargo, Python metadata, runtime and documentation
versions agree and that a release tag matches their version (``v0.4.2``). It runs the complete CI workflow before publishing the tested
wheels and source distribution, and checks ``Cargo.lock`` with
``cargo metadata --locked`` before starting the build matrix.
Manual dispatch on a branch builds and tests
without publishing; dispatch on a matching release tag also publishes.

Configure the PyPI trusted publisher for this repository, workflow
``release.yml``, and GitHub environment ``pypi`` before tagging a release.
The publishing job uses OIDC; no PyPI API token is required. Build jobs have
read-only repository permissions and do not receive publishing credentials.
Ensure ``Cargo.lock`` contains the crates.io jose-rs release and its registry
checksum before committing a release tag; builds use ``--locked``.
