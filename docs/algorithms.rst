Algorithm coverage
==================

The Python API uses standard JOSE strings rather than exporting Rust enum
variants. ``pyjosers.algorithms`` provides immutable tuples of the supported
JWS algorithms, JWE key-management algorithms, and content-encryption
algorithms. The tuples reflect build features and usable operations, not every
name the upstream parser can recognize.

Signatures
----------

.. list-table::
   :header-rows: 1

   * - Family
     - JOSE names
     - Key type
   * - HMAC
     - HS256, HS384, HS512
     - oct, at least 256/384/512 bits respectively
   * - RSA PKCS#1 v1.5 signatures
     - RS256, RS384, RS512
     - RSA, at least 2048 bits
   * - RSA-PSS
     - PS256, PS384, PS512
     - RSA, at least 2048 bits
   * - ECDSA
     - ES256, ES384, ES512
     - EC P-256, P-384, P-521 respectively
   * - EdDSA
     - EdDSA, Ed25519, Ed448
     - OKP Ed25519 or Ed448 (pure Ed448, empty context)
   * - ML-DSA
     - ML-DSA-44, ML-DSA-65, ML-DSA-87
     - AKP; requires post-quantum feature
   * - Composite ML-DSA/ECDSA
     - ML-DSA-44-ES256, ML-DSA-65-ES256, ML-DSA-65-ES384, ML-DSA-87-ES384
     - AKP; requires post-quantum feature
   * - Composite ML-DSA/Edwards
     - ML-DSA-44-Ed25519
     - AKP; requires post-quantum feature

ML-DSA primitives follow upstream FIPS 204 support. Composite JOSE encodings
follow the upstream draft-ietf-jose-pq-composite-sigs-07 implementation and
should be treated as draft-version-specific interchange. Neither this package
nor enabling these algorithms claims a validated FIPS cryptographic module.

All eight PQC signature algorithms support AKP key generation/import/export,
compact and JSON JWS, detached RFC 7797 payloads, general multi-signature
verification and JWT key-set selection. The ``post-quantum`` feature is enabled
by default. SLH-DSA and ML-KEM primitives in Kryptering have no supported JOSE
mapping in jose-rs 0.14.0 and are not exposed as JWS/JWE algorithms here.

Composite ECDSA encodings are incompatible with draft-03. See
:ref:`composite-draft07-migration` before upgrading stored keys or token issuers.

.. doctest::

   >>> from pyjosers import JWK, jwt
   >>> key = JWK.generate(kty="AKP", alg="ML-DSA-65-ES384")
   >>> key.kid = key.thumbprint()
   >>> token = jwt.encode(key, {"sub": "alice"}, algorithm=key.alg, headers={"kid": key.kid})
   >>> jwt.decode(token, key.public(), validation=jwt.Validation(allowed_algorithms=[key.alg]))
   {'sub': 'alice'}

Encryption
----------

Key management: ``dir``, ``A128KW``, ``A192KW``, ``A256KW``, ``RSA-OAEP``,
``RSA-OAEP-256``,
``ECDH-ES``, ``ECDH-ES+A128KW``, ``ECDH-ES+A192KW``, ``ECDH-ES+A256KW``,
``A128GCMKW``, ``A192GCMKW``, ``A256GCMKW``, ``PBES2-HS256+A128KW``,
``PBES2-HS384+A192KW``, and ``PBES2-HS512+A256KW``.
``RSA-OAEP`` uses SHA-1 for legacy interoperability; prefer ``RSA-OAEP-256``
where peers support it.

Content encryption: ``A128GCM``, ``A192GCM``, ``A256GCM``, ``A128CBC-HS256``,
``A192CBC-HS384``, ``A256CBC-HS512``.

Upstream operation mapping
--------------------------

.. list-table::
   :header-rows: 1
   :widths: 45 55

   * - jose-rs functionality
     - Python entry points
   * - JWK types, generation, conversion, JSON and public extraction
     - ``JWK``, ``JWKSet`` and their import/export/generation methods
   * - DER import and SoftwareKey conversion
     - ``JWK.from_der``, ``export_to_der``; software handles stay private
   * - JWK thumbprint
     - ``JWK.thumbprint`` and ``thumbprint_uri``
   * - Compact JWS signing/verification
     - ``JWS.add_signature``, ``verify``, ``serialize(compact=True)``
   * - Flattened/general JWS, detached payloads, sign/verify options
     - ``JWS``, ``detach_payload``, ``understood_crit``, ``verify_all``
   * - Certificate binding
     - ``pyjosers.x509``
   * - Compact, flattened/general JWE, key-bound operations and policy
     - ``JWE``, ``allowed_algs``, AAD, critical extensions and recipient selection
   * - JWT encode/decode, key-set verification, claims and validation
     - ``JWT``, ``jwt.encode``, ``jwt.decode``, ``Validation``
   * - Nested JWT, unverified decode
     - ``jwt.encode_nested``, ``decode_nested``, ``decode_unverified``
   * - Generic Signer/Verifier backed by PKCS#11
     - ``hsm.Pkcs11Signer``, ``hsm.Pkcs11Verifier`` passed to JWS/JWT
   * - Algorithm enums and key-size information
     - ``algorithms`` string tuples and ``CEK_BITS``
   * - Base64url helpers
     - ``common.base64url_encode`` / ``base64url_decode``

Rust trait objects and raw software key handles are intentionally internal.
The public API exposes the corresponding JOSE operations instead of requiring
Python applications to assemble Rust cryptographic providers.

Build-aware reports
---------------------

.. doctest::

   >>> from pyjosers import capabilities
   >>> capabilities.find("jwe", "ECDH-ES").available
   True
   >>> capabilities.find("jwe", "RSA1_5").status
   'refused'
   >>> capabilities.find("jws", "ES256K").status
   'unsupported'

``report()`` includes supported, feature-gated, unsupported and refused names;
``available(kind)`` filters usable entries. Kinds are ``jws``, ``jwe``,
``encryption``, ``format`` and ``key``. Rows include operation names and backend
notes; format availability does not promise every key type has that encoding.
``features()`` reports the installed feature configuration. Reports are cached
from the installed extension, without probing keys or doing crypto.

See :doc:`encryption` for algorithm-specific multi-recipient restrictions.
