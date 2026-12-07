Migrating from jwcrypto
=======================

Start with imports
------------------

For supported operations, change imports while retaining the object workflow:

.. code-block:: python

   # Before:
   # from jwcrypto import jwk, jws, jwe, jwt
   # from jwcrypto.common import json_decode
   # from jwcrypto.jwk import JWK, JWKSet

   from pyjosers import jwk, jws, jwe, jwt
   from pyjosers.common import json_decode
   from pyjosers.jwk import JWK, JWKSet

Install pyjosers instead of the ``jwcrypto`` runtime dependency. Remove
``types-jwcrypto`` when it is no longer needed; pyjosers ships Python annotations,
a ``py.typed`` marker, and native-interface stubs. It does not install a package
named ``jwcrypto``, so both libraries can coexist for migration testing.

Compatibility was designed against the public
`jwcrypto JWT API <https://jwcrypto.readthedocs.io/en/latest/jwt.html>`_ and
checked with bidirectional wire tests, not just same-library round trips.

Supported patterns
------------------

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Existing pattern
     - pyjosers behavior
   * - ``JWK.from_json``, ``JWK(**data)``, mapping access, ``key.kid``
     - Assign metadata as attributes. For example, ``key.kid = key.thumbprint()``
       updates the exported key. ``kid``, ``use``, ``alg``, ``x5u``, ``x5t`` and
       ``x5t#S256`` take strings. ``key_ops`` and ``x5c`` take lists of strings.
       Key material attributes are read-only. Use ``import_key(**data)`` to
       replace the full key. Assigning an unsupported public name on a plain
       ``JWK``, such as ``key.kdi``, raises ``AttributeError``. Subclasses can
       assign their own local attributes. Use mapping syntax to include
       extensions in a full JWK export.
   * - ``JWK.generate``; public/private exports; SHA-256 thumbprints
     - Supported for the algorithm families in :doc:`algorithms`
   * - ``JWKSet.add``, ``from_json``, ``export``, ``get_key``
     - Supported; ambiguous ``get_key`` raises
   * - ``JWT(header=..., claims=...)`` and ``make_signed_token``
     - Supported with dict or JSON object input
   * - ``JWT(jwt=..., key=key_or_set)``
     - Verify JWS and validate claims before exposing ``claims``
   * - ``JWT.from_jose_token`` then ``validate``
     - Supported; parsing alone does not expose trusted ``claims``
   * - Inspect a signed token before choosing its verification key
     - ``jwt.UnverifiedJwt(wire).claims`` returns untrusted claims with exact
       decimals. Use ``jwt.decode_unverified(wire)`` for a plain header and
       claims pair. See :doc:`tokens` for verification and JSON serialization.
   * - ``JWT.make_encrypted_token``
     - Supported; read with ``expected_type="JWE"``
   * - ``JWS`` compact/flattened/general and detached signatures
     - Supported with protected algorithm and identifier headers
   * - ``JWE`` compact/flattened/general, AAD and multiple recipients
     - Supported within the restrictions in :doc:`encryption`
   * - ``from_pem`` / ``export_to_pem``
     - PKCS#8/SPKI, PKCS#1/SEC1 input and password-encrypted PKCS#8

Inmor admin migration
---------------------

The repository at ``~/code/research/inmor/admin`` was used to identify the
required call patterns. No files in that application are changed by this
library project. Its migration touches:

* ``inmoradmin/settings.py``: import ``jwk`` from pyjosers; existing private JSON
  loading and public-key loading retain the same calls.
* ``common/signing.py``: import ``jwt`` and ``JWK`` from pyjosers. Its algorithm
  selection, ``kid``/thumbprint fallback and custom ``typ`` remain supported.
* ``entities/lib.py``: switch module and class imports. Key-set parsing,
  direct verification, and the inline-JWKS ``self_validate`` sequence retain
  their call patterns.
* ``trustmarks/lib.py``, ``api_demo/demo.py`` and tests: switch ``jwt`` and
  ``common.json_decode`` imports.
* Dependency metadata: replace ``jwcrypto`` and remove ``types-jwcrypto``;
  regenerate the application's lockfile after choosing the pyjosers version.

For example, its federation signing workflow can remain:

.. code-block:: python

   from pyjosers import jwt

   def create_signed_jwt(claims, key, token_type=None):
       alg = key.get("alg") or "RS256"
       if alg in ("Ed25519", "Ed448"):
           alg = "EdDSA"
       header = {"alg": alg, "kid": key.get("kid") or key.thumbprint()}
       if token_type:
           header["typ"] = token_type
       token = jwt.JWT(header=header, claims=claims)
       token.make_signed_token(key)
       return token.serialize()

``datetime.timestamp()`` values retain their fractional seconds in serialized
and returned claims. Time validation now preserves nanosecond precision rather
than flooring dates; unsupported precision is rejected. Original JSON claim
text is retained, but Python float values cannot recover precision already lost.
Ed25519 and Ed448 keys work with either their matching fully specified name or
the legacy ``EdDSA`` header, including when selecting from an authority's JWK
Set. See :doc:`tokens` for bounded discovery and exact wire-name policy.

To validate an inline key set and read the authenticated entity configuration:

.. code-block:: python

   from pyjosers import JWKSet, jwt

   verified = jwt.decode_self_signed(
       wire, lambda claims: JWKSet.from_json(jwt.dumps(claims["jwks"])),
       validation=jwt.Validation(allowed_algorithms=["EdDSA", "Ed448", "Ed25519"]),
   )
   authenticated = verified.value

This authenticates the statement against its advertised keys. It does not
establish that the advertised issuer belongs to a trusted federation. Keep the
application's trust-chain validation and fetch controls. pyjosers does not
fetch embedded ``jwks_uri``, ``jku`` or ``x5u`` URLs.

Intentional differences
-----------------------

* secp256k1, X448, RSA1_5 and JWE compression remain
  unsupported. X25519, ECDH-ES, PBES2, GCMKW, AAD and general JWE are supported.
* SHA-1 RSA-OAEP is available in default wheels for legacy interoperability.
  Unsigned tokens remain unavailable.
* Key exports default to including private data for API compatibility, but
  public export drops unknown extension members and rejects symmetric keys.
* Cryptography-object access (``get_op_key``), arbitrary hash objects for
  thumbprints, custom algorithm
  registration, and jwcrypto header registries are unsupported.
* ``alg``, ``kid``, ``crit`` and ``b64`` must be protected in JWS. JSON duplicate
  members, noncanonical base64url, non-finite numbers and oversized tokens
  are rejected.
* Emitting ``jku``, ``jwk``, ``x5u`` or ``x5c`` requires
  ``allow_key_reference_headers=True`` on the signing or encryption object
  (or ``jwt.encode`` / ``jwt.encode_nested``). JWS signing rejects JWE-only
  headers and registered or duplicate names in ``crit``. See :doc:`signatures`.
* Claims must be JSON objects. Numeric-date strings, booleans and negative
  values are rejected. ``check_claims=False`` is unsupported; use an explicit
  policy or ``check_claims={}`` for deliberate compatibility behavior.
* ``expected_type`` defaults to JWS rather than inferring JWE from key metadata.
* ``objects`` returns a snapshot rather than a mutable view of internal state.
  ``JWKSet.get_keys`` returns a list; keys themselves remain mutable mappings.
* Exceptions share :class:`pyjosers.JoseError`; message text and the complete
  jwcrypto exception/registry surface are not reproduced.

See :doc:`tokens` for compatibility versus strict validation defaults. Pin
algorithms at the consuming boundary and require expiration where appropriate.

Testing the transition
----------------------

``tests/test_interop.py`` signs/encrypts in each library and verifies/decrypts
in the other for every supported classical family. It also checks PEM and
thumbprint interoperability. ``tests/test_admin_migration.py`` preserves the
admin's signing and inline-JWKS validation call sequences with generated test
keys, including fractional times and the Ed25519 metadata alias. No production
keys are needed for these tests.

To exercise the actual signing and inline-validation functions from a local
admin checkout, without importing Django settings or reading application keys::

   PYJOSERS_ADMIN_CHECKOUT=~/code/research/inmor/admin pytest tests/test_admin_checkout.py

This optional test compiles only those two function definitions with pyjosers
imports and generated keys. It does not replace running the complete admin
application test suite as part of its eventual migration.

Key and token handling
----------------------

* Private PEM export requires ``password=None`` for plaintext or password bytes
  for encrypted PKCS#8. Omitting the password argument raises ``ValueError``.
* JWKS defaults bound imports to 16 MiB and 1,024 entries and candidate sweeps to
  64 keys. Explicit ``SetLimits`` / ``SelectionPolicy`` overrides support larger
  deployments. Matching/fallback behavior remains compatible within these bounds.
* Checked claim JSON is required at creation as well as validation. Invalid
  registered types, duplicate names and invalid dates fail early.
* ``JWT.serialize`` emits compact form. ``strict_serialization=True`` optionally
  refuses JSON JWT input; default parsing retains existing JSON compatibility.
* ``JWE.add_recipient`` stages recipients; encryption happens once during
  serialization. Material and crypto failures can therefore surface at that point.
* JWCrypto's ECDH permission convention differs: jose-rs enforces ``deriveKey``. Peer interchange may need separately authorized metadata
  with the same key material; operation checks remain enforced.

Authenticated result APIs are additive. Existing ``verify``, ``decrypt`` and
``validate`` workflows remain available. Default builds enable PKCS#11,
post-quantum support and SHA-1 RSA-OAEP interoperability.


.. _composite-draft07-migration:

Upgrading composite signatures to jose-rs 0.14.0
------------------------------------------------

The backend now uses draft-ietf-jose-pq-composite-sigs-07 with Kryptering 0.8.0.
It adds ``ML-DSA-65-ES384`` and removes ``ML-DSA-65-Ed25519`` and
``ML-DSA-87-Ed448``. Removed names cannot be generated, imported or used for
signing/verification, including in ``legacy`` builds.

The retained ECDSA composite names now require uncompressed X9.62 public points,
exact DER ``ECPrivateKey`` private components and canonical, variable-length
DER ECDSA signature components. Draft-03 keys and signatures are rejected;
verification never retries the old encoding.

Generate fresh composite ECDSA keys and new thumbprint-derived ``kid`` values.
Coordinate issuer and verifier cutover: the retained ``alg`` strings do not
identify the draft revision, so old keys/tokens cannot simply be relabelled.
Composite keys use AKP JWK JSON interchange; PKCS#8/SPKI export is unavailable.
The components must be generated together and never reused independently;
importers must establish that provenance externally.

Pure ``ML-DSA-44``, ``ML-DSA-65`` and ``ML-DSA-87`` behavior is unchanged.
``ML-DSA-44-Ed25519`` remains supported and is covered by the draft-07 vectors.
