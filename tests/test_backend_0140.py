"""PQC contracts for jose-rs 0.14, independent of advertised capabilities."""
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from pyjosers import JWK, JWKSet, JWS, JoseError, POST_QUANTUM, _native, capabilities, jwt
from pyjosers.algorithms import JWS_ALGORITHMS
from pyjosers.common import base64url_decode, base64url_encode


COMPOSITES = (
    "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384",
    "ML-DSA-87-ES384", "ML-DSA-44-Ed25519",
)
PQC = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", *COMPOSITES)
REMOVED = ("ML-DSA-65-Ed25519", "ML-DSA-87-Ed448")
requires_pqc = pytest.mark.skipif(not POST_QUANTUM, reason="post-quantum feature disabled")
VECTORS = json.loads((Path(__file__).parent / "fixtures/composite-draft-07.json").read_text())
PAYLOAD = b"It's a dangerous business, Frodo, going out your door."


def test_pqc_capabilities_and_feature_gate():
    assert {alg for alg in JWS_ALGORITHMS if alg.startswith("ML-")} == (set(PQC) if POST_QUANTUM else set())
    for alg in PQC:
        row = capabilities.find("jws", alg)
        assert row is not None
        assert row.available == POST_QUANTUM
        if not POST_QUANTUM:
            assert row.status == "requires_feature"
            with pytest.raises(JoseError):
                JWK.generate(kty="AKP", alg=alg)


def test_published_vector_provenance():
    assert VECTORS["source"] == "https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07#appendix-A.1"
    assert VECTORS["snapshot_sha256"] == "b9a8a5502498b3ff89134496eb23e3c4787da8f6736e44d4d60bf66a6c868687"
    assert {v["jwk"]["alg"] for v in VECTORS["vectors"]} == set(COMPOSITES)


@pytest.mark.parametrize("alg", REMOVED)
def test_removed_composites_are_rejected(alg):
    assert alg not in JWS_ALGORITHMS
    with pytest.raises(JoseError):
        JWK.generate(kty="AKP", alg=alg)
    data = dict(VECTORS["vectors"][0]["jwk"], alg=alg)
    with pytest.raises(JoseError):
        JWK(**data)


@pytest.fixture(scope="module", params=PQC)
def pqc_key(request):
    if not POST_QUANTUM:
        pytest.skip("post-quantum feature disabled")
    return JWK.generate(kty="AKP", alg=request.param, kid=request.param)


@pytest.mark.parametrize("compact", [False, True])
def test_pqc_key_roundtrip_and_authenticated_jws(pqc_key, compact):
    key = JWK.from_json(pqc_key.export_private())
    public = JWK.from_json(key.export_public())
    assert key.has_private and public.has_public and not public.has_private
    assert "priv" not in public
    assert public.thumbprint() == key.thumbprint()
    signed = JWS(PAYLOAD)
    signed.add_signature(key, protected={"alg": key["alg"], "kid": key["kid"]})
    parsed = JWS.from_jose_token(signed.serialize(compact=compact))
    assert parsed.verify_authenticated(public).value == PAYLOAD
    with pytest.raises(JoseError):
        JWS(PAYLOAD).add_signature(public, protected={"alg": key["alg"]})
    denied = JWK.from_json(public.export())
    denied["key_ops"] = ["sign"]
    with pytest.raises(JoseError):
        parsed.verify(denied)
    assert not parsed.is_valid
    with pytest.raises(JoseError):
        _ = parsed.payload


@pytest.mark.parametrize("compact", [False, True])
def test_pqc_detached_unencoded_and_failed_authentication(pqc_key, compact):
    signed = JWS(b"binary.\x00\xff")
    signed.detach_payload()
    signed.add_signature(pqc_key, protected={"alg": pqc_key["alg"], "b64": False, "crit": ["b64"]})
    parsed = JWS.from_jose_token(signed.serialize(compact=compact))
    parsed.verify(pqc_key.public(), detached_payload=b"binary.\x00\xff")
    assert parsed.payload == b"binary.\x00\xff"
    with pytest.raises(JoseError) as failure:
        parsed.verify(pqc_key.public(), detached_payload=b"changed")
    assert failure.value.authentication_failure
    assert not parsed.is_valid and parsed._authenticated is None
    with pytest.raises(JoseError):
        _ = parsed.payload


def test_pqc_general_jws_and_jwt_key_selection(pqc_key):
    classic = JWK.generate(kty="OKP", crv="Ed25519", kid="classic")
    keys = JWKSet()
    keys.add(classic.public())
    keys.add(pqc_key.public())
    signed = JWS(PAYLOAD)
    for key in (pqc_key, classic):
        signed.add_signature(key, protected={"alg": key.get("alg", "Ed25519"), "kid": key["kid"]})
    parsed = JWS.from_jose_token(signed.serialize())
    report = parsed.verify_report(keys, policy="all")
    assert report.satisfied and report.payload == PAYLOAD
    assert all(result.verified for result in report.results)
    damaged = json.loads(signed.serialize())
    signature = bytearray(base64url_decode(damaged["signatures"][0]["signature"]))
    signature[0] ^= 1
    damaged["signatures"][0]["signature"] = base64url_encode(signature)
    parsed.deserialize(json.dumps(damaged))
    assert parsed.verify_report(keys, policy="any").satisfied
    failed = parsed.verify_report(keys, policy="all")
    assert not failed.satisfied
    assert failed.results[0].authentication_failure
    assert failed.results[1].verified
    assert not parsed.is_valid and parsed._authenticated is None
    with pytest.raises(JoseError):
        _ = parsed.payload
    token = jwt.encode(pqc_key, {"sub": "pqc"}, algorithm=pqc_key["alg"], headers={"kid": pqc_key["kid"]})
    result = jwt.decode_authenticated(token, keys, validation=jwt.Validation(allowed_algorithms=[pqc_key["alg"]]))
    assert result.value == {"sub": "pqc"}
    assert result.verified_key_index == 1
    with pytest.raises(JoseError):
        jwt.decode(token, keys, validation=jwt.Validation(allowed_algorithms=["Ed25519"]))


def test_pqc_key_formats_and_algorithm_binding(pqc_key):
    # AKP private material is a seed or aggregate, not a PKCS#8 document.
    for export in (
        lambda: _native.key_export(pqc_key.export(), True),
        lambda: pqc_key.export_to_der(private_key=True),
        lambda: pqc_key.export_to_pem(private_key=True, password=None),
        lambda: pqc_key.export_to_der(private_key=True, password=b"test", iterations=1000),
    ):
        with pytest.raises(JoseError, match="AKP private keys require JWK JSON"):
            export()
    if pqc_key["alg"] in COMPOSITES:
        # Composite aggregates have no upstream PKCS#8/SPKI wrapper.
        for private in (False, True):
            with pytest.raises(JoseError):
                pqc_key.export_to_der(private_key=private)
    else:
        encoded = pqc_key.export_to_der()
        # jose-rs 0.14 imports only classical algorithm OIDs. ML-DSA public
        # exports work, but JSON is required for round-trip interchange.
        assert encoded.startswith(b"\x30")
        with pytest.raises(JoseError, match="unsupported SPKI algorithm OID"):
            JWK.from_der(encoded)
    wrong_alg = "ML-DSA-65" if pqc_key["alg"] != "ML-DSA-65" else "ML-DSA-44"
    with pytest.raises(JoseError):
        JWS(PAYLOAD).add_signature(pqc_key, protected={"alg": wrong_alg})


@requires_pqc
@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["jwk"]["alg"])
def test_draft07_published_vectors_and_component_tampering(vector):
    # Published Appendix A.1 test keys, never application secrets. jwcrypto
    # does not support AKP; these independent vectors pin interoperability.
    key = JWK(**vector["jwk"])
    public = key.public()
    assert public.thumbprint() == key["kid"]
    parsed = JWS.from_jose_token(vector["jws"])
    parsed.verify(public)
    assert parsed.payload == PAYLOAD
    parts = vector["jws"].split(".")
    signature = base64url_decode(parts[2])
    for offset in (0, len(signature) - 1):
        corrupted = bytearray(signature)
        corrupted[offset] ^= 1
        parsed.deserialize(".".join([*parts[:2], base64url_encode(corrupted)]))
        with pytest.raises(JoseError) as failure:
            parsed.verify(public)
        assert failure.value.authentication_failure
        assert not parsed.is_valid
    for field in ("pub", "priv"):
        malformed = dict(vector["jwk"])
        malformed[field] = base64url_encode(base64url_decode(malformed[field])[:-1])
        with pytest.raises(JoseError):
            JWK(**malformed)


@requires_pqc
@pytest.mark.parametrize("vector", [v for v in VECTORS["vectors"] if "-ES" in v["jwk"]["alg"]], ids=lambda v: v["jwk"]["alg"])
def test_draft03_ecdsa_encodings_are_not_accepted(vector):
    key = JWK(**vector["jwk"])
    alg = key["alg"]
    pub_offset = {"44": 1312, "65": 1952, "87": 2592}[alg.split("-")[2]]
    public = base64url_decode(key["pub"])
    assert public[pub_offset] == 4  # Draft-07 includes the X9.62 point tag.
    old_public = key.export_public(as_dict=True)
    old_public["pub"] = base64url_encode(public[:pub_offset] + public[pub_offset + 1:])
    with pytest.raises(JoseError):
        JWK(**old_public)
    parts = vector["jws"].split(".")
    signature = base64url_decode(parts[2])
    sig_offset = {"44": 2420, "65": 3309, "87": 4627}[alg.split("-")[2]]
    r, s = decode_dss_signature(signature[sig_offset:])
    width = 32 if alg.endswith("ES256") else 48
    old_private = key.export_private(as_dict=True)
    private = base64url_decode(old_private["priv"])
    # Appendix A uses scalar 1; draft-03 stored seed || raw scalar.
    old_private["priv"] = base64url_encode(private[:32] + (1).to_bytes(width, "big"))
    with pytest.raises(JoseError):
        JWK(**old_private)
    raw = signature[:sig_offset] + r.to_bytes(width, "big") + s.to_bytes(width, "big")
    for invalid in (raw, signature + b"\x00", signature[:sig_offset] + b"\x31" + signature[sig_offset + 1:]):
        parsed = JWS.from_jose_token(".".join([*parts[:2], base64url_encode(invalid)]))
        with pytest.raises(JoseError):
            parsed.verify(key.public())
