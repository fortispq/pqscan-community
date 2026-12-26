"""Algorithm catalogue and CycloneDX algorithm components.

Shared by the network CBOM (cbom.py) and the source audit (web_audit.py).
"""

# --------------------------------------------------------------------------
# Algorithm catalogue
#
# nistQuantumSecurityLevel follows the NIST PQC categories: 1 matches AES-128
# exhaustive search, 3 AES-192, 5 AES-256; 2 and 4 match SHA-256 and SHA-384
# collision search. 0 means no category is met, which is the correct value for
# every classical asymmetric algorithm here.
# --------------------------------------------------------------------------
# Names and families follow the CycloneDX Cryptography Registry
# (https://cyclonedx.org/registry/cryptography). The registry is a naming
# authority, not a classification one: it carries no wire codepoints, so it
# cannot tell you that 0x11EC means hybrid ML-KEM-768 — that stays in
# registry.py, driven by IANA. What it does fix is tools inventing their own
# spellings, which is precisely what makes CBOMs from different scanners
# impossible to compare.
#
# "family" is emitted as algorithmFamily only for spec 1.7+, where the field
# was introduced. Names are registry-conformant in both, since they are just
# strings.
#
# nistQuantumSecurityLevel follows the NIST PQC categories: 1 matches AES-128
# exhaustive search, 3 AES-192, 5 AES-256; 2 and 4 match SHA-256 and SHA-384
# collision search. 0 means no category is met, correct for every classical
# asymmetric algorithm here.
ALGORITHMS = {
    # --- key agreement: ECDH family. The registry spells the Montgomery
    # variants lowercase, per pattern `ECDH[E][-{curve}] | x25519 | x448`.
    "x25519": {
        "name": "x25519", "family": "ECDH", "primitive": "key-agree",
        "curve": "Curve25519", "oid": "1.3.101.110", "classical": 128,
        "nist": 0, "functions": ["keygen", "keyderive"]},
    "x448": {
        "name": "x448", "family": "ECDH", "primitive": "key-agree",
        "curve": "Curve448", "oid": "1.3.101.111", "classical": 224,
        "nist": 0, "functions": ["keygen", "keyderive"]},
    "ecdh-secp256r1": {
        "name": "ECDH-secp256r1", "family": "ECDH", "primitive": "key-agree",
        "curve": "secp256r1", "oid": "1.2.840.10045.3.1.7",
        "classical": 128, "nist": 0, "functions": ["keygen", "keyderive"]},
    "ecdh-secp384r1": {
        "name": "ECDH-secp384r1", "family": "ECDH", "primitive": "key-agree",
        "curve": "secp384r1", "oid": "1.3.132.0.34", "classical": 192,
        "nist": 0, "functions": ["keygen", "keyderive"]},
    "ecdh-secp521r1": {
        "name": "ECDH-secp521r1", "family": "ECDH", "primitive": "key-agree",
        "curve": "secp521r1", "oid": "1.3.132.0.35", "classical": 256,
        "nist": 0, "functions": ["keygen", "keyderive"]},

    # --- finite-field DH: FFDH family, pattern `FFDH(E)[-{namedGroup}]`.
    # RFC 7919 ffdhe groups and RFC 3526 MODP groups use DIFFERENT primes,
    # so they are separate assets rather than one "2048-bit DH" entry.
    "ffdhe2048": {
        "name": "FFDHE-ffdhe2048", "family": "FFDH", "primitive": "key-agree",
        "parameterSet": "2048", "classical": 112, "nist": 0,
        "functions": ["keygen", "keyderive"]},
    "ffdhe3072": {
        "name": "FFDHE-ffdhe3072", "family": "FFDH", "primitive": "key-agree",
        "parameterSet": "3072", "classical": 128, "nist": 0,
        "functions": ["keygen", "keyderive"]},
    "ffdhe4096": {
        "name": "FFDHE-ffdhe4096", "family": "FFDH", "primitive": "key-agree",
        "parameterSet": "4096", "classical": 152, "nist": 0,
        "functions": ["keygen", "keyderive"]},
    "modp1024": {
        "name": "FFDH-modp1024", "family": "FFDH", "primitive": "key-agree",
        "parameterSet": "1024", "classical": 80, "nist": 0,
        "functions": ["keygen", "keyderive"]},
    "modp2048": {
        "name": "FFDH-modp2048", "family": "FFDH", "primitive": "key-agree",
        "parameterSet": "2048", "classical": 112, "nist": 0,
        "functions": ["keygen", "keyderive"]},
    "modp3072": {
        "name": "FFDH-modp3072", "family": "FFDH", "primitive": "key-agree",
        "parameterSet": "3072", "classical": 128, "nist": 0,
        "functions": ["keygen", "keyderive"]},
    "modp4096": {
        "name": "FFDH-modp4096", "family": "FFDH", "primitive": "key-agree",
        "parameterSet": "4096", "classical": 152, "nist": 0,
        "functions": ["keygen", "keyderive"]},

    # --- post-quantum KEMs (FIPS 203) ---
    "ml-kem-512": {
        "name": "ML-KEM-512", "family": "ML-KEM", "primitive": "kem",
        "parameterSet": "512", "oid": "2.16.840.1.101.3.4.4.1",
        "classical": 128, "nist": 1,
        "functions": ["keygen", "encapsulate", "decapsulate"]},
    "ml-kem-768": {
        "name": "ML-KEM-768", "family": "ML-KEM", "primitive": "kem",
        "parameterSet": "768", "oid": "2.16.840.1.101.3.4.4.2",
        "classical": 192, "nist": 3,
        "functions": ["keygen", "encapsulate", "decapsulate"]},
    "ml-kem-1024": {
        "name": "ML-KEM-1024", "family": "ML-KEM", "primitive": "kem",
        "parameterSet": "1024", "oid": "2.16.840.1.101.3.4.4.3",
        "classical": 256, "nist": 5,
        "functions": ["keygen", "encapsulate", "decapsulate"]},

    # --- no registry family exists for these; the name is kept as the wire
    # spelling and no algorithmFamily is claimed. ---
    "kyber-768-draft": {
        "name": "Kyber768-Draft00", "primitive": "kem",
        "parameterSet": "768", "classical": 192, "nist": 3,
        "functions": ["keygen", "encapsulate", "decapsulate"]},
    "kyber-512-draft": {
        "name": "Kyber512-Draft00", "primitive": "kem",
        "parameterSet": "512", "classical": 128, "nist": 1,
        "functions": ["keygen", "encapsulate", "decapsulate"]},
    "sntrup761": {
        "name": "sntrup761", "primitive": "kem", "parameterSet": "761",
        "classical": 128, "nist": 2,
        "functions": ["keygen", "encapsulate", "decapsulate"]},

    # --- signatures ---
    "ml-dsa-44": {
        "name": "ML-DSA-44", "family": "ML-DSA", "primitive": "signature",
        "parameterSet": "44", "oid": "2.16.840.1.101.3.4.3.17",
        "classical": 128, "nist": 2, "functions": ["keygen", "sign", "verify"]},
    "ml-dsa-65": {
        "name": "ML-DSA-65", "family": "ML-DSA", "primitive": "signature",
        "parameterSet": "65", "oid": "2.16.840.1.101.3.4.3.18",
        "classical": 192, "nist": 3, "functions": ["keygen", "sign", "verify"]},
    "ml-dsa-87": {
        "name": "ML-DSA-87", "family": "ML-DSA", "primitive": "signature",
        "parameterSet": "87", "oid": "2.16.840.1.101.3.4.3.19",
        "classical": 256, "nist": 5, "functions": ["keygen", "sign", "verify"]},
    "ecdsa-p256-sha256": {
        "name": "ECDSA-secp256r1-SHA-256", "family": "ECDSA",
        "primitive": "signature", "curve": "secp256r1",
        "oid": "1.2.840.10045.4.3.2", "classical": 128, "nist": 0,
        "functions": ["sign", "verify"]},
    "ecdsa-p384-sha384": {
        "name": "ECDSA-secp384r1-SHA-384", "family": "ECDSA",
        "primitive": "signature", "curve": "secp384r1",
        "oid": "1.2.840.10045.4.3.3", "classical": 192, "nist": 0,
        "functions": ["sign", "verify"]},
    "ed25519": {
        "name": "Ed25519", "family": "EdDSA", "primitive": "signature",
        "curve": "Ed25519", "oid": "1.3.101.112", "classical": 128,
        "nist": 0, "functions": ["sign", "verify"]},
    "rsa-pkcs1-sha256": {
        "name": "RSA-PKCS1-1.5-SHA-256", "family": "RSASSA-PKCS1",
        "primitive": "signature", "oid": "1.2.840.113549.1.1.11",
        "classical": 112, "nist": 0, "functions": ["sign", "verify"]},
    "rsa-pkcs1-sha384": {
        "name": "RSA-PKCS1-1.5-SHA-384", "family": "RSASSA-PKCS1",
        "primitive": "signature", "oid": "1.2.840.113549.1.1.12",
        "classical": 112, "nist": 0, "functions": ["sign", "verify"]},
    "rsa-pss": {
        "name": "RSA-PSS", "family": "RSASSA-PSS", "primitive": "signature",
        "oid": "1.2.840.113549.1.1.10", "classical": 112, "nist": 0,
        "functions": ["sign", "verify"]},

    # --- symmetric and hashes ---
    "aes-128-gcm": {
        "name": "AES-128-GCM", "family": "AES", "primitive": "ae",
        "parameterSet": "128", "mode": "gcm",
        "oid": "2.16.840.1.101.3.4.1.6", "classical": 128, "nist": 1,
        "functions": ["encrypt", "decrypt", "tag"]},
    "aes-256-gcm": {
        "name": "AES-256-GCM", "family": "AES", "primitive": "ae",
        "parameterSet": "256", "mode": "gcm",
        "oid": "2.16.840.1.101.3.4.1.46", "classical": 256, "nist": 5,
        "functions": ["encrypt", "decrypt", "tag"]},
    "chacha20-poly1305": {
        "name": "ChaCha20-Poly1305", "family": "ChaCha20", "primitive": "ae",
        "parameterSet": "256", "classical": 256, "nist": 5,
        "functions": ["encrypt", "decrypt", "tag"]},
    "sha-256": {
        "name": "SHA-256", "family": "SHA-2", "primitive": "hash",
        "parameterSet": "256", "oid": "2.16.840.1.101.3.4.2.1",
        "classical": 128, "nist": 2, "functions": ["digest"]},
    "sha-384": {
        "name": "SHA-384", "family": "SHA-2", "primitive": "hash",
        "parameterSet": "384", "oid": "2.16.840.1.101.3.4.2.2",
        "classical": 192, "nist": 4, "functions": ["digest"]},
    "sha-512": {
        "name": "SHA-512", "family": "SHA-2", "primitive": "hash",
        "parameterSet": "512", "oid": "2.16.840.1.101.3.4.2.3",
        "classical": 256, "nist": 4, "functions": ["digest"]},
}

# Registry curve aliases, so P-256 / prime256v1 / secp256r1 all normalize to
# the one spelling a consumer can match on.
CURVE_ALIASES = {
    "p-256": "secp256r1", "prime256v1": "secp256r1", "secp256r1": "secp256r1",
    "p-384": "secp384r1", "ansip384r1": "secp384r1", "secp384r1": "secp384r1",
    "p-521": "secp521r1", "ansip521r1": "secp521r1", "secp521r1": "secp521r1",
    "curve25519": "Curve25519", "x25519": "Curve25519",
    "curve448": "Curve448", "x448": "Curve448",
    "ed25519": "Ed25519", "ed448": "Ed448",
}


def canonical_curve(name):
    return CURVE_ALIASES.get((name or "").lower(), name)


def _ref(kind, name, oid=None):
    slug = name.lower().replace(" ", "-").replace("/", "-")
    return f"crypto/{kind}/{slug}@{oid}" if oid else f"crypto/{kind}/{slug}"


def _algorithm_component(key, occurrences, spec_version="1.6"):
    spec = ALGORITHMS[key]
    props = {"primitive": spec["primitive"]}
    # algorithmFamily arrived with the Cryptography Registry in CycloneDX 1.7.
    # Emitting it in a 1.6 document would make the BOM invalid, so the field
    # is gated on the spec version rather than always included.
    if spec.get("family") and spec_version >= "1.7":
        props["algorithmFamily"] = spec["family"]
    if spec.get("parameterSet"):
        props["parameterSetIdentifier"] = spec["parameterSet"]
    if spec.get("curve"):
        props["curve"] = canonical_curve(spec["curve"])
    if spec.get("mode"):
        props["mode"] = spec["mode"]
    props["executionEnvironment"] = "unknown"
    props["implementationPlatform"] = "unknown"
    props["certificationLevel"] = ["unknown"]
    props["cryptoFunctions"] = spec["functions"]
    props["classicalSecurityLevel"] = spec["classical"]
    props["nistQuantumSecurityLevel"] = spec["nist"]

    crypto = {"assetType": "algorithm", "algorithmProperties": props}
    if spec.get("oid"):
        crypto["oid"] = spec["oid"]
    comp = {
        "type": "cryptographic-asset",
        "bom-ref": _ref("algorithm", spec["name"], spec.get("oid")),
        "name": spec["name"],
        "cryptoProperties": crypto,
    }
    if not spec.get("family"):
        # Say so rather than guess a family. A wrong algorithmFamily is worse
        # than an absent one: it silently merges distinct assets downstream.
        comp["properties"] = [
            {"name": "pqscan:registryFamily", "value": "none defined"}]
    if occurrences:
        comp["evidence"] = {"occurrences": occurrences}
    return comp
