"""Cryptographic codepoint registry and PQ classification.

Values verified against the IANA TLS Parameters registry and the relevant
IETF drafts (draft-ietf-tls-ecdhe-mlkem, draft-ietf-tls-mlkem,
draft-ietf-tls-mldsa) as of 2026-08.

This module is pure data plus trivial lookups.  It is the file you will edit
most often; everything else keys off it.
"""

from enum import Enum


class KexClass(str, Enum):
    CLASSICAL = "classical"          # ECDH / FFDHE only
    HYBRID_PQ = "hybrid-pq"          # PQ KEM combined with ECDH
    PURE_PQ = "pure-pq"              # PQ KEM alone
    OBSOLETE_PQ = "obsolete-pq"      # pre-standard PQ codepoints, still PQ-strength
    UNKNOWN = "unknown"


class AuthClass(str, Enum):
    CLASSICAL = "classical"
    PQ = "pq"
    HYBRID_PQ = "hybrid-pq"
    UNKNOWN = "unknown"


# --------------------------------------------------------------------------
# TLS supported groups (NamedGroup).  IANA "TLS Supported Groups" registry.
# --------------------------------------------------------------------------
NAMED_GROUPS = {
    # --- classical: elliptic curve ---
    0x0017: ("secp256r1", KexClass.CLASSICAL),
    0x0018: ("secp384r1", KexClass.CLASSICAL),
    0x0019: ("secp521r1", KexClass.CLASSICAL),
    0x001D: ("x25519", KexClass.CLASSICAL),
    0x001E: ("x448", KexClass.CLASSICAL),
    0x001F: ("brainpoolP256r1tls13", KexClass.CLASSICAL),
    0x0020: ("brainpoolP384r1tls13", KexClass.CLASSICAL),
    0x0021: ("brainpoolP512r1tls13", KexClass.CLASSICAL),
    0x0029: ("GC256A", KexClass.CLASSICAL),
    0x0034: ("curveSM2", KexClass.CLASSICAL),
    # --- classical: finite field ---
    0x0100: ("ffdhe2048", KexClass.CLASSICAL),
    0x0101: ("ffdhe3072", KexClass.CLASSICAL),
    0x0102: ("ffdhe4096", KexClass.CLASSICAL),
    0x0103: ("ffdhe6144", KexClass.CLASSICAL),
    0x0104: ("ffdhe8192", KexClass.CLASSICAL),
    # --- pure PQ: draft-ietf-tls-mlkem ---
    0x0200: ("MLKEM512", KexClass.PURE_PQ),
    0x0201: ("MLKEM768", KexClass.PURE_PQ),
    0x0202: ("MLKEM1024", KexClass.PURE_PQ),
    # --- hybrid PQ: draft-ietf-tls-ecdhe-mlkem ---
    0x11EB: ("SecP256r1MLKEM768", KexClass.HYBRID_PQ),
    0x11EC: ("X25519MLKEM768", KexClass.HYBRID_PQ),
    0x11ED: ("SecP384r1MLKEM1024", KexClass.HYBRID_PQ),
    0x11EE: ("curveSM2MLKEM768", KexClass.HYBRID_PQ),
    # --- pre-standard / obsolete PQ codepoints, still seen in the wild ---
    0x6399: ("X25519Kyber768Draft00", KexClass.OBSOLETE_PQ),
    0x639A: ("SecP256r1Kyber768Draft00", KexClass.OBSOLETE_PQ),
    0xFE30: ("X25519Kyber512Draft00", KexClass.OBSOLETE_PQ),
    0xFE31: ("X448Kyber768Draft00", KexClass.OBSOLETE_PQ),
    # --- GREASE (RFC 8701): must never be counted as real support ---
    **{v: ("GREASE", KexClass.UNKNOWN)
       for v in (0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A,
                 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA,
                 0xEAEA, 0xFAFA)},
}

GREASE_VALUES = frozenset(
    (0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
     0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA)
)

PQ_KEX_CLASSES = (KexClass.HYBRID_PQ, KexClass.PURE_PQ, KexClass.OBSOLETE_PQ)


def group_name(code: int) -> str:
    e = NAMED_GROUPS.get(code)
    return e[0] if e else f"unknown(0x{code:04X})"


def group_class(code: int) -> KexClass:
    e = NAMED_GROUPS.get(code)
    return e[1] if e else KexClass.UNKNOWN


def is_pq_group(code: int) -> bool:
    return group_class(code) in PQ_KEX_CLASSES


# --------------------------------------------------------------------------
# TLS SignatureScheme.  IANA "TLS SignatureScheme" registry.
# --------------------------------------------------------------------------
SIGNATURE_SCHEMES = {
    0x0201: ("rsa_pkcs1_sha1", AuthClass.CLASSICAL),
    0x0203: ("ecdsa_sha1", AuthClass.CLASSICAL),
    0x0401: ("rsa_pkcs1_sha256", AuthClass.CLASSICAL),
    0x0403: ("ecdsa_secp256r1_sha256", AuthClass.CLASSICAL),
    0x0501: ("rsa_pkcs1_sha384", AuthClass.CLASSICAL),
    0x0503: ("ecdsa_secp384r1_sha384", AuthClass.CLASSICAL),
    0x0601: ("rsa_pkcs1_sha512", AuthClass.CLASSICAL),
    0x0603: ("ecdsa_secp521r1_sha512", AuthClass.CLASSICAL),
    0x0804: ("rsa_pss_rsae_sha256", AuthClass.CLASSICAL),
    0x0805: ("rsa_pss_rsae_sha384", AuthClass.CLASSICAL),
    0x0806: ("rsa_pss_rsae_sha512", AuthClass.CLASSICAL),
    0x0807: ("ed25519", AuthClass.CLASSICAL),
    0x0808: ("ed448", AuthClass.CLASSICAL),
    0x0809: ("rsa_pss_pss_sha256", AuthClass.CLASSICAL),
    0x080A: ("rsa_pss_pss_sha384", AuthClass.CLASSICAL),
    0x080B: ("rsa_pss_pss_sha512", AuthClass.CLASSICAL),
    # draft-ietf-tls-mldsa
    0x0904: ("mldsa44", AuthClass.PQ),
    0x0905: ("mldsa65", AuthClass.PQ),
    0x0906: ("mldsa87", AuthClass.PQ),
    # SLH-DSA (FIPS 205)
    0x0911: ("slhdsa_sha2_128s", AuthClass.PQ),
    0x0912: ("slhdsa_sha2_128f", AuthClass.PQ),
    0x0913: ("slhdsa_sha2_192s", AuthClass.PQ),
    0x0914: ("slhdsa_sha2_192f", AuthClass.PQ),
    0x0915: ("slhdsa_sha2_256s", AuthClass.PQ),
    0x0916: ("slhdsa_sha2_256f", AuthClass.PQ),
    0x0917: ("slhdsa_shake_128s", AuthClass.PQ),
    0x0918: ("slhdsa_shake_128f", AuthClass.PQ),
    0x0919: ("slhdsa_shake_192s", AuthClass.PQ),
    0x091A: ("slhdsa_shake_192f", AuthClass.PQ),
    0x091B: ("slhdsa_shake_256s", AuthClass.PQ),
    0x091C: ("slhdsa_shake_256f", AuthClass.PQ),
    **{v: ("GREASE", AuthClass.UNKNOWN) for v in GREASE_VALUES},
}


def sigscheme_name(code: int) -> str:
    e = SIGNATURE_SCHEMES.get(code)
    return e[0] if e else f"unknown(0x{code:04X})"


def sigscheme_class(code: int) -> AuthClass:
    e = SIGNATURE_SCHEMES.get(code)
    return e[1] if e else AuthClass.UNKNOWN


# --------------------------------------------------------------------------
# Certificate signature algorithm OIDs (for the active prober's auth axis).
# --------------------------------------------------------------------------
CERT_SIG_OIDS = {
    "1.2.840.113549.1.1.5": ("sha1WithRSAEncryption", AuthClass.CLASSICAL),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", AuthClass.CLASSICAL),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", AuthClass.CLASSICAL),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", AuthClass.CLASSICAL),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", AuthClass.CLASSICAL),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", AuthClass.CLASSICAL),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", AuthClass.CLASSICAL),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", AuthClass.CLASSICAL),
    "1.3.101.112": ("Ed25519", AuthClass.CLASSICAL),
    "1.3.101.113": ("Ed448", AuthClass.CLASSICAL),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", AuthClass.PQ),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", AuthClass.PQ),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", AuthClass.PQ),
    "2.16.840.1.101.3.4.3.20": ("SLH-DSA-SHA2-128s", AuthClass.PQ),
    "2.16.840.1.101.3.4.3.21": ("SLH-DSA-SHA2-128f", AuthClass.PQ),
    "2.16.840.1.101.3.4.3.22": ("SLH-DSA-SHA2-192s", AuthClass.PQ),
    "2.16.840.1.101.3.4.3.23": ("SLH-DSA-SHA2-192f", AuthClass.PQ),
    "2.16.840.1.101.3.4.3.24": ("SLH-DSA-SHA2-256s", AuthClass.PQ),
    "2.16.840.1.101.3.4.3.25": ("SLH-DSA-SHA2-256f", AuthClass.PQ),
    "2.16.840.1.101.3.4.3.26": ("SLH-DSA-SHAKE-128s", AuthClass.PQ),
    "2.16.840.1.101.3.4.3.27": ("SLH-DSA-SHAKE-128f", AuthClass.PQ),
    "2.16.840.1.101.3.4.3.28": ("SLH-DSA-SHAKE-192s", AuthClass.PQ),
    "2.16.840.1.101.3.4.3.29": ("SLH-DSA-SHAKE-192f", AuthClass.PQ),
    "2.16.840.1.101.3.4.3.30": ("SLH-DSA-SHAKE-256s", AuthClass.PQ),
    "2.16.840.1.101.3.4.3.31": ("SLH-DSA-SHAKE-256f", AuthClass.PQ),
}


# --------------------------------------------------------------------------
# TLS 1.3 cipher suites -> symmetric strength (Grover margin).
# --------------------------------------------------------------------------
CIPHER_SUITES = {
    0x1301: ("TLS_AES_128_GCM_SHA256", 128),
    0x1302: ("TLS_AES_256_GCM_SHA384", 256),
    0x1303: ("TLS_CHACHA20_POLY1305_SHA256", 256),
    0x1304: ("TLS_AES_128_CCM_SHA256", 128),
    0x1305: ("TLS_AES_128_CCM_8_SHA256", 128),
}


def cipher_name(code: int) -> str:
    e = CIPHER_SUITES.get(code)
    return e[0] if e else f"unknown(0x{code:04X})"


def cipher_strength(code: int):
    e = CIPHER_SUITES.get(code)
    return e[1] if e else None


# --------------------------------------------------------------------------
# SSH key exchange algorithm names (RFC 4253 name-lists, cleartext in KEXINIT).
# --------------------------------------------------------------------------
SSH_KEX = {
    "mlkem768x25519-sha256": KexClass.HYBRID_PQ,
    "mlkem768nistp256-sha256": KexClass.HYBRID_PQ,
    "mlkem1024nistp384-sha384": KexClass.HYBRID_PQ,
    "sntrup761x25519-sha512": KexClass.HYBRID_PQ,
    "sntrup761x25519-sha512@openssh.com": KexClass.HYBRID_PQ,
    "sntrup4591761x25519-sha512@tinyssh.org": KexClass.OBSOLETE_PQ,
    "ecdh-nistp256-kyber-512r3-sha256-d00@openquantumsafe.org": KexClass.OBSOLETE_PQ,
    "x25519-kyber-512r3-sha256-d00@amazon.com": KexClass.OBSOLETE_PQ,
    "curve25519-sha256": KexClass.CLASSICAL,
    "curve25519-sha256@libssh.org": KexClass.CLASSICAL,
    "ecdh-sha2-nistp256": KexClass.CLASSICAL,
    "ecdh-sha2-nistp384": KexClass.CLASSICAL,
    "ecdh-sha2-nistp521": KexClass.CLASSICAL,
    "diffie-hellman-group-exchange-sha256": KexClass.CLASSICAL,
    "diffie-hellman-group14-sha256": KexClass.CLASSICAL,
    "diffie-hellman-group16-sha512": KexClass.CLASSICAL,
    "diffie-hellman-group18-sha512": KexClass.CLASSICAL,
    "diffie-hellman-group14-sha1": KexClass.CLASSICAL,
    "diffie-hellman-group1-sha1": KexClass.CLASSICAL,
}

# Extension / non-kex markers that appear inside SSH kex name-lists.
SSH_KEX_PSEUDO = ("ext-info-c", "ext-info-s", "kex-strict-c-v00@openssh.com",
                  "kex-strict-s-v00@openssh.com")


def ssh_kex_class(name: str) -> KexClass:
    return SSH_KEX.get(name, KexClass.UNKNOWN)
