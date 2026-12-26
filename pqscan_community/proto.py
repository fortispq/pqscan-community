"""Non-TLS, non-SSH protocol handlers.

These are single-datagram handshakes, so unlike TLS and SSH they need no
stream reassembly: one packet in, one verdict out.

IKEv2 codepoints follow RFC 9370 (Additional Key Exchange transform types
6-12, sharing the Transform Type 4 ID registry) and
draft-ietf-ipsecme-ikev2-mlkem (ML-KEM-512/768/1024 as key exchange method
identifiers 35, 36, 37).
"""

import struct

from .registry import KexClass

# --------------------------------------------------------------------------
# IKEv2
# --------------------------------------------------------------------------
IKE_SA_INIT = 34
IKE_INTERMEDIATE = 43
PAYLOAD_SA = 33
TRANSFORM_KE = 4
ADDKE_TYPES = frozenset(range(6, 13))       # ADDKE1..ADDKE7

IKE_KE_METHODS = {
    0: ("NONE", KexClass.UNKNOWN),
    1: ("MODP-768", KexClass.CLASSICAL),
    2: ("MODP-1024", KexClass.CLASSICAL),
    5: ("MODP-1536", KexClass.CLASSICAL),
    14: ("MODP-2048", KexClass.CLASSICAL),
    15: ("MODP-3072", KexClass.CLASSICAL),
    16: ("MODP-4096", KexClass.CLASSICAL),
    17: ("MODP-6144", KexClass.CLASSICAL),
    18: ("MODP-8192", KexClass.CLASSICAL),
    19: ("ECP-256", KexClass.CLASSICAL),
    20: ("ECP-384", KexClass.CLASSICAL),
    21: ("ECP-521", KexClass.CLASSICAL),
    31: ("curve25519", KexClass.CLASSICAL),
    32: ("curve448", KexClass.CLASSICAL),
    35: ("ml-kem-512", KexClass.PURE_PQ),
    36: ("ml-kem-768", KexClass.PURE_PQ),
    37: ("ml-kem-1024", KexClass.PURE_PQ),
}


def ike_method(mid):
    e = IKE_KE_METHODS.get(mid)
    return e[0] if e else f"ke-{mid}"


def ike_is_pq(mid):
    e = IKE_KE_METHODS.get(mid)
    return bool(e) and e[1] in (KexClass.PURE_PQ, KexClass.HYBRID_PQ)


def parse_ikev2(data):
    """-> dict with exchange type and (transform_type, id) pairs, or None.

    Handles both the bare UDP/500 form and the UDP/4500 form, which prefixes
    a four-byte zero non-ESP marker.
    """
    if len(data) >= 4 and data[:4] == b"\x00\x00\x00\x00":
        data = data[4:]                      # non-ESP marker
    if len(data) < 28:
        return None
    (spi_i, spi_r, nxt, ver, exch, flags, msgid, length) = struct.unpack(
        "!8s8sBBBBII", data[:28])
    if (ver >> 4) != 2:                      # IKEv2 major version
        return None
    if exch not in (IKE_SA_INIT, IKE_INTERMEDIATE):
        return None
    if length < 28 or length > 65535:
        return None

    out = {"exchange": exch, "initiator": bool(flags & 0x08),
           "transforms": [], "spi_i": spi_i.hex()}
    i, ptype = 28, nxt
    while ptype != 0 and i + 4 <= len(data):
        _next, _crit, plen = struct.unpack_from("!BBH", data, i)
        if plen < 4 or i + plen > len(data):
            break
        if ptype == PAYLOAD_SA:
            out["transforms"] += _parse_sa(data[i + 4:i + plen])
        i += plen
        ptype = _next
    return out


def _parse_sa(body):
    """Walk proposals and return (transform_type, transform_id) pairs."""
    transforms = []
    i = 0
    while i + 8 <= len(body):
        _last, _res, plen, _num, _proto, spi_size, ntrans = struct.unpack_from(
            "!BBHBBBB", body, i)
        if plen < 8 or i + plen > len(body):
            break
        j = i + 8 + spi_size
        for _ in range(ntrans):
            if j + 8 > i + plen:
                break
            _tlast, _tres, tlen, ttype, _tres2, tid = struct.unpack_from(
                "!BBHBBH", body, j)
            if tlen < 8:
                break
            transforms.append((ttype, tid))
            j += tlen
        i += plen
    return transforms


# --------------------------------------------------------------------------
# WireGuard (protocol.pdf section 5.4)
# --------------------------------------------------------------------------
WG_TYPES = {1: ("handshake initiation", 148), 2: ("handshake response", 92),
            3: ("cookie reply", 64)}


def parse_wireguard(data):
    if len(data) < 4 or data[0] not in WG_TYPES:
        return None
    if data[1:4] != b"\x00\x00\x00":         # three reserved zero bytes
        return None
    name, expect = WG_TYPES[data[0]]
    if len(data) != expect:
        return None
    return {"type": data[0], "name": name}


# --------------------------------------------------------------------------
# QUIC — presence only
# --------------------------------------------------------------------------
QUIC_VERSIONS = {
    0x00000001: "v1", 0x6b3343cf: "v2",
    0xff00001d: "draft-29", 0xfaceb002: "Q046",
}


def parse_quic_initial(data):
    """Detect a QUIC long-header Initial packet without decrypting it.

    The ClientHello lives in a CRYPTO frame protected with a key derived from
    the version salt and the destination connection ID. Recovering it needs
    AES for header protection and AEAD, which the standard library does not
    provide — so this reports presence and stops there rather than guessing.
    """
    if len(data) < 7:
        return None
    if not (data[0] & 0x80):                 # long header bit
        return None
    if (data[0] & 0x40) == 0:                # fixed bit, set in v1/v2
        return None
    version = struct.unpack_from("!I", data, 1)[0]
    if version == 0:
        return {"version": 0, "name": "version negotiation", "kind": "vneg"}
    dcid_len = data[5]
    if dcid_len > 20 or 6 + dcid_len > len(data):
        return None
    ptype = (data[0] >> 4) & 0x03
    kinds = {0: "Initial", 1: "0-RTT", 2: "Handshake", 3: "Retry"}
    return {"version": version,
            "name": QUIC_VERSIONS.get(version, f"0x{version:08x}"),
            "kind": kinds.get(ptype, "?"),
            "dcid": data[6:6 + dcid_len].hex()}


# --------------------------------------------------------------------------
# Link-layer: EAPOL (802.1X) and MACsec
# --------------------------------------------------------------------------
ETH_EAPOL = 0x888E
ETH_MACSEC = 0x88E5

EAPOL_TYPES = {0: "EAP-Packet", 1: "Start", 2: "Logoff", 3: "Key",
               5: "MKA"}


def parse_eapol(data):
    if len(data) < 4 or data[0] not in (1, 2, 3):    # protocol version
        return None
    return {"eapol_type": EAPOL_TYPES.get(data[1], str(data[1]))}
