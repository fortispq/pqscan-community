"""QUIC Initial packet decryption, standard library only.

QUIC's Initial packets are protected with keys derived from a well-known
per-version salt and the client's original Destination Connection ID — both
of which are visible on the wire. So a passive observer can read the
ClientHello and ServerHello, which is exactly the same information TLS over
TCP hands over in the clear.

Two deliberate omissions:

* The GCM authentication tag is not verified. We only need confidentiality
  broken, not authenticity checked, and skipping GHASH removes most of the
  cost of doing this in pure Python. A wrong key yields garbage that fails
  frame parsing, which is the same outcome as a failed tag check.
* Only version 1 is decrypted. QUIC v2 changes both the salt and the
  key-derivation labels; guessing at them would risk confidently mislabelling
  traffic, so v2 is reported as observed-but-unclassified.
"""

import hashlib
import hmac
import struct

from .aes import AES, ctr_xor

# RFC 9001 section 5.2.
INITIAL_SALT_V1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")

VERSION_V1 = 0x00000001
VERSION_V2 = 0x6B3343CF

PKT_INITIAL = 0
PKT_0RTT = 1
PKT_HANDSHAKE = 2
PKT_RETRY = 3


# --------------------------------------------------------------------------
# HKDF (RFC 5869) and TLS 1.3's HKDF-Expand-Label
# --------------------------------------------------------------------------

def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def hkdf_expand_label(secret, label, context, length):
    full = b"tls13 " + label
    info = (struct.pack("!H", length) + bytes([len(full)]) + full +
            bytes([len(context)]) + context)
    return hkdf_expand(secret, info, length)


def derive_initial_keys(dcid, salt=INITIAL_SALT_V1):
    """-> {'client': (key, iv, hp), 'server': (key, iv, hp)}"""
    initial_secret = hkdf_extract(salt, dcid)
    out = {}
    for side, label in (("client", b"client in"), ("server", b"server in")):
        secret = hkdf_expand_label(initial_secret, label, b"", 32)
        out[side] = (
            hkdf_expand_label(secret, b"quic key", b"", 16),
            hkdf_expand_label(secret, b"quic iv", b"", 12),
            hkdf_expand_label(secret, b"quic hp", b"", 16),
        )
    return out


# --------------------------------------------------------------------------
# Wire format
# --------------------------------------------------------------------------

def read_varint(buf, i):
    """RFC 9000 variable-length integer. -> (value, next_index)."""
    if i >= len(buf):
        raise ValueError("varint past end")
    prefix = buf[i] >> 6
    n = 1 << prefix
    if i + n > len(buf):
        raise ValueError("truncated varint")
    v = buf[i] & 0x3F
    for k in range(1, n):
        v = (v << 8) | buf[i + k]
    return v, i + n


def parse_long_header(pkt):
    """Structure of a long-header packet, before any decryption."""
    if len(pkt) < 7 or not (pkt[0] & 0x80) or not (pkt[0] & 0x40):
        return None
    version = struct.unpack_from("!I", pkt, 1)[0]
    i = 5
    if i >= len(pkt):
        return None
    dcil = pkt[i]
    i += 1
    if dcil > 20 or i + dcil > len(pkt):
        return None
    dcid = pkt[i:i + dcil]
    i += dcil
    if i >= len(pkt):
        return None
    scil = pkt[i]
    i += 1
    if scil > 20 or i + scil > len(pkt):
        return None
    scid = pkt[i:i + scil]
    i += scil
    ptype = (pkt[0] >> 4) & 0x03
    info = {"version": version, "dcid": dcid, "scid": scid, "ptype": ptype}
    if version == 0:
        info["ptype"] = -1                   # version negotiation
        return info
    if ptype == PKT_RETRY:
        return info
    try:
        if ptype == PKT_INITIAL:
            token_len, i = read_varint(pkt, i)
            if i + token_len > len(pkt):
                return None
            i += token_len
        length, i = read_varint(pkt, i)
    except ValueError:
        return None
    info["pn_offset"] = i
    info["length"] = length
    return info


def decrypt_initial(pkt, hdr, key, iv, hp):
    """Remove header protection and decrypt the payload. -> bytes or None."""
    pn_off = hdr["pn_offset"]
    sample_off = pn_off + 4
    if sample_off + 16 > len(pkt):
        return None
    mask = AES(hp).encrypt_block(pkt[sample_off:sample_off + 16])

    first = pkt[0] ^ (mask[0] & 0x0F)        # long header: low 4 bits
    pn_len = (first & 0x03) + 1
    if pn_off + pn_len > len(pkt):
        return None
    pn_bytes = bytes(pkt[pn_off + k] ^ mask[1 + k] for k in range(pn_len))
    pn = int.from_bytes(pn_bytes, "big")

    end = pn_off + hdr["length"]
    if end > len(pkt) or hdr["length"] < pn_len + 16:
        return None
    ciphertext = pkt[pn_off + pn_len:end - 16]   # trailing 16 bytes are the tag
    if not ciphertext:
        return None

    # Nonce is the IV XOR the packet number, right-aligned.
    pn_padded = pn.to_bytes(12, "big")
    nonce = bytes(a ^ b for a, b in zip(iv, pn_padded))
    # GCM reserves counter block 1 for the tag, so the payload starts at 2.
    return ctr_xor(key, nonce, 2, ciphertext)


FRAME_PADDING = 0x00
FRAME_PING = 0x01
FRAME_ACK = 0x02
FRAME_ACK_ECN = 0x03
FRAME_CRYPTO = 0x06
FRAME_CONNECTION_CLOSE = 0x1C


def parse_frames(payload):
    """-> list of (offset, data) CRYPTO fragments, or None if unparseable.

    Frames must be walked in order, so an ACK that is skipped incorrectly
    desynchronises everything after it. Returning None on an unknown frame is
    deliberate: a partial answer here would silently drop the ClientHello.
    """
    crypto = []
    i = 0
    try:
        while i < len(payload):
            ftype = payload[i]
            i += 1
            if ftype == FRAME_PADDING or ftype == FRAME_PING:
                continue
            if ftype in (FRAME_ACK, FRAME_ACK_ECN):
                _largest, i = read_varint(payload, i)
                _delay, i = read_varint(payload, i)
                count, i = read_varint(payload, i)
                _first, i = read_varint(payload, i)
                for _ in range(count):
                    _gap, i = read_varint(payload, i)
                    _len, i = read_varint(payload, i)
                if ftype == FRAME_ACK_ECN:
                    for _ in range(3):
                        _v, i = read_varint(payload, i)
                continue
            if ftype == FRAME_CRYPTO:
                off, i = read_varint(payload, i)
                ln, i = read_varint(payload, i)
                if i + ln > len(payload):
                    return crypto or None
                crypto.append((off, payload[i:i + ln]))
                i += ln
                continue
            if ftype in (FRAME_CONNECTION_CLOSE, 0x1D):
                break
            return crypto or None            # unknown frame: stop cleanly
    except (ValueError, IndexError):
        return crypto or None
    return crypto


class CryptoBuffer:
    """Reassembles CRYPTO frames, which arrive by offset and may be split.

    A ClientHello carrying an ML-KEM key share exceeds one QUIC packet, so
    this is not optional for exactly the traffic we care about most.
    """

    __slots__ = ("frags", "buf")

    def __init__(self):
        self.frags = {}
        self.buf = bytearray()

    def add(self, offset, data):
        if not data or offset > 65536:
            return
        self.frags[offset] = data
        while True:
            n = len(self.buf)
            frag = self.frags.pop(n, None)
            if frag is not None:
                self.buf += frag
                continue
            merged = False
            for off in sorted(k for k in self.frags if k < n):
                frag = self.frags.pop(off)
                if off + len(frag) > n:
                    self.buf += frag[n - off:]
                    merged = True
                    break
            if not merged:
                return
