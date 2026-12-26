"""Minimal, dependency-free TLS record + handshake parser.

Only what is needed to decide "is this connection post-quantum": the
ClientHello offer set and the ServerHello / HelloRetryRequest selection.
Everything after the ServerHello in TLS 1.3 is encrypted and is not parsed.
"""

import struct
from dataclasses import dataclass, field

from .registry import GREASE_VALUES

# ServerHello.random sentinel that marks a HelloRetryRequest (RFC 8446 4.1.3):
# SHA-256("HelloRetryRequest").
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

CT_ALERT = 0x15
CT_HANDSHAKE = 0x16

HS_CLIENT_HELLO = 1
HS_SERVER_HELLO = 2

EXT_SERVER_NAME = 0x0000
EXT_SUPPORTED_GROUPS = 0x000A
EXT_SIG_ALGS = 0x000D
EXT_ALPN = 0x0010
EXT_SIG_ALGS_CERT = 0x0032
EXT_PRE_SHARED_KEY = 0x0029
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_PSK_KEX_MODES = 0x002D
EXT_EARLY_DATA = 0x002A
EXT_KEY_SHARE = 0x0033


class Truncated(Exception):
    """Not enough bytes yet — caller should wait for more of the stream."""


class Malformed(Exception):
    pass


class _R:
    """Bounds-checked big-endian reader."""

    __slots__ = ("b", "i")

    def __init__(self, b, i=0):
        self.b, self.i = b, i

    def need(self, n):
        if self.i + n > len(self.b):
            raise Truncated(f"need {n} at {self.i}, have {len(self.b) - self.i}")

    def u8(self):
        self.need(1)
        v = self.b[self.i]
        self.i += 1
        return v

    def u16(self):
        self.need(2)
        v = struct.unpack_from("!H", self.b, self.i)[0]
        self.i += 2
        return v

    def u24(self):
        self.need(3)
        v = int.from_bytes(self.b[self.i:self.i + 3], "big")
        self.i += 3
        return v

    def raw(self, n):
        self.need(n)
        v = self.b[self.i:self.i + n]
        self.i += n
        return v

    def vec(self, lenbytes):
        n = {1: self.u8, 2: self.u16, 3: self.u24}[lenbytes]()
        return self.raw(n)

    @property
    def left(self):
        return len(self.b) - self.i


def _u16_list(blob):
    if len(blob) % 2:
        raise Malformed("odd-length uint16 vector")
    return list(struct.unpack("!%dH" % (len(blob) // 2), blob))


def _parse_extensions(r):
    """Return {ext_type: raw_bytes}. Duplicates keep the first occurrence."""
    exts = {}
    if r.left == 0:
        return exts
    body = _R(r.vec(2))
    while body.left:
        etype = body.u16()
        data = body.vec(2)
        exts.setdefault(etype, data)
    return exts


@dataclass
class ClientHello:
    sni: str | None = None
    legacy_version: int = 0
    is_dtls: bool = False
    cookie: bytes = b""
    versions: list = field(default_factory=list)
    cipher_suites: list = field(default_factory=list)
    supported_groups: list = field(default_factory=list)
    key_share_groups: list = field(default_factory=list)
    sig_algs: list = field(default_factory=list)
    sig_algs_cert: list = field(default_factory=list)
    alpn: list = field(default_factory=list)
    psk_offered: bool = False
    psk_modes: list = field(default_factory=list)
    early_data: bool = False
    ja3_like: str = ""


@dataclass
class ServerHello:
    is_hrr: bool = False
    legacy_version: int = 0
    version: int = 0            # from supported_versions if present
    cipher_suite: int = 0
    selected_group: int | None = None
    psk_selected: bool = False


def parse_client_hello(body: bytes, dtls: bool = False) -> ClientHello:
    """Parse a ClientHello body.

    DTLS reuses the TLS ClientHello with one addition: a cookie vector after
    legacy_session_id (RFC 6347 4.2.1), used for the return-routability
    check. Parsing a DTLS hello with the TLS layout reads the cookie length
    as the start of cipher_suites and fails a few bytes later, so the caller
    has to say which it has.
    """
    r = _R(body)
    ch = ClientHello()
    ch.legacy_version = r.u16()
    ch.is_dtls = dtls
    r.raw(32)                    # random
    r.vec(1)                     # legacy_session_id
    if dtls:
        ch.cookie = r.vec(1)     # DTLS only
    ch.cipher_suites = [c for c in _u16_list(r.vec(2)) if c not in GREASE_VALUES]
    r.vec(1)                     # legacy_compression_methods
    exts = _parse_extensions(r)

    if EXT_SUPPORTED_VERSIONS in exts:
        sv = _R(exts[EXT_SUPPORTED_VERSIONS])
        ch.versions = [v for v in _u16_list(sv.vec(1)) if v not in GREASE_VALUES]
    if EXT_SUPPORTED_GROUPS in exts:
        sg = _R(exts[EXT_SUPPORTED_GROUPS])
        ch.supported_groups = [g for g in _u16_list(sg.vec(2))
                               if g not in GREASE_VALUES]
    if EXT_KEY_SHARE in exts:
        ks = _R(exts[EXT_KEY_SHARE])
        shares = _R(ks.vec(2))
        while shares.left:
            g = shares.u16()
            shares.vec(2)
            if g not in GREASE_VALUES:
                ch.key_share_groups.append(g)
    if EXT_SIG_ALGS in exts:
        sa = _R(exts[EXT_SIG_ALGS])
        ch.sig_algs = [s for s in _u16_list(sa.vec(2)) if s not in GREASE_VALUES]
    if EXT_SIG_ALGS_CERT in exts:
        sa = _R(exts[EXT_SIG_ALGS_CERT])
        ch.sig_algs_cert = [s for s in _u16_list(sa.vec(2))
                            if s not in GREASE_VALUES]
    if EXT_SERVER_NAME in exts:
        sn = _R(exts[EXT_SERVER_NAME])
        lst = _R(sn.vec(2))
        while lst.left:
            ntype = lst.u8()
            name = lst.vec(2)
            if ntype == 0 and name:
                # The idna codec rejects error handlers, so decode as ASCII
                # and only then attempt punycode conversion.
                ch.sni = name.decode("ascii", "replace")
                if "xn--" in ch.sni:
                    try:
                        ch.sni = name.decode("idna")
                    except (UnicodeError, ValueError):
                        pass
                break
    if EXT_ALPN in exts:
        al = _R(exts[EXT_ALPN])
        lst = _R(al.vec(2))
        while lst.left:
            ch.alpn.append(lst.vec(1).decode("ascii", "replace"))
    if EXT_PSK_KEX_MODES in exts:
        pm = _R(exts[EXT_PSK_KEX_MODES])
        ch.psk_modes = list(pm.vec(1))
    ch.psk_offered = EXT_PRE_SHARED_KEY in exts
    ch.early_data = EXT_EARLY_DATA in exts

    ext_ids = [e for e in exts if e not in GREASE_VALUES]
    ch.ja3_like = "%d,%s,%s,%s" % (
        ch.legacy_version,
        "-".join(map(str, ch.cipher_suites)),
        "-".join(map(str, ext_ids)),
        "-".join(map(str, ch.supported_groups)),
    )
    return ch


def parse_server_hello(body: bytes) -> ServerHello:
    r = _R(body)
    sh = ServerHello()
    sh.legacy_version = r.u16()
    random = r.raw(32)
    sh.is_hrr = random == HRR_RANDOM
    r.vec(1)                     # legacy_session_id_echo
    sh.cipher_suite = r.u16()
    r.u8()                       # legacy_compression_method
    exts = _parse_extensions(r)

    sh.version = sh.legacy_version
    if EXT_SUPPORTED_VERSIONS in exts:
        sh.version = _R(exts[EXT_SUPPORTED_VERSIONS]).u16()
    if EXT_KEY_SHARE in exts:
        ks = _R(exts[EXT_KEY_SHARE])
        # HelloRetryRequest carries only the selected group; a real
        # ServerHello carries a full KeyShareEntry.
        sh.selected_group = ks.u16()
    sh.psk_selected = EXT_PRE_SHARED_KEY in exts
    return sh


def iter_handshake(buf: bytes):
    """Yield (msg_type, body) from a concatenated handshake byte stream.

    Stops silently at the first incomplete message.
    """
    r = _R(buf)
    while r.left >= 4:
        save = r.i
        mtype = r.u8()
        mlen = r.u24()
        if r.left < mlen:
            r.i = save
            return
        yield mtype, r.raw(mlen)


def defragment_records(buf: bytes):
    """Split a raw TCP payload into (handshake_bytes, alerts, consumed).

    TLS handshake messages may span records and records may span TCP
    segments, so handshake payloads are concatenated before parsing.
    """
    hs = bytearray()
    alerts = []
    r = _R(buf)
    consumed = 0
    while r.left >= 5:
        save = r.i
        ctype = r.u8()
        r.u16()                  # legacy record version
        try:
            payload = r.vec(2)
        except Truncated:
            r.i = save
            break
        if ctype == CT_HANDSHAKE:
            hs += payload
        elif ctype == CT_ALERT and len(payload) >= 2:
            alerts.append((payload[0], payload[1]))
        consumed = r.i
    return bytes(hs), alerts, consumed


def looks_like_tls(buf: bytes) -> bool:
    return (len(buf) >= 3 and buf[0] in (CT_HANDSHAKE, CT_ALERT)
            and buf[1] == 0x03 and buf[2] <= 0x04)
