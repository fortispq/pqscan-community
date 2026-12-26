"""Protocol handlers: the extension point.

A handler owns one protocol. It says which ports it wants (those feed the
kernel BPF filter automatically), decides whether a packet or stream is
its business, and returns a Finding when it has an answer.

To add your own protocol, drop a file somewhere and list it under
`[capture] handler_modules` in the config:

    from pqscan.handlers import DatagramHandler, register_datagram
    from pqscan.classify import Finding, NO_PQ, PQ_OK
    from pqscan.registry import KexClass

    @register_datagram
    class MyProtoHandler(DatagramHandler):
        name = "myproto"
        udp_ports = (9999,)

        def matches(self, pkt):
            return pkt.payload[:4] == b"MYPR"

        def classify(self, pkt):
            if not self.once(("myproto", pkt.src, pkt.dst), pkt.ts):
                return None
            suite = pkt.payload[4]
            f = Finding(proto=self.name, src=pkt.src_ep, dst=pkt.dst_ep)
            f.selected_group = f"suite-{suite}"
            if suite >= 0x80:
                f.verdict, f.kex_class = PQ_OK, KexClass.HYBRID_PQ.value
            else:
                f.verdict, f.kex_class = NO_PQ, KexClass.CLASSICAL.value
                f.blocker = "both"
            return f

Nothing else changes: the port is added to the BPF filter, findings land in
the same store, and the dashboard, graph and policy engine treat it like any
built-in protocol.
"""

import importlib.util
import os
import sys
import time
from dataclasses import dataclass, field

from . import classify
from . import dtls, proto, quic
from .registry import KexClass
from .classify import (Finding, NO_PQ, UNKNOWN, classify_tls)
from .registry import KexClass
from .tlsparse import (iter_handshake, looks_like_tls,
                       parse_client_hello, parse_server_hello)

WINDOW = 30.0

# Runtime switches a deployment may need to turn off. Kept here rather than
# threaded through every constructor because handlers are registered by
# decorator at import time, before any config is read.
OPTIONS = {
    # QUIC Initial packets are decrypted with keys derived from the version
    # salt and the client's connection ID, both of which travel in the clear.
    # No secret is involved and no application data is readable. Even so,
    # some environments forbid any decryption on principle, so it is a knob.
    "decrypt_quic": True,
}


def set_options(**kw):
    for k, v in kw.items():
        if k in OPTIONS:
            OPTIONS[k] = v
    return dict(OPTIONS)


@dataclass
class Packet:
    """One datagram, with just enough context to decide direction."""
    src: str
    dst: str
    sport: int
    dport: int
    payload: bytes
    ts: float = field(default_factory=time.time)

    @staticmethod
    def _ep(host, port):
        # Bracket IPv6 so 'addr:port' cannot be misread as part of the
        # address later; an unbracketed form defeats port stripping and
        # every connection then becomes its own finding.
        return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"

    @property
    def src_ep(self):
        return self._ep(self.src, self.sport)

    @property
    def dst_ep(self):
        return self._ep(self.dst, self.dport)

    def conn_key(self):
        """Direction-independent identity for this exchange."""
        a, b = (self.src, self.sport), (self.dst, self.dport)
        return (a, b) if a <= b else (b, a)


class _Base:
    name = ""
    udp_ports = ()
    tcp_ports = ()
    ethertypes = ()
    # How many payload bytes this handler may see, per packet (datagrams) or
    # per direction (streams). The native sensor copies no more than this
    # out of the kernel ring, and both sensors truncate to it before calling
    # the handler. Handshake protocols need their whole first message; a
    # handler for an application protocol should ask only for its header.
    peek_bytes = 2048
    # True for handlers that look at an application protocol rather than a
    # key exchange. [capture] metadata_only = true disables them.
    application_layer = False

    def __init__(self):
        self._seen = {}

    def once(self, key, ts=None, window=WINDOW):
        """True the first time a key appears inside the window.

        Datagram protocols retransmit, so without this one WireGuard peer
        produces a finding per packet.
        """
        now = ts or time.time()
        prev = self._seen.get(key)
        if prev is not None and now - prev < window:
            return False
        if len(self._seen) > 4096:
            cutoff = now - window
            self._seen = {k: t for k, t in self._seen.items() if t > cutoff}
        self._seen[key] = now
        return True


class DatagramHandler(_Base):
    """One packet in, at most one Finding out. Handlers keep their own state."""

    def matches(self, pkt: Packet) -> bool:
        raise NotImplementedError

    def classify(self, pkt: Packet):
        raise NotImplementedError


class StreamHandler(_Base):
    """Reassembled TCP streams. Called with whatever has arrived so far."""

    def matches(self, c2s: bytes, s2c: bytes) -> bool:
        raise NotImplementedError

    def classify(self, c2s: bytes, s2c: bytes, src: str, dst: str):
        """Return a Finding, or None if the handshake is still incomplete."""
        raise NotImplementedError


# The registry holds classes, not instances. Handlers are stateful — QUIC
# tracks connections, and every handler carries a dedup window — so sharing
# one instance across sensors makes the second sensor inherit the first's
# memory. Analysing two capture files in one process would then silently
# drop findings from the second, which looks like a parser bug and is not.
_DATAGRAM = []
_STREAM = []


def register_datagram(cls):
    _DATAGRAM.append(cls)
    return cls


def register_stream(cls):
    _STREAM.append(cls)
    return cls


def disabled(capture_cfg):
    """Handler names switched off by [capture] disable_handlers, plus every
    application-layer handler when [capture] metadata_only is set."""
    off = {h.lower() for h in (capture_cfg or {}).get("disable_handlers", [])}
    if (capture_cfg or {}).get("metadata_only"):
        off |= {c.name.lower() for c in registered_classes() if c.application_layer}
    return off


def peek_packet(h, pkt):
    """The packet as handler h may see it."""
    if len(pkt.payload) <= h.peek_bytes:
        return pkt
    return Packet(src=pkt.src, dst=pkt.dst, sport=pkt.sport, dport=pkt.dport,
                  payload=pkt.payload[:h.peek_bytes], ts=pkt.ts)


def datagram_handlers():
    """Fresh instances per call; each Sensor gets its own state."""
    return [cls() for cls in _DATAGRAM]


def stream_handlers():
    return [cls() for cls in _STREAM]


def registered_classes():
    return list(_DATAGRAM) + list(_STREAM)


def all_udp_ports():
    return {p for cls in _DATAGRAM for p in cls.udp_ports}


def all_tcp_ports():
    return {p for cls in _STREAM for p in cls.tcp_ports}


def all_ethertypes():
    return {e for cls in _DATAGRAM + _STREAM for e in cls.ethertypes}


HANDLER_ENTRY_POINT_GROUP = "pqscan.handlers"


def load_handler_plugins(names):
    """Load installed handler packages the operator enabled by name.

    A package advertises its handler class under the ``pqscan.handlers``
    entry-point group. Installing it does nothing on its own: only names
    listed in ``[capture] handler_plugins`` are imported, because importing
    runs the package's code inside the sensor with the sensor's rights.
    Returns ``[(name, class)]`` for those that loaded.
    """
    import importlib.metadata
    loaded = []
    for name in names or ():
        found = list(importlib.metadata.entry_points(group=HANDLER_ENTRY_POINT_GROUP, name=name))
        if len(found) != 1:
            print(f"# handler plugin {name!r}: {len(found)} installed entry points "
                  "with that name; expected exactly one", file=sys.stderr)
            continue
        try:
            cls = found[0].load()
        except Exception as e:                # noqa: BLE001
            print(f"# handler plugin {name!r} failed to load: "
                  f"{type(e).__name__}: {e}", file=sys.stderr)
            continue
        if isinstance(cls, type) and issubclass(cls, DatagramHandler):
            registry = _DATAGRAM
        elif isinstance(cls, type) and issubclass(cls, StreamHandler):
            registry = _STREAM
        else:
            print(f"# handler plugin {name!r} is not a DatagramHandler or "
                  "StreamHandler subclass; ignored", file=sys.stderr)
            continue
        # The class may already have registered itself with the decorator.
        if cls not in registry:
            registry.append(cls)
        loaded.append((name, cls))
    return loaded


def load_handler_modules(paths):
    """Import user handler files so their decorators register them."""
    loaded = []
    for path in paths or ():
        path = os.path.expanduser(path)
        if not os.path.isfile(path):
            print(f"# handler module not found: {path}", file=sys.stderr)
            continue
        modname = "pqscan_handler_" + os.path.basename(path).rsplit(".", 1)[0]
        spec = importlib.util.spec_from_file_location(modname, path)
        if spec is None or spec.loader is None:
            continue
        module = importlib.util.module_from_spec(spec)
        sys.modules[modname] = module
        try:
            spec.loader.exec_module(module)
            loaded.append(path)
        except Exception as e:                # noqa: BLE001
            print(f"# handler module {path} failed to load: "
                  f"{type(e).__name__}: {e}", file=sys.stderr)
    return loaded


# ==========================================================================
# Built-in datagram handlers
# ==========================================================================

@register_datagram
class IkeV2Handler(DatagramHandler):
    name = "ikev2"
    udp_ports = (500, 4500)

    def matches(self, pkt):
        return (pkt.sport in self.udp_ports or pkt.dport in self.udp_ports)

    def classify(self, pkt):
        info = proto.parse_ikev2(pkt.payload)
        if not info or not info["transforms"]:
            return None
        if not self.once((self.name, pkt.src, pkt.dst), pkt.ts):
            return None
        return classify.classify_ikev2(info, pkt.src_ep, pkt.dst_ep)


@register_datagram
class WireGuardHandler(DatagramHandler):
    name = "wireguard"
    udp_ports = (51820,)

    def matches(self, pkt):
        return proto.parse_wireguard(pkt.payload) is not None

    def classify(self, pkt):
        info = proto.parse_wireguard(pkt.payload)
        if not info or info["type"] != 1:     # only the initiation
            return None
        if not self.once((self.name, pkt.src, pkt.dst), pkt.ts):
            return None
        return classify.classify_wireguard(info, pkt.src_ep, pkt.dst_ep)


class _QuicConn:
    __slots__ = ("odcid", "keys", "client", "server", "ts", "done",
                 "version", "client_ep", "server_ep")

    def __init__(self, ts):
        self.client_ep = self.server_ep = ""
        self.odcid = None
        self.keys = None
        self.client = quic.CryptoBuffer()
        self.server = quic.CryptoBuffer()
        self.ts = ts
        self.done = False
        self.version = None


@register_datagram
class QuicHandler(DatagramHandler):
    """Decrypts QUIC Initial packets and classifies the TLS handshake inside.

    The keys come from the version salt and the client's original Destination
    Connection ID, both in the clear, so this needs no secrets — it recovers
    exactly what TLS over TCP would have shown in plaintext.
    """

    name = "quic"
    udp_ports = (443, 8443, 784, 853)

    def __init__(self):
        super().__init__()
        self.conns = {}

    def matches(self, pkt):
        return (len(pkt.payload) >= 7 and (pkt.payload[0] & 0xC0) == 0xC0)

    def _expire(self, now):
        if len(self.conns) < 2048:
            return
        for k, c in list(self.conns.items()):
            if now - c.ts > WINDOW:
                del self.conns[k]

    def classify(self, pkt):
        hdr = quic.parse_long_header(pkt.payload)
        if hdr is None:
            return None
        self._expire(pkt.ts)

        key = pkt.conn_key()
        conn = self.conns.get(key)
        if conn is None:
            conn = self.conns[key] = _QuicConn(pkt.ts)
        conn.ts = pkt.ts
        if conn.done:
            return None

        if not OPTIONS["decrypt_quic"]:
            # Presence only. The blind spot stays visible in the numbers
            # rather than being silently dropped.
            if not self.once(("quic-nodecrypt", pkt.src, pkt.dst), pkt.ts):
                return None
            conn.done = True
            f = classify.classify_quic({"name": "v1"}, pkt.src_ep, pkt.dst_ep)
            f.notes = ["QUIC observed; decryption disabled by configuration, "
                       "so the handshake inside was not classified"]
            return f

        if hdr["version"] != quic.VERSION_V1:
            # v2 and the draft versions change the salt and the derivation
            # labels; say so rather than mislabel the traffic.
            if not self.once(("quic-other", pkt.src, pkt.dst), pkt.ts):
                return None
            conn.done = True
            name = ("v2" if hdr["version"] == quic.VERSION_V2
                    else f"0x{hdr['version']:08x}")
            return classify.classify_quic({"name": name}, pkt.src_ep,
                                          pkt.dst_ep)

        if hdr["ptype"] != quic.PKT_INITIAL:
            return None

        to_server = pkt.dport in self.udp_ports and \
            pkt.sport not in self.udp_ports
        if conn.odcid is None:
            if not to_server:
                return None                   # need the client's first DCID
            conn.odcid = hdr["dcid"]
            conn.keys = quic.derive_initial_keys(conn.odcid)
            # Record who is who now: the finding is usually emitted on the
            # server's packet, and reporting server -> client would invert
            # every QUIC row in the table.
            conn.client_ep, conn.server_ep = pkt.src_ep, pkt.dst_ep
        if conn.keys is None:
            return None

        side = "client" if to_server else "server"
        k, iv, hp = conn.keys[side]
        payload = quic.decrypt_initial(pkt.payload, hdr, k, iv, hp)
        if payload is None:
            return None
        frames = quic.parse_frames(payload)
        if not frames:
            return None
        buf = conn.client if to_server else conn.server
        for off, data in frames:
            buf.add(off, data)

        ch = self._first(conn.client.buf, 1, parse_client_hello)
        if ch is None:
            return None
        hrr, sh = self._server_hellos(conn.server.buf)
        if sh is None:
            return None

        conn.done = True
        f = classify.classify_tls(ch, sh, conn.client_ep, conn.server_ep, hrr=hrr)
        f.proto = "quic"
        f.tls_version = "QUIC v1"
        return f

    @staticmethod
    def _first(buf, want, parser):
        for mtype, body in iter_handshake(bytes(buf)):
            if mtype == want:
                try:
                    return parser(body)
                except Exception:             # noqa: BLE001
                    return None
        return None

    @staticmethod
    def _server_hellos(buf):
        hrr = None
        for mtype, body in iter_handshake(bytes(buf)):
            if mtype != 2:
                continue
            try:
                sh = parse_server_hello(body)
            except Exception:                 # noqa: BLE001
                return hrr, None
            if sh.is_hrr and hrr is None:
                hrr = sh
                continue
            return hrr, sh
        return hrr, None


# Add to handlers.py, after the QUIC handler

@register_datagram
class DtlsHandler(DatagramHandler):
    """DTLS, reassembling handshake messages across datagrams.

    Reassembly is the normal path here, not a refinement: DTLS uses a
    conservative MTU and an X25519MLKEM768 key share is 1216 bytes on its
    own, so a post-quantum DTLS ClientHello is always fragmented. A handler
    that only understood whole messages would miss precisely the handshakes
    worth finding.
    """

    name = "dtls"
    # WebRTC, TURN, and the common test port. DTLS is usually on ports
    # negotiated out of band, so content sniffing does the real work.
    udp_ports = (443, 3478, 4433, 4443, 5349)

    def __init__(self):
        super().__init__()
        self.conns = {}

    def matches(self, pkt):
        return dtls.parse_dtls_record(pkt.payload) is not None

    def _expire(self, now):
        if len(self.conns) < 2048:
            return
        for key, state in list(self.conns.items()):
            if now - state.ts > WINDOW:
                del self.conns[key]

    def classify(self, pkt):
        records = dtls.parse_dtls_records(pkt.payload)
        if not records:
            return None
        self._expire(pkt.ts)

        key = pkt.conn_key()
        state = self.conns.get(key)
        if state is None:
            state = self.conns[key] = dtls._DtlsState()
        state.ts = pkt.ts
        if state.done:
            return None

        to_server = (pkt.dport in self.udp_ports
                     and pkt.sport not in self.udp_ports)
        buf = state.client_buf if to_server else state.server_buf
        for rec in records:
            state.version = state.version or rec["version_name"]
            if rec["content_type"] != dtls.CT_HANDSHAKE:
                continue
            for msg in dtls.parse_dtls_handshake_messages(rec["fragment"]):
                buf.add(msg)

        if state.client_hello is None:
            body = state.client_buf.get_first_message_by_type(
                dtls.HS_CLIENT_HELLO)
            if body:
                try:
                    # The DTLS layout: there is a cookie the TLS parser does
                    # not expect.
                    state.client_hello = parse_client_hello(body, dtls=True)
                except Exception:                     # noqa: BLE001
                    state.done = True
                    return None
        if state.server_hello is None:
            body = state.server_buf.get_first_message_by_type(
                dtls.HS_SERVER_HELLO)
            if body:
                try:
                    state.server_hello = parse_server_hello(body)
                except Exception:                     # noqa: BLE001
                    state.done = True
                    return None

        if state.client_hello is None or state.server_hello is None:
            return None

        state.done = True
        f = classify.classify_tls(state.client_hello, state.server_hello,
                                  pkt.src_ep if to_server else pkt.dst_ep,
                                  pkt.dst_ep if to_server else pkt.src_ep)
        f.proto = "dtls"
        f.tls_version = state.version or "DTLS"
        return f

@register_stream
class MqttHandler(StreamHandler):
    name = "mqtt"
    tcp_ports = (1883,)   # plain MQTT
    # Fixed header + protocol name is at most 13 bytes. The client id,
    # username and password come after byte 16, so they never reach us.
    peek_bytes = 16
    application_layer = True

    def matches(self, c2s, s2c):
        # Only look at client->server for CONNECT
        return len(c2s) >= 2 and c2s[0] == 0x10  # CONNECT packet type

    def classify(self, c2s, s2c, src, dst):
        # Parse CONNECT to confirm it's MQTT
        if not parse_mqtt_connect(c2s):
            return None
        if looks_like_tls(c2s) or looks_like_tls(s2c):
            # This is MQTTS, handled by TLS handler
            return None
        f = Finding(proto="mqtt", src=src, dst=dst)
        f.verdict = NO_PQ
        f.kex_class = KexClass.CLASSICAL.value
        f.blocker = "both"
        f.notes.append("Plain MQTT without TLS; no post-quantum key agreement")
        return f

def parse_mqtt_connect(data):
    """Return protocol name if this is a valid MQTT CONNECT."""
    if len(data) < 2 or data[0] != 0x10:
        return None
    # Remaining length (variable)
    i = 1
    mult = 1
    remaining = 0
    while i < len(data):
        byte = data[i]
        remaining += (byte & 0x7F) * mult
        if not (byte & 0x80):
            break
        mult <<= 7
        i += 1
    i += 1
    # Protocol name (length + string)
    if i + 2 > len(data):
        return None
    proto_len = (data[i] << 8) | data[i+1]
    i += 2
    if i + proto_len > len(data):
        return None
    proto = data[i:i+proto_len]
    if proto == b"MQTT" or proto == b"MQIsdp":
        return proto
    return None

@register_datagram
class RtpHandler(DatagramHandler):
    name = "rtp"
    udp_ports = (5004, 5005, 10000, 10001)  # common RTP ranges
    peek_bytes = 12          # the RTP header; never the media payload
    application_layer = True

    def matches(self, pkt):
        return len(pkt.payload) >= 12 and (pkt.payload[0] >> 6) == 2  # version 2

    def classify(self, pkt):
        # We'll just report presence of RTP traffic
        if not self.once(("rtp", pkt.src, pkt.dst), pkt.ts):
            return None
        f = Finding(proto="rtp", src=pkt.src_ep, dst=pkt.dst_ep)
        f.verdict = UNKNOWN
        f.kex_class = KexClass.UNKNOWN.value
        f.notes.append("RTP traffic observed; encryption is typically provided by DTLS-SRTP or SRTP, which is not observable from this packet.")
        return f