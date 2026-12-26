"""Passive sensor: live AF_PACKET capture or pcap replay, no dependencies.

Reassembly is not optional here.  A ClientHello carrying an X25519MLKEM768
key_share is 1216 bytes of key material alone and the whole message runs
past a 1460-byte MSS, so a single-packet parser silently misses exactly the
PQ connections you are looking for.  Every flow is therefore buffered until
the handshake message is complete.
"""

import ctypes
import io
import socket
import sys
import struct
import time
from dataclasses import dataclass, field

from . import classify
from . import proto as protomod
from . import handlers as handlermod
from .tlsparse import (defragment_records, iter_handshake, parse_client_hello,
                       parse_server_hello, looks_like_tls, HS_CLIENT_HELLO,
                       HS_SERVER_HELLO, Malformed, Truncated)

DEFAULT_TLS_PORTS = (443, 8443, 993, 995, 465, 587, 636, 5671, 8883, 9093,
                     5432, 3306, 6379)
DEFAULT_SSH_PORTS = (22, 2222)
DEFAULT_UDP_PORTS = (500, 4500, 51820, 443)

ETH_P_ALL = 0x0003
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276

MAX_FLOW_BYTES = 65536
FLOW_TIMEOUT = 30.0


# ---------------------------------------------------------------------------
# Link / network / transport decoding
# ---------------------------------------------------------------------------

def decode_link(data, linktype):
    """-> (ethertype, payload) or (None, None)."""
    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return None, None
        etype = struct.unpack_from("!H", data, 12)[0]
        off = 14
        while etype in (0x8100, 0x88A8, 0x9100):      # VLAN / QinQ
            if len(data) < off + 4:
                return None, None
            etype = struct.unpack_from("!H", data, off + 2)[0]
            off += 4
        return etype, data[off:]
    if linktype == LINKTYPE_RAW:
        if not data:
            return None, None
        v = data[0] >> 4
        return (0x0800 if v == 4 else 0x86DD if v == 6 else None), data
    if linktype == LINKTYPE_LINUX_SLL:
        if len(data) < 16:
            return None, None
        return struct.unpack_from("!H", data, 14)[0], data[16:]
    if linktype == LINKTYPE_LINUX_SLL2:
        if len(data) < 20:
            return None, None
        return struct.unpack_from("!H", data, 0)[0], data[20:]
    return None, None


def decode_ip_l4(etype, data):
    """-> (proto, src, dst, sport, dport, seq, flags, payload) or None.

    proto is 6 for TCP or 17 for UDP; seq and flags are zero for UDP.
    """
    if etype == 0x0800:
        if len(data) < 20 or (data[0] >> 4) != 4:
            return None
        ihl = (data[0] & 0x0F) * 4
        ipproto = data[9]
        if ipproto not in (6, 17) or len(data) < ihl + 8:
            return None
        total = struct.unpack_from("!H", data, 2)[0]
        frag = struct.unpack_from("!H", data, 6)[0]
        if frag & 0x1FFF:                       # non-first fragment
            return None
        src = socket.inet_ntop(socket.AF_INET, data[12:16])
        dst = socket.inet_ntop(socket.AF_INET, data[16:20])
        l4 = data[ihl:total] if 0 < total <= len(data) else data[ihl:]
    elif etype == 0x86DD:
        if len(data) < 40 or (data[0] >> 4) != 6:
            return None
        nxt, off = data[6], 40
        # walk a couple of extension headers; give up on anything exotic
        for _ in range(4):
            if nxt in (6, 17):
                break
            if nxt in (0, 43, 60) and len(data) >= off + 8:
                nxt, off = data[off], off + (data[off + 1] + 1) * 8
            else:
                return None
        if nxt not in (6, 17):
            return None
        ipproto = nxt
        src = socket.inet_ntop(socket.AF_INET6, data[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, data[24:40])
        l4 = data[off:]
    else:
        return None

    if ipproto == 17:
        if len(l4) < 8:
            return None
        sport, dport, ulen = struct.unpack_from("!HHH", l4, 0)
        body = l4[8:ulen] if 8 <= ulen <= len(l4) else l4[8:]
        return 17, src, dst, sport, dport, 0, 0, body
    if len(l4) < 20:
        return None
    sport, dport, seq = struct.unpack_from("!HHI", l4, 0)
    doff = (l4[12] >> 4) * 4
    flags = l4[13]
    if doff < 20 or len(l4) < doff:
        return None
    return 6, src, dst, sport, dport, seq, flags, l4[doff:]


# ---------------------------------------------------------------------------
# Per-direction byte-stream reassembly
# ---------------------------------------------------------------------------

def _seq_lt(a, b):
    """Sequence-space comparison (RFC 1982), tolerant of 32-bit wrap."""
    return ((a - b) & 0xFFFFFFFF) > 0x80000000


class Stream:
    """Ordered byte stream rebuilt from TCP segments.

    Segments can arrive out of order, be retransmitted, or overlap.  The
    anchor comes from the SYN's initial sequence number when the handshake
    is visible; otherwise the lowest sequence number seen so far is used and
    revised if an earlier segment turns up before anything has been spliced.
    """

    __slots__ = ("segs", "base", "buf", "closed")

    def __init__(self):
        self.segs = {}
        self.base = None
        self.buf = bytearray()
        self.closed = False

    def set_isn(self, isn):
        if self.base is None:
            self.base = (isn + 1) & 0xFFFFFFFF

    def add(self, seq, data):
        if not data or self.closed:
            return
        if self.base is None:
            self.base = seq
        elif _seq_lt(seq, self.base):
            # An earlier segment arrived late.  Shift the anchor back and
            # re-key everything, demoting the spliced prefix to a segment.
            delta = (self.base - seq) & 0xFFFFFFFF
            if delta > MAX_FLOW_BYTES:
                return
            self.segs = {o + delta: d for o, d in self.segs.items()}
            if self.buf:
                self.segs[delta] = bytes(self.buf)
                self.buf = bytearray()
            self.base = seq
        off = (seq - self.base) & 0xFFFFFFFF
        if off > MAX_FLOW_BYTES:
            return
        prev = self.segs.get(off)
        if prev is None or len(data) > len(prev):
            self.segs[off] = data
        self._splice()
        if len(self.buf) > MAX_FLOW_BYTES:
            self.closed = True

    def _splice(self):
        while True:
            n = len(self.buf)
            seg = self.segs.pop(n, None)
            if seg is not None:
                self.buf += seg
                continue
            merged = False
            for off in sorted(k for k in self.segs if k < n):
                seg = self.segs.pop(off)
                if off + len(seg) > n:          # overlapping retransmission
                    self.buf += seg[n - off:]
                    merged = True
                    break
            if not merged:
                return


@dataclass
class Flow:
    client: tuple = None
    server: tuple = None
    c2s: Stream = field(default_factory=Stream)
    s2c: Stream = field(default_factory=Stream)
    first_seen: float = field(default_factory=time.time)
    ch: object = None
    sh: object = None
    hrr: object = None
    ssh_c: list = None
    ssh_s: list = None
    reported: bool = False


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------

def parse_ssh_kexinit(buf):
    """Return the kex_algorithms name-list from a KEXINIT, or None."""
    nl = buf.find(b"\r\n")
    if not buf.startswith(b"SSH-") or nl < 0:
        return None
    i = nl + 2
    while i + 6 <= len(buf):
        plen = struct.unpack_from("!I", buf, i)[0]
        if plen > 262144 or i + 4 + plen > len(buf):
            return None
        pad = buf[i + 4]
        payload = buf[i + 5:i + 4 + plen - pad]
        if payload and payload[0] == 20 and len(payload) >= 21:
            j = 17                              # 1 type + 16 cookie
            n = struct.unpack_from("!I", payload, j)[0]
            names = payload[j + 4:j + 4 + n].decode("ascii", "replace")
            return [a for a in names.split(",") if a]
        i += 4 + plen
    return None


# ---------------------------------------------------------------------------
# Sensor
# ---------------------------------------------------------------------------

def _server_flight_done(buf):
    """The server's first TLS 1.2 flight is complete once its Certificate
    or ServerHelloDone (or an alert) has arrived."""
    hs, alerts, _ = defragment_records(buf)
    if alerts:
        return True
    return any(t in (11, 14) for t, _b in iter_handshake(hs))


def server_certificates(buf, limit=10, max_bytes=48 * 1024):
    """DER certificates from the first TLS <= 1.2 Certificate message in a
    server stream (bounded, strict on lengths)."""
    hs, _, _ = defragment_records(buf)
    for mtype, body in iter_handshake(hs):
        if mtype != 11:
            continue
        if len(body) < 3:
            return []
        total = int.from_bytes(body[:3], "big")
        if total != len(body) - 3 or total > max_bytes:
            return []
        out, i = [], 3
        while i + 3 <= len(body) and len(out) < limit:
            n = int.from_bytes(body[i:i + 3], "big")
            der = body[i + 3:i + 3 + n]
            if len(der) != n or not der.startswith(b"\x30"):
                return []
            out.append(bytes(der))
            i += 3 + n
        return out
    return []


def _mark_passive(f):
    """The in-process Python sensor performs no stream-integrity checks
    (no conflict detection, no TCP opening validation), so its sightings are
    at best partial evidence. The native sensor can do better."""
    if f.evidence != "inconsistent":
        f.evidence = "partial"
    f.evidence_source = "passive-python"


class Sensor:
    def __init__(self, tls_ports=(443,), ssh_ports=(22,), on_finding=None,
                 all_ports=False, udp_ports=(500, 4500, 51820, 443),
                 link_layer=True, disable_handlers=(), on_packet=None,
                 on_certificates=None):
        self.tls_ports = set(tls_ports)
        self.ssh_ports = set(ssh_ports)
        self.udp_ports = set(udp_ports)
        self.link_layer = link_layer
        self.all_ports = all_ports
        # UDP handshakes are single datagrams and get retransmitted, so a
        # short-lived key set stops one WireGuard peer from producing a
        # finding per packet.
        self._udp_seen = {}
        off = {h.lower() for h in disable_handlers}
        self.disabled_handlers = sorted(off)
        self.datagram_handlers = [h for h in handlermod.datagram_handlers()
                                  if h.name.lower() not in off]
        self.stream_handlers = [h for h in handlermod.stream_handlers()
                                if h.name.lower() not in off]
        # Handlers declare their own ports, so adding one widens the kernel
        # filter without anybody editing the config.
        # Only active handlers contribute ports, so disabling one also stops
        # the kernel from lifting its traffic into userspace.
        self.udp_ports |= {p for h in self.datagram_handlers
                           for p in h.udp_ports}
        self.tls_ports |= {p for h in self.stream_handlers
                           for p in h.tcp_ports}
        self.flows = {}
        self.on_finding = on_finding or (lambda f: None)
        self.on_certificates = on_certificates
        self.on_packet = on_packet  # optional all-traffic metadata observer
        self.stats = {"packets": 0, "flows": 0, "findings": 0, "parse_errors": 0}
        self.last_error = None

    def _key(self, a, b):
        return (a, b) if a <= b else (b, a)

    def handle_packet(self, data, linktype, ts=None):
        if self.on_packet is not None:
            self.on_packet(data, linktype, ts)
        self.stats["packets"] += 1
        etype, l3 = decode_link(data, linktype)
        if etype is None:
            return
        if etype in (protomod.ETH_EAPOL, protomod.ETH_MACSEC):
            if self.link_layer:
                self._link_finding(etype, l3, ts)
            return
        dec = decode_ip_l4(etype, l3)
        if dec is None:
            return
        ipproto, src, dst, sport, dport, seq, flags, payload = dec
        if ipproto == 17:
            self._udp(src, dst, sport, dport, payload, ts)
            return
        a, b = (src, sport), (dst, dport)
        key = self._key(a, b)

        if not self.all_ports:
            watched = self.tls_ports | self.ssh_ports
            if sport not in watched and dport not in watched:
                return

        fl = self.flows.get(key)
        if fl is None:
            fl = Flow()
            self.flows[key] = fl
            self.stats["flows"] += 1
        if fl.reported:
            return
        if flags & 0x02:                           # SYN or SYN-ACK
            if not flags & 0x10:
                fl.client, fl.server = a, b
                fl.c2s.set_isn(seq)
            elif fl.client is not None and a == fl.server:
                fl.s2c.set_isn(seq)
        if fl.client is None:
            watched = self.tls_ports | self.ssh_ports
            if dport in watched and sport not in watched:
                fl.client, fl.server = a, b
            elif sport in watched and dport not in watched:
                fl.client, fl.server = b, a
            else:
                fl.client, fl.server = a, b

        if payload:
            (fl.c2s if a == fl.client else fl.s2c).add(seq, payload)
            self._inspect(key, fl)
        if flags & 0x05:                            # FIN or RST
            self._finish(key, fl)
        self._expire(ts)

    def _once(self, key, ts=None):
        """True the first time this key is seen inside the timeout window."""
        now = ts or time.time()
        prev = self._udp_seen.get(key)
        if prev is not None and now - prev < FLOW_TIMEOUT:
            return False
        if len(self._udp_seen) > 4096:
            cutoff = now - FLOW_TIMEOUT
            self._udp_seen = {k: t for k, t in self._udp_seen.items()
                              if t > cutoff}
        self._udp_seen[key] = now
        return True

    def _emit(self, f):
        _mark_passive(f)
        self.stats["findings"] += 1
        self.on_finding(f)

    def _link_finding(self, etype, frame, ts=None):
        name = "macsec" if etype == protomod.ETH_MACSEC else "eapol"
        info = ({"eapol_type": "MACsec"} if etype == protomod.ETH_MACSEC
                else protomod.parse_eapol(frame))
        if not info:
            return
        if not self._once((name, "link")  , ts):
            return
        f = classify.classify_eapol(info, "link-layer", name)
        self._emit(f)

    def _udp(self, src, dst, sport, dport, payload, ts=None):
        if not payload:
            return
        if not self.all_ports and not (
                sport in self.udp_ports or dport in self.udp_ports):
            return
        pkt = handlermod.Packet(src=src, dst=dst, sport=sport, dport=dport,
                                payload=payload, ts=ts or time.time())
        for handler in self.datagram_handlers:
            try:
                hp = handlermod.peek_packet(handler, pkt)
                if not handler.matches(hp):
                    continue
                f = handler.classify(hp)
            except Exception as e:            # noqa: BLE001
                self.stats["handler_errors"] = \
                    self.stats.get("handler_errors", 0) + 1
                self.last_error = f"{handler.name}: {type(e).__name__}: {e}"
                continue
            if f is not None:
                self._emit(f)
            return

    def _inspect(self, key, fl):
        c, s = bytes(fl.c2s.buf), bytes(fl.s2c.buf)
        for handler in self.stream_handlers:
            try:
                n = handler.peek_bytes
                if not handler.matches(c[:n], s[:n]):
                    continue
                f = handler.classify(c[:n], s[:n], self._ep(fl.client),
                                     self._ep(fl.server))
            except Exception as e:            # noqa: BLE001
                self.stats["handler_errors"] = \
                    self.stats.get("handler_errors", 0) + 1
                self.last_error = f"{handler.name}: {type(e).__name__}: {e}"
                continue
            if f is not None:
                fl.reported = True
                self._emit(f)
                self.flows.pop(key, None)
            return
        if c.startswith(b"SSH-") or s.startswith(b"SSH-"):
            if fl.ssh_c is None:
                fl.ssh_c = parse_ssh_kexinit(c)
            if fl.ssh_s is None:
                fl.ssh_s = parse_ssh_kexinit(s)
            if fl.ssh_c and fl.ssh_s:
                self._finish(key, fl)
            return
        if fl.ch is None and looks_like_tls(c):
            fl.ch = self._first(c, HS_CLIENT_HELLO, parse_client_hello)
        if fl.sh is None and looks_like_tls(s):
            fl.hrr, fl.sh = self._server_hellos(s)
        if fl.ch is not None and fl.sh is not None:
            if (self.on_certificates is not None and fl.sh.version < 0x0304
                    and len(s) < 64 * 1024 and not _server_flight_done(s)):
                return       # TLS 1.2: wait for the Certificate (FIN or expiry still finish)
            self._finish(key, fl)

    def _first(self, buf, want, parser):
        hs, _, _ = defragment_records(buf)
        for mtype, body in iter_handshake(hs):
            if mtype == want:
                try:
                    return parser(body)
                except Truncated:
                    return None          # message still arriving
                except Exception as e:   # noqa: BLE001 - keep the sensor alive
                    self.stats["parse_errors"] = \
                        self.stats.get("parse_errors", 0) + 1
                    self.last_error = f"{type(e).__name__}: {e}"
                    return None
        return None

    def _server_hellos(self, buf):
        """(HelloRetryRequest or None, final ServerHello or None).

        After an HRR the negotiation is only settled by the next
        ServerHello; classifying the HRR alone reported a group that may
        never have been used.
        """
        hs, _, _ = defragment_records(buf)
        hrr = None
        for mtype, body in iter_handshake(hs):
            if mtype != HS_SERVER_HELLO:
                continue
            try:
                sh = parse_server_hello(body)
            except Truncated:
                return hrr, None
            except Exception as e:   # noqa: BLE001 - keep the sensor alive
                self.stats["parse_errors"] = \
                    self.stats.get("parse_errors", 0) + 1
                self.last_error = f"{type(e).__name__}: {e}"
                return hrr, None
            if sh.is_hrr and hrr is None:
                hrr = sh
                continue
            return hrr, sh
        return hrr, None

    @staticmethod
    def _ep(pair):
        """host:port, bracketing IPv6 so the port stays unambiguous."""
        if not pair:
            return ""
        host, port = pair
        return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"

    def _finish(self, key, fl):
        if fl.reported:
            return
        srcs = self._ep(fl.client)
        dsts = self._ep(fl.server)
        f = None
        if fl.ssh_c and fl.ssh_s:
            f = classify.classify_ssh(fl.ssh_c, fl.ssh_s, srcs, dsts)
        elif fl.ch is not None:
            f = classify.classify_tls(fl.ch, fl.sh, srcs, dsts, hrr=fl.hrr)
        if f is not None:
            _mark_passive(f)
            self.stats["findings"] += 1
            self.on_finding(f)
            if (self.on_certificates is not None and fl.sh is not None and
                    fl.sh.version < 0x0304 and f.evidence != "inconsistent"):
                # TLS 1.2 sends the server's certificate in the clear. Only
                # what has arrived by now is read: the native sensor holds
                # the flow longer and is the reliable path for this.
                ders = server_certificates(bytes(fl.s2c.buf))
                if ders:
                    from .x509 import parse_chain
                    port = dsts.rpartition(":")[2]
                    self.on_certificates(f"{f.sni}:{port}" if f.sni else dsts, parse_chain(ders))
        # Keep a tombstone so trailing packets of the same connection do not
        # recreate and re-report the flow; drop the buffers to free memory.
        fl.reported = True
        fl.c2s = fl.s2c = Stream()
        fl.c2s.closed = True

    def _expire(self, ts=None):
        self._since_expire = getattr(self, "_since_expire", 0) + 1
        if self._since_expire < 2000 and len(self.flows) < 8192:
            return
        self._since_expire = 0
        now = ts or time.time()
        for k, fl in list(self.flows.items()):
            if now - fl.first_seen > FLOW_TIMEOUT:
                if not fl.reported:
                    self._finish(k, fl)
                self.flows.pop(k, None)

    def flush(self):
        for k, fl in list(self.flows.items()):
            if fl.ch is not None or (fl.ssh_c and fl.ssh_s):
                self._finish(k, fl)
        self.flows.clear()


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------

SYSNET = "/sys/class/net"
SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1

# ARPHRD_* (if_arp.h) -> how the frame is framed.  Getting this wrong on a
# tunnel is not a cosmetic problem: a wg0 or tun0 frame starts directly with
# the IP header, so parsing it as Ethernet reads 14 bytes of the IP header as
# a MAC header and silently finds nothing.
ARPHRD_LINKTYPE = {
    1: LINKTYPE_ETHERNET,      # ether
    772: LINKTYPE_ETHERNET,    # loopback (still Ethernet-framed on Linux)
    768: LINKTYPE_RAW,         # ipip tunnel
    769: LINKTYPE_RAW,         # ip6ip6 tunnel
    776: LINKTYPE_RAW,         # sit
    778: LINKTYPE_RAW,         # gre
    512: LINKTYPE_RAW,         # ppp
    65534: LINKTYPE_RAW,       # none: tun, wireguard
}


def _read(path, default=None):
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return default


def list_interfaces():
    """Every interface with the framing and state the sensor cares about."""
    out = []
    for idx, name in socket.if_nameindex():
        arphrd = _read(f"{SYSNET}/{name}/type")
        arphrd = int(arphrd) if arphrd and arphrd.isdigit() else None
        rx = _read(f"{SYSNET}/{name}/statistics/rx_packets", "0")
        out.append({
            "index": idx,
            "name": name,
            "arphrd": arphrd,
            "state": _read(f"{SYSNET}/{name}/operstate", "unknown"),
            "linktype": ARPHRD_LINKTYPE.get(arphrd, LINKTYPE_ETHERNET),
            "rx_packets": int(rx) if rx.isdigit() else 0,
        })
    return sorted(out, key=lambda i: -i["rx_packets"])


def _describe_interfaces():
    lines = []
    for i in list_interfaces():
        kind = ("ethernet" if i["linktype"] == LINKTYPE_ETHERNET
                else "raw IP (tunnel)")
        lines.append(f"    {i['name']:<16} {i['state']:<8} {kind:<16} "
                     f"{i['rx_packets']:>12,} packets received")
    return "\n".join(lines)


def _set_promisc(sock, ifindex):
    """Join the promiscuous multicast group for this interface.

    A SPAN/mirror port delivers frames addressed to other hosts, so without
    this the NIC drops nearly everything and the sensor sees an empty network.
    """
    mreq = struct.pack("iHH8s", ifindex, PACKET_MR_PROMISC, 0, b"")
    sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)


SO_ATTACH_FILTER = 26

# Classic BPF opcodes (linux/filter.h)
_LD_B_ABS, _LD_H_ABS, _LDX_B_MSH, _LD_H_IND = 0x30, 0x28, 0xB1, 0x48
_JEQ, _JSET, _JA, _RET = 0x15, 0x45, 0x05, 0x06


class _SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort),
                ("filter", ctypes.POINTER(_SockFilter))]


class _Asm:
    """Tiny classic-BPF assembler with symbolic labels.

    Hand-computed jump offsets are how BPF filters end up silently matching
    nothing, so jumps are written against labels and resolved at the end.
    """

    def __init__(self):
        self.ins = []
        self.labels = {}

    def emit(self, code, jt=0, jf=0, k=0):
        self.ins.append([code, jt, jf, k])

    def jeq(self, k, jt, jf):
        self.ins.append([_JEQ, jt, jf, k])

    def jset(self, k, jt, jf):
        self.ins.append([_JSET, jt, jf, k])

    def label(self, name):
        self.labels[name] = len(self.ins)

    def ja(self, target):
        self.ins.append([_JA, 0, 0, target])

    def jeq_far(self, k, target):
        """Conditional jump to a target that may be far away.

        Conditional offsets are 8-bit, so a branch across a long port list
        silently overflows. Invert the test and trampoline through an
        unconditional jump, whose offset is 32-bit.
        """
        self.ins.append([_JEQ, 0, 1, k])
        self.ins.append([_JA, 0, 0, target])

    def jset_far(self, k, target):
        self.ins.append([_JSET, 0, 1, k])
        self.ins.append([_JA, 0, 0, target])

    def resolve(self):
        out = []
        for i, (code, jt, jf, k) in enumerate(self.ins):
            if code in (_JEQ, _JSET):
                jt = self.labels[jt] - i - 1 if isinstance(jt, str) else jt
                jf = self.labels[jf] - i - 1 if isinstance(jf, str) else jf
                # Conditional jumps carry 8-bit offsets. Every port-check
                # group therefore ends in its own local accept rather than
                # jumping to one shared accept at the end of the program,
                # which would overflow once the port list grows.
                if not (0 <= jt <= 255 and 0 <= jf <= 255):
                    raise ValueError(
                        f"BPF conditional jump out of range at {i} "
                        f"(jt={jt} jf={jf}); split the port group")
            elif code == _JA and isinstance(k, str):
                k = self.labels[k] - i - 1     # 32-bit, no range limit
            out.append((code, jt, jf, k))
        return out


def build_bpf(tcp_ports, udp_ports=(), ethertypes=()):
    """Pass only the packets the sensor can actually classify.

    Runs in the kernel, so on small hardware the interpreter never wakes for
    bulk traffic. Covers IPv4 and IPv6, TCP and UDP, untagged and one VLAN
    tag, plus any raw ethertypes asked for (802.1X, MACsec).
    """
    tcp_ports = sorted(set(tcp_ports))
    udp_ports = sorted(set(udp_ports))
    for plist in (tcp_ports, udp_ports):
        if len(plist) > 110:
            raise ValueError(
                f"{len(plist)} ports in one group exceeds what an 8-bit BPF "
                f"jump can span; narrow the list or set all_ports = true")
    a = _Asm()

    for base in (0, 4):                      # untagged, and one VLAN tag
        tag = f"{base}"
        nxt = f"next_{tag}"
        a.emit(_LD_H_ABS, k=12 + base)
        for et in ethertypes:                # cheap link-layer passes first
            a.jeq_far(et, f"acc_eth_{tag}")
        a.jeq_far(0x0800, f"v4_{tag}")
        a.jeq_far(0x86DD, f"v6_{tag}")
        a.ja(nxt)

        if ethertypes:
            a.label(f"acc_eth_{tag}")
            a.emit(_RET, k=0x40000)

        # ---- IPv4 ----
        a.label(f"v4_{tag}")
        a.emit(_LD_B_ABS, k=23 + base)       # protocol
        a.jeq_far(6, f"v4tcp_{tag}")
        a.jeq_far(17, f"v4udp_{tag}")
        a.ja(nxt)

        for name, plist in (("tcp", tcp_ports), ("udp", udp_ports)):
            a.label(f"v4{name}_{tag}")
            if not plist:
                a.ja(nxt)
                continue
            a.emit(_LD_H_ABS, k=20 + base)   # fragment offset
            a.jset_far(0x1FFF, nxt)          # later fragments have no ports
            a.emit(_LDX_B_MSH, k=14 + base)  # X = IHL * 4
            acc = f"acc_v4{name}_{tag}"
            a.emit(_LD_H_IND, k=14 + base)   # source port
            for pnum in plist:
                a.jeq(pnum, acc, 0)
            a.emit(_LD_H_IND, k=16 + base)   # destination port
            for pnum in plist:
                a.jeq(pnum, acc, 0)
            a.ja(nxt)
            a.label(acc)
            a.emit(_RET, k=0x40000)

        # ---- IPv6: no extension-header walking, which would need a loop ----
        a.label(f"v6_{tag}")
        a.emit(_LD_B_ABS, k=20 + base)       # next header
        a.jeq_far(6, f"v6tcp_{tag}")
        a.jeq_far(17, f"v6udp_{tag}")
        a.ja(nxt)

        for name, plist in (("tcp", tcp_ports), ("udp", udp_ports)):
            a.label(f"v6{name}_{tag}")
            if not plist:
                a.ja(nxt)
                continue
            acc = f"acc_v6{name}_{tag}"
            a.emit(_LD_H_ABS, k=54 + base)
            for pnum in plist:
                a.jeq(pnum, acc, 0)
            a.emit(_LD_H_ABS, k=56 + base)
            for pnum in plist:
                a.jeq(pnum, acc, 0)
            a.ja(nxt)
            a.label(acc)
            a.emit(_RET, k=0x40000)

        a.label(nxt)

    a.emit(_RET, k=0)                        # drop
    return a.resolve()


def attach_filter(sock, tcp_ports, udp_ports=(), ethertypes=()):
    prog = build_bpf(tcp_ports, udp_ports, ethertypes)
    arr = (_SockFilter * len(prog))()
    for i, (code, jt, jf, k) in enumerate(prog):
        arr[i] = _SockFilter(code, jt, jf, k)
    fprog = _SockFprog(len(prog), arr)
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, bytes(fprog))
    return len(prog)


def run_live(sensor, iface=None, snaplen=4096, promisc=True, bpf=True):
    """Capture from one interface, or from all of them when iface is None."""
    known = {i["name"]: i for i in list_interfaces()}
    if iface and iface not in known:
        raise SystemExit(
            f"pqscan: no interface named {iface!r} on this host.\n"
            f"        Available interfaces:\n{_describe_interfaces()}\n"
            f"        Set [capture].interface, pass -i NAME, or omit it "
            f"entirely to capture from every interface.")

    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                          socket.htons(ETH_P_ALL))
    except PermissionError:
        raise SystemExit(
            "pqscan: raw packet capture needs CAP_NET_RAW.\n"
            "        Grant it to a dedicated interpreter "
            "(setcap cap_net_raw,cap_net_admin=eip .venv/bin/python3) "
            "or run under sudo.") from None

    linktype = None
    if iface:
        s.bind((iface, 0))
        linktype = known[iface]["linktype"]
        if promisc:
            try:
                _set_promisc(s, known[iface]["index"])
            except OSError as e:
                print(f"# could not enable promiscuous mode on {iface} "
                      f"({e.strerror}); a mirror port will look empty without "
                      f"it", file=sys.stderr)
        if known[iface]["state"] not in ("up", "unknown"):
            print(f"# {iface} is {known[iface]['state']}; bring it up with "
                  f"`ip link set {iface} up`", file=sys.stderr)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)

    watched = sorted(sensor.tls_ports | sensor.ssh_ports)
    udp = sorted(sensor.udp_ports)
    eth = ((protomod.ETH_EAPOL, protomod.ETH_MACSEC)
           if sensor.link_layer else ())
    if bpf and watched and not sensor.all_ports:
        try:
            n = attach_filter(s, watched, udp, eth)
            print(f"# kernel filter: {n} BPF instructions over "
                  f"{len(watched)} TCP and {len(udp)} UDP ports",
                  file=sys.stderr)
        except (OSError, ValueError) as e:
            print(f"# BPF filter not attached ({e}); filtering in userspace "
                  f"instead, which costs CPU on a small box", file=sys.stderr)

    try:
        while True:
            data, addr = s.recvfrom(snaplen)
            # addr is (ifname, proto, pkttype, hatype, hwaddr); when capturing
            # from every interface the framing has to come from hatype, since
            # tun and ethernet arrive on the same socket.
            lt = linktype if linktype is not None else \
                ARPHRD_LINKTYPE.get(addr[3], LINKTYPE_ETHERNET)
            sensor.handle_packet(data, lt)
    except KeyboardInterrupt:
        pass
    finally:
        sensor.flush()
        s.close()


class TruncatedCapture(ValueError):
    """The file ends partway through a record. Everything before the cut has
    been read; what came after it is unknown, so it is a gap, not an end.
    pqsensor's reader, libpcap and Wireshark treat this as an error too.
    Messages start with "truncated", the same wording pqsensor uses."""


def _pcap_packets(fh):
    """Classic libpcap. Yields (linktype, timestamp, frame)."""
    gh = fh.read(24)
    if len(gh) < 24:
        raise TruncatedCapture("truncated pcap header")
    magic = gh[:4]
    if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    else:
        raise ValueError("not a classic pcap file")
    nanos = magic in (b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1")
    linktype = struct.unpack(endian + "I", gh[20:24])[0]
    while True:
        ph = fh.read(16)
        if not ph:
            return
        if len(ph) < 16:
            raise TruncatedCapture("truncated pcap record header")
        ts_s, ts_frac, incl, _orig = struct.unpack(endian + "IIII", ph)
        data = fh.read(incl)
        if len(data) < incl:
            raise TruncatedCapture("truncated pcap record")
        yield linktype, ts_s + ts_frac / (1e9 if nanos else 1e6), data


# pcapng block types (pcapng specification section 4)
_SHB = 0x0A0D0D0A
_IDB = 0x00000001
_OBSOLETE_PACKET = 0x00000002
_SPB = 0x00000003
_EPB = 0x00000006


def _pcapng_packets(fh):
    """pcapng, the format Wireshark and dumpcap write by default.

    Handles multiple sections (each resets endianness and the interface
    list), multiple interfaces with different link types, and per-interface
    timestamp resolution. Getting the last one wrong does not corrupt the
    packets, it just silently misdates them, which is worse.
    """
    endian = "<"
    interfaces = []                     # (linktype, ts_divisor)
    while True:
        head = fh.read(8)
        if not head:
            return
        if len(head) < 8:
            raise TruncatedCapture("truncated pcapng block header")
        btype = struct.unpack(endian + "I", head[:4])[0]

        if btype == _SHB or head[:4] == b"\x0a\x0d\x0d\x0a":
            # The byte-order magic sits after the length, so read it before
            # trusting the length field itself.
            magic = fh.read(4)
            if len(magic) < 4:
                raise TruncatedCapture("truncated pcapng section header")
            # 0x1A2B3C4D written little-endian lands on the wire as
            # 4d 3c 2b 1a. The constant reads the same in both directions to
            # the eye, which is exactly why this mapping is easy to invert.
            if magic == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif magic == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise ValueError("bad pcapng byte-order magic")
            total = struct.unpack(endian + "I", head[4:8])[0]
            if total < 16:
                raise ValueError("bad pcapng section header length")
            # rest of the block plus trailing len
            if len(fh.read(total - 12)) < total - 12:
                raise TruncatedCapture("truncated pcapng section header")
            interfaces = []
            continue

        total = struct.unpack(endian + "I", head[4:8])[0]
        if total < 12:
            raise ValueError(f"bad pcapng block length {total}")
        body = fh.read(total - 12)
        if len(body) < total - 12 or len(fh.read(4)) < 4:   # + trailing length
            raise TruncatedCapture("truncated pcapng block")

        if btype == _IDB:
            linktype = struct.unpack_from(endian + "H", body, 0)[0]
            divisor = 1e6
            # if_tsresol (option code 9) changes the timestamp unit.
            i = 8
            while i + 4 <= len(body):
                code, olen = struct.unpack_from(endian + "HH", body, i)
                i += 4
                val = body[i:i + olen]
                i += (olen + 3) & ~3
                if code == 0:
                    break
                if code == 9 and val:
                    raw = val[0]
                    divisor = (2 ** (raw & 0x7F) if raw & 0x80
                               else 10 ** raw)
            interfaces.append((linktype, divisor))

        elif btype == _EPB:
            iface, ts_hi, ts_lo, caplen, _orig = struct.unpack_from(
                endian + "IIIII", body, 0)
            data = body[20:20 + caplen]
            linktype, divisor = (interfaces[iface]
                                 if iface < len(interfaces) else (1, 1e6))
            ts = ((ts_hi << 32) | ts_lo) / divisor
            yield linktype, ts, data

        elif btype == _SPB:
            # Simple packets carry no length of their own beyond the original
            # size, so the captured bytes are whatever the block holds.
            orig = struct.unpack_from(endian + "I", body, 0)[0]
            data = body[4:4 + min(orig, len(body) - 4)]
            linktype = interfaces[0][0] if interfaces else 1
            yield linktype, 0.0, data

        elif btype == _OBSOLETE_PACKET:
            iface, _drops, ts_hi, ts_lo, caplen, _orig = struct.unpack_from(
                endian + "HHIIII", body, 0)
            data = body[16:16 + caplen]
            linktype, divisor = (interfaces[iface]
                                 if iface < len(interfaces) else (1, 1e6))
            yield linktype, ((ts_hi << 32) | ts_lo) / divisor, data


def _capture_format_magic(magic, source):
    if magic == b"\x0a\x0d\x0d\x0a":
        return "pcapng"
    if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d",
                 b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        return "pcap"
    raise ValueError(f"{source}: not a pcap or pcapng file")


def capture_format(path):
    """-> 'pcap' | 'pcapng', by magic rather than by file extension."""
    with open(path, "rb") as fh:
        return _capture_format_magic(fh.read(4), path)


def capture_format_bytes(data):
    """Recognize an in-memory capture without creating a file."""
    return _capture_format_magic(data[:4], "upload")


def read_capture_bytes(data):
    """Yield packets from an in-memory pcap or pcapng capture."""
    fmt = capture_format_bytes(data)
    fh = io.BytesIO(data)
    reader = _pcapng_packets(fh) if fmt == "pcapng" else _pcap_packets(fh)
    yield from reader


def read_capture(path):
    """Yield (linktype, timestamp, frame) from either capture format."""
    fmt = capture_format(path)
    with open(path, "rb") as fh:
        reader = _pcapng_packets(fh) if fmt == "pcapng" else _pcap_packets(fh)
        for item in reader:
            yield item


def run_pcap(sensor, path):
    """Replay a capture file. A file cut off partway through a record raises
    TruncatedCapture once everything before the cut has been handled."""
    try:
        for linktype, ts, data in read_capture(path):
            sensor.handle_packet(data, linktype, ts=ts)
    finally:
        sensor.flush()
