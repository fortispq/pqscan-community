"""DTLS record and handshake parsing.

DTLS is TLS over a datagram transport, which changes three things that
matter here:

* Records carry an epoch and a 48-bit sequence number, so the header is 13
  bytes rather than 5, and several records may share one datagram.
* Handshake messages carry their own fragmentation fields, because DTLS
  cannot rely on the transport to reassemble anything.
* The ClientHello gains a cookie for the return-routability check.

The fragmentation is not an edge case for this tool, it is the normal path.
DTLS has no path MTU discovery and implementations use a conservative MTU
around 1200 bytes; an X25519MLKEM768 key share is 1216 bytes on its own. So a
post-quantum DTLS ClientHello is *always* fragmented, and a parser that only
handles whole messages would miss exactly the handshakes worth finding.
"""

import struct
import time

RECORD_HEADER = 13
HANDSHAKE_HEADER = 12

CT_HANDSHAKE = 22
CT_ALERT = 21

HS_CLIENT_HELLO = 1
HS_SERVER_HELLO = 2
HS_HELLO_VERIFY_REQUEST = 3

# DTLS versions are ones' complement, so they descend as they advance.
DTLS_VERSIONS = {0xFEFF: "DTLS1.0", 0xFEFD: "DTLS1.2", 0xFEFC: "DTLS1.3"}

MAX_MESSAGE = 65536


def parse_dtls_records(data):
    """Split a datagram into DTLS records. -> list, possibly empty.

    A datagram may hold several records, and the last one may be truncated by
    a short snaplen; whatever parsed cleanly is returned rather than nothing.
    """
    records = []
    i = 0
    while i + RECORD_HEADER <= len(data):
        ctype = data[i]
        version = struct.unpack_from("!H", data, i + 1)[0]
        if version not in DTLS_VERSIONS:
            break
        epoch = struct.unpack_from("!H", data, i + 3)[0]
        seq = int.from_bytes(data[i + 5:i + 11], "big")
        length = struct.unpack_from("!H", data, i + 11)[0]
        end = i + RECORD_HEADER + length
        if length > 16384 or end > len(data):
            break
        records.append({
            "content_type": ctype,
            "version": version,
            "version_name": DTLS_VERSIONS[version],
            "epoch": epoch,
            "sequence": seq,
            "fragment": data[i + RECORD_HEADER:end],
        })
        i = end
    return records


def parse_dtls_record(data):
    """The first record in a datagram, or None. Used as a cheap sniff test."""
    records = parse_dtls_records(data)
    return records[0] if records else None


def parse_dtls_handshake_messages(fragment):
    """Split a record's payload into handshake message fragments.

    Each carries the total message length plus this fragment's offset and
    length, which is what makes reassembly possible without the transport.
    """
    out = []
    i = 0
    while i + HANDSHAKE_HEADER <= len(fragment):
        msg_type = fragment[i]
        total = int.from_bytes(fragment[i + 1:i + 4], "big")
        message_seq = struct.unpack_from("!H", fragment, i + 4)[0]
        offset = int.from_bytes(fragment[i + 6:i + 9], "big")
        frag_len = int.from_bytes(fragment[i + 9:i + 12], "big")
        end = i + HANDSHAKE_HEADER + frag_len
        if total > MAX_MESSAGE or frag_len > total or end > len(fragment):
            break
        out.append({
            "msg_type": msg_type,
            "length": total,
            "message_seq": message_seq,
            "fragment_offset": offset,
            "fragment_length": frag_len,
            "fragment": fragment[i + HANDSHAKE_HEADER:end],
        })
        i = end
    return out


class _DtlsHandshakeBuffer:
    """Reassemble handshake messages from fragments.

    Keyed on message_seq, because DTLS numbers messages independently of
    records and a retransmission repeats the same sequence number. Fragments
    may arrive out of order, overlap, or repeat; all three are normal on a
    datagram transport and none of them are errors.
    """

    def __init__(self, max_messages=16):
        self.messages = {}          # message_seq -> {"type","length","frags"}
        self.max_messages = max_messages

    def add(self, message):
        seq = message["message_seq"]
        entry = self.messages.get(seq)
        if entry is None:
            if len(self.messages) >= self.max_messages:
                return
            entry = self.messages[seq] = {
                "type": message["msg_type"],
                "length": message["length"],
                "frags": {},
            }
        # A retransmission that disagrees about the message is not the same
        # message; trust the first and ignore the rest.
        if entry["type"] != message["msg_type"]:
            return
        offset = message["fragment_offset"]
        prev = entry["frags"].get(offset)
        if prev is None or len(message["fragment"]) > len(prev):
            entry["frags"][offset] = message["fragment"]

    def get_first_message_by_type(self, msg_type):
        """-> the reassembled body of the lowest complete message of a type."""
        for seq in sorted(self.messages):
            entry = self.messages[seq]
            if entry["type"] != msg_type:
                continue
            body = self._assemble(entry)
            if body is not None:
                return body
        return None

    def get_complete(self, message_seq):
        entry = self.messages.get(message_seq)
        return self._assemble(entry) if entry else None

    @staticmethod
    def _assemble(entry):
        total = entry["length"]
        if total == 0:
            return b""
        buf = bytearray(total)
        covered = 0
        for offset in sorted(entry["frags"]):
            frag = entry["frags"][offset]
            if offset > covered:
                return None                     # a hole: still incomplete
            end = offset + len(frag)
            if end > total:
                frag = frag[:total - offset]
                end = total
            buf[offset:end] = frag
            covered = max(covered, end)
        return bytes(buf) if covered >= total else None


class _DtlsState:
    __slots__ = ("client_buf", "server_buf", "client_hello", "server_hello",
                 "ts", "done", "version")

    def __init__(self):
        self.client_buf = _DtlsHandshakeBuffer()
        self.server_buf = _DtlsHandshakeBuffer()
        self.client_hello = None
        self.server_hello = None
        self.ts = time.time()
        self.done = False
        self.version = None
