"""AES-128/256 block encryption, standard library only.

Needed because QUIC protects its Initial packets with AES and Python ships no
AES. Only the forward direction is implemented: header protection is an ECB
block encryption, and GCM's confidentiality layer is CTR, which decrypts with
the same primitive.

The tables are computed from the field definition rather than pasted in. A
mistyped S-box byte produces plausible-looking garbage that no unit test
catches unless it happens to hit that entry; deriving them makes that class
of bug impossible.
"""

import struct


def _gmul(a, b):
    """Multiply in GF(2^8) modulo the AES polynomial x^8+x^4+x^3+x+1."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r


def _build_tables():
    inv = [0] * 256
    for i in range(1, 256):
        for j in range(1, 256):
            if _gmul(i, j) == 1:
                inv[i] = j
                break
    sbox = [0] * 256
    for i in range(256):
        b = inv[i]
        s = b
        for _ in range(4):
            b = ((b << 1) | (b >> 7)) & 0xFF
            s ^= b
        sbox[i] = s ^ 0x63
    return bytes(sbox)


SBOX = _build_tables()
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
        0x6C, 0xD8, 0xAB, 0x4D]

# Precomputed x*2 and x*3 in the field, so the round function stays a few
# array lookups instead of a multiply per byte.
_X2 = bytes(_gmul(i, 2) for i in range(256))
_X3 = bytes(_gmul(i, 3) for i in range(256))


class AES:
    """Encryption-only AES. Accepts 16- or 32-byte keys."""

    __slots__ = ("rk", "rounds")

    def __init__(self, key):
        nk = len(key) // 4
        if nk not in (4, 8):
            raise ValueError("AES key must be 16 or 32 bytes")
        self.rounds = nk + 6
        w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
        for i in range(nk, 4 * (self.rounds + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = t[1:] + t[:1]
                t = [SBOX[b] for b in t]
                t[0] ^= RCON[i // nk - 1]
            elif nk == 8 and i % nk == 4:
                t = [SBOX[b] for b in t]
            w.append([w[i - nk][j] ^ t[j] for j in range(4)])
        self.rk = [bytes(b for word in w[4 * r:4 * r + 4] for b in word)
                   for r in range(self.rounds + 1)]

    def encrypt_block(self, block):
        if len(block) != 16:
            raise ValueError("AES block must be 16 bytes")
        s = bytearray(x ^ y for x, y in zip(block, self.rk[0]))
        for r in range(1, self.rounds):
            s = self._round(s, self.rk[r])
        # Final round omits MixColumns.
        t = bytearray(16)
        for c in range(4):
            for row in range(4):
                t[4 * c + row] = SBOX[s[(4 * ((c + row) % 4)) + row]]
        return bytes(x ^ y for x, y in zip(t, self.rk[self.rounds]))

    @staticmethod
    def _round(s, rk):
        t = bytearray(16)
        for c in range(4):
            # SubBytes and ShiftRows folded together: row r shifts left by r.
            a0 = SBOX[s[4 * c + 0]]
            a1 = SBOX[s[4 * ((c + 1) % 4) + 1]]
            a2 = SBOX[s[4 * ((c + 2) % 4) + 2]]
            a3 = SBOX[s[4 * ((c + 3) % 4) + 3]]
            t[4 * c + 0] = _X2[a0] ^ _X3[a1] ^ a2 ^ a3
            t[4 * c + 1] = a0 ^ _X2[a1] ^ _X3[a2] ^ a3
            t[4 * c + 2] = a0 ^ a1 ^ _X2[a2] ^ _X3[a3]
            t[4 * c + 3] = _X3[a0] ^ a1 ^ a2 ^ _X2[a3]
        return bytearray(x ^ y for x, y in zip(t, rk))


def ecb_encrypt_block(key, block):
    return AES(key).encrypt_block(block)


def ctr_xor(key, nonce12, counter_start, data):
    """AES-CTR over `data` with a 96-bit nonce and 32-bit counter.

    GCM encrypts its payload with the counter starting at 2, block 1 being
    reserved for the authentication tag. Passing counter_start lets the QUIC
    code say that explicitly rather than hiding an off-by-one.
    """
    aes = AES(key)
    out = bytearray(len(data))
    for i in range(0, len(data), 16):
        blk = aes.encrypt_block(nonce12 + struct.pack("!I",
                                                      counter_start + i // 16))
        chunk = data[i:i + 16]
        for j, b in enumerate(chunk):
            out[i + j] = b ^ blk[j]
    return bytes(out)
