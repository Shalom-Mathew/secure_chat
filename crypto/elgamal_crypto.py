"""ElGamal public-key cipher over a fixed 2048-bit safe-prime group.

Every user shares the group ``(P, G)`` from ``elgamal_group`` and only generates a private
exponent ``x`` (public key ``y = G^x mod P``), so key generation is instant. Received public
keys are validated: a peer cannot make us encrypt in a weak group of its choosing.

Messages longer than one block are split into chunks. Each chunk is prefixed with a 0x01
byte so leading zero bytes survive the bytes<->integer round trip. Encrypted output is a
JSON-friendly list of ``[c1, c2]`` integer pairs.

Speed: encryption needs ``G^k`` and ``y^k`` for every block. Both bases are fixed (G for
everyone, y per recipient), so their powers are precomputed once into windowed tables and
each exponentiation becomes a few hundred multiplications instead of ~2,000 squarings
(about 3-4x faster encryption on CPython). Decryption can't use this: c1 differs for
every block. Set ``FIXED_BASE_TABLES = False`` to compare against plain ``pow``. Python big-int arithmetic is not constant-time; this is
coursework, not a hardened implementation.
"""

import threading
from collections import OrderedDict

from Crypto.Random import random
from Crypto.Util.number import bytes_to_long, long_to_bytes

from crypto.elgamal_group import G, P

Q = (P - 1) // 2  # order of the subgroup; prime because P is a safe prime
CHUNK_SIZE = (P.bit_length() - 1) // 8 - 1  # chunk + 1 prefix byte is always < P (254 bytes)

FIXED_BASE_TABLES = True
G_WINDOW = 6          # 342 rows x 64 entries (~5.6 MB), built once, lazily
PEER_WINDOW = 4       # 512 rows x 16 entries (~2 MB) per recipient key
PEER_CACHE_SIZE = 8   # most recently used recipient tables kept

_table_lock = threading.Lock()
_g_table = None
_peer_tables = OrderedDict()


def build_table(base: int, window: int) -> list:
    """rows[i][d] = base^(d * 2^(window*i)) mod P, enough rows to cover any exponent < P."""
    rows = []
    b = base % P
    for _ in range((P.bit_length() + window - 1) // window):
        row = [1]
        for _ in range((1 << window) - 1):
            row.append(row[-1] * b % P)
        rows.append(row)
        b = row[-1] * b % P
    return rows


def table_pow(rows: list, exponent: int, window: int) -> int:
    """base^exponent mod P using a table from ``build_table`` (one multiply per window digit)."""
    if exponent < 0 or exponent.bit_length() > len(rows) * window:
        raise ValueError("exponent out of range for this table")
    result, mask, i = 1, (1 << window) - 1, 0
    while exponent:
        digit = exponent & mask
        if digit:
            result = result * rows[i][digit] % P
        exponent >>= window
        i += 1
    return result


def g_pow(k: int) -> int:
    global _g_table
    if not FIXED_BASE_TABLES:
        return pow(G, k, P)
    if _g_table is None:
        with _table_lock:
            if _g_table is None:
                _g_table = build_table(G, G_WINDOW)
    return table_pow(_g_table, k, G_WINDOW)


def peer_pow(y: int, k: int) -> int:
    if not FIXED_BASE_TABLES:
        return pow(y, k, P)
    with _table_lock:
        rows = _peer_tables.get(y)
        if rows is not None:
            _peer_tables.move_to_end(y)
    if rows is None:
        rows = build_table(y, PEER_WINDOW)
        with _table_lock:
            _peer_tables[y] = rows
            while len(_peer_tables) > PEER_CACHE_SIZE:
                _peer_tables.popitem(last=False)
    return table_pow(rows, k, PEER_WINDOW)


def warm_up(public_key: dict = None) -> None:
    """Build the G table (and optionally a recipient's table) ahead of the first message."""
    g_pow(1)
    if public_key is not None:
        peer_pow(validate_public_key(public_key), 1)


def validate_public_key(public_key: dict) -> int:
    """Check ``public_key`` uses our group and a sane ``y``; return ``y`` as an int."""
    try:
        p, g, y = int(public_key["p"]), int(public_key["g"]), int(public_key["y"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("malformed ElGamal public key")
    if p != P or g != G:
        raise ValueError("ElGamal public key uses an unsupported group")
    if not 1 < y < P - 1:
        raise ValueError("invalid ElGamal public value")
    return y


class ElGamalCipher:
    def __init__(self):
        self.x = random.StrongRandom().randint(2, Q - 1)  # private exponent
        self.y = pow(G, self.x, P)

    @property
    def public_key(self) -> dict:
        """Public parameters ``{"p", "g", "y"}`` as plain ints (safe to send as JSON)."""
        return {"p": P, "g": G, "y": self.y}

    def encrypt(self, plaintext: str, public_key: dict = None) -> list:
        """Encrypt for ``public_key`` (defaults to this cipher's own public key)."""
        return self.encrypt_bytes(plaintext.encode("utf-8"), public_key)

    def decrypt(self, blocks: list) -> str:
        return self.decrypt_bytes(blocks).decode("utf-8")

    def encrypt_bytes(self, data: bytes, public_key: dict = None) -> list:
        y = validate_public_key(public_key or self.public_key)
        rng = random.StrongRandom()
        blocks = []
        for i in range(0, max(len(data), 1), CHUNK_SIZE):
            m = bytes_to_long(b"\x01" + data[i:i + CHUNK_SIZE])
            k = rng.randint(1, Q - 1)
            blocks.append([g_pow(k), (m * peer_pow(y, k)) % P])
        return blocks

    def decrypt_bytes(self, blocks: list) -> bytes:
        data = b""
        for c1, c2 in blocks:
            c1, c2 = int(c1), int(c2)
            if not (0 < c1 < P and 0 < c2 < P):
                raise ValueError("ElGamal block out of range")
            m = (c2 * pow(pow(c1, self.x, P), -1, P)) % P
            chunk = long_to_bytes(m)
            if chunk[:1] != b"\x01":
                raise ValueError("ElGamal block was not encrypted for this key")
            data += chunk[1:]
        return data
