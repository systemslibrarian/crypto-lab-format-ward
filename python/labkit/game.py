"""Native challenger matching Format Ward's four browser constructions."""

import secrets
from typing import NamedTuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


SPECS = {
    "feistel-ideal": (8, 4, 128),
    "ff3-1": (4, 2, 8192),
    "random-perm": (4, 2, 8192),
    "swap-or-not": (4, 2, 8192),
}
SWAP_OR_NOT_ROUNDS = 108


class GameError(Exception):
    """A fail-closed oracle or return-value error."""


class Outcome(NamedTuple):
    """One finished game, with the same title and detail as the page."""

    won: bool
    title: str
    detail: str
    target: int
    known: int
    guess: int


def _binary(code, width):
    return format(code, f"0{width}b")


class Draw:
    def __init__(self, random_bytes=secrets.token_bytes):
        self.random_bytes = random_bytes
        self.buffer = b""
        self.index = 0

    def bytes(self, length):
        value = self.random_bytes(length)
        if not isinstance(value, bytes) or len(value) != length:
            raise GameError("The entropy source returned an invalid byte string.")
        return value

    def below(self, bound):
        limit = 256 - 256 % bound
        while True:
            if self.index >= len(self.buffer):
                self.buffer = self.bytes(4096)
                self.index = 0
            value = self.buffer[self.index]
            self.index += 1
            if value < limit:
                return value % bound


def _sample_messages(half_bits, draw):
    size = 1 << half_bits
    known_left = draw.below(size)
    right = draw.below(size)
    target_left = (known_left + 1 + draw.below(size - 1)) % size
    return (known_left << half_bits) | right, (target_left << half_bits) | right


def _bits(code, width):
    return [(code >> (width - 1 - index)) & 1 for index in range(width)]


def _code(symbols):
    value = 0
    for symbol in symbols:
        value = (value << 1) | symbol
    return value


def _num_rev(values, radix):
    value = 0
    for symbol in reversed(values):
        value = value * radix + symbol
    return value


def _str_rev(value, length, radix):
    out = []
    for _ in range(length):
        out.append(value % radix)
        value //= radix
    return out


def _split_tweak(tweak):
    if len(tweak) != 7:
        raise GameError("FF3-1 tweak must contain seven bytes.")
    return (bytes((tweak[0], tweak[1], tweak[2], tweak[3] & 0xF0)),
            bytes((tweak[4], tweak[5], tweak[6], (tweak[3] & 0x0F) << 4)))


def ff3_1_encrypt_batch(key, radix, plaintexts, tweaks):
    """FF3-1 without the domain floor, independently mirroring the browser."""
    if len(plaintexts) != len(tweaks):
        raise GameError("Each plaintext needs one tweak.")
    if not plaintexts:
        return []
    count, length = len(plaintexts), len(plaintexts[0])
    u, v = (length + 1) // 2, length // 2
    left = [list(value[:u]) for value in plaintexts]
    right = [list(value[u:]) for value in plaintexts]
    splits = [_split_tweak(tweak) for tweak in tweaks]
    cipher = Cipher(algorithms.AES(key[::-1]), modes.ECB())
    for round_index in range(8):
        width = u if round_index % 2 == 0 else v
        modulus = radix ** width
        material = bytearray()
        for item in range(count):
            w = splits[item][1] if round_index % 2 == 0 else splits[item][0]
            block = bytearray(16)
            block[:4] = w
            block[3] ^= round_index
            number = _num_rev(right[item], radix)
            for index in range(15, 3, -1):
                block[index] = number & 0xFF
                number >>= 8
            material.extend(reversed(block))
        encryptor = cipher.encryptor()
        encrypted = encryptor.update(bytes(material)) + encryptor.finalize()
        for item in range(count):
            chunk = encrypted[16 * item:16 * (item + 1)]
            y = int.from_bytes(chunk[::-1], "big")
            value = (_num_rev(left[item], radix) + y) % modulus
            left[item], right[item] = right[item], _str_rev(value, width, radix)
    return [left[index] + right[index] for index in range(count)]


def _encrypt_examples(construction, known, target, q, draw, key):
    domain_bits, half_bits, _ = SPECS[construction]
    mask = (1 << half_bits) - 1
    out = bytearray(2 * q)
    if construction == "feistel-ideal":
        for tweak in range(q):
            tables = [dict() for _ in range(4)]

            def function(round_index, value):
                if value not in tables[round_index]:
                    tables[round_index][value] = draw.below(mask + 1)
                return tables[round_index][value]

            def encrypt(value):
                left, right = value >> half_bits, value & mask
                for round_index in range(4):
                    if round_index % 2 == 0:
                        left ^= function(round_index, right)
                    else:
                        right ^= function(round_index, left)
                return (left << half_bits) | right

            out[2 * tweak], out[2 * tweak + 1] = encrypt(known), encrypt(target)
        return bytes(out)
    if construction == "ff3-1":
        tweaks = []
        seen = set()
        while len(tweaks) < q:
            tweak = draw.bytes(7)
            if tweak not in seen:
                seen.add(tweak)
                tweaks.append(tweak)
        plaintexts, repeated = [], []
        for tweak in tweaks:
            plaintexts.extend((_bits(known, domain_bits), _bits(target, domain_bits)))
            repeated.extend((tweak, tweak))
        for index, symbols in enumerate(ff3_1_encrypt_batch(key, 2, plaintexts, repeated)):
            out[index] = _code(symbols)
        return bytes(out)
    if construction == "random-perm":
        domain = 1 << domain_bits
        for tweak in range(q):
            known_image = draw.below(domain)
            target_image = (known_image + 1 + draw.below(domain - 1)) % domain
            out[2 * tweak], out[2 * tweak + 1] = known_image, target_image
        return bytes(out)
    domain = 1 << domain_bits
    per_tweak = 3 * SWAP_OR_NOT_ROUNDS
    material = draw.bytes(per_tweak * q)
    for tweak in range(q):
        base = per_tweak * tweak

        def encrypt(value):
            for round_index in range(SWAP_OR_NOT_ROUNDS):
                offset = base + 3 * round_index
                round_key = material[offset] & (domain - 1)
                table = material[offset + 1] | material[offset + 2] << 8
                partner = round_key ^ value
                if (table >> max(value, partner)) & 1:
                    value = partner
            return value

        out[2 * tweak], out[2 * tweak + 1] = encrypt(known), encrypt(target)
    return bytes(out)


class MessageRecoveryGame:
    def __init__(self, construction="ff3-1", random_bytes=secrets.token_bytes):
        if construction not in SPECS:
            raise GameError("Unknown construction.")
        self.construction = construction
        self.domain_bits, self.half_bits, self.max_tweaks = SPECS[construction]
        self.draw = Draw(random_bytes)
        self.key = self.draw.bytes(32) if construction == "ff3-1" else b""
        self.known, self.target = _sample_messages(self.half_bits, self.draw)
        self.calls = 0
        self.closed = False
        self.failure = None

    def _available(self):
        if self.failure is not None:
            raise self.failure
        if self.closed:
            raise GameError("This game is already closed.")

    def examples(self, q):
        try:
            self._available()
            if type(q) is not int or not 1 <= q <= self.max_tweaks:
                raise GameError(f"examples(q) needs an integer q from 1 through {self.max_tweaks}.")
            if self.calls:
                raise GameError("examples(q) may be called once per game.")
            self.calls += 1
            return {
                "known": self.known,
                "domainBits": self.domain_bits,
                "halfBits": self.half_bits,
                "tweaks": q,
                "ciphertexts": _encrypt_examples(self.construction, self.known, self.target, q, self.draw, self.key),
            }
        except Exception as cause:
            self.failure = cause if isinstance(cause, GameError) else GameError(str(cause))
            raise self.failure

    def finish(self, answer):
        self._available()
        if type(answer) is not bytes or len(answer) != 1 or answer[0] >= 1 << self.domain_bits:
            self.failure = GameError(f"Return exactly one byte whose value is from 0 through {(1 << self.domain_bits) - 1}.")
            raise self.failure
        self.closed = True
        self.key = b""
        guess = answer[0]
        won = guess == self.target
        width = self.domain_bits
        detail = (f"Your answer was {_binary(guess, width)}; the target was {_binary(self.target, width)}; "
                  f"the known message was {_binary(self.known, width)}. Guessing a left half other than L\u2032 "
                  f"wins with probability 1/(M \u2212 1) = 1/{(1 << self.half_bits) - 1}.")
        return Outcome(won, "Target message recovered" if won else "Wrong message", detail, self.target, self.known, guess)
