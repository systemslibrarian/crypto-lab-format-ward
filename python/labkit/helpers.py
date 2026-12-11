"""Byte helpers shared with the browser Python editor."""

from functools import reduce

__all__ = ["hex", "xor", "blocks", "concat", "equal", "complement", "fill"]


def hex(text):
    if not isinstance(text, str):
        raise TypeError("hex expects hexadecimal text")
    return bytes.fromhex(text)


def _as_bytes(value, helper):
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, (list, tuple)) and all(type(item) is int and 0 <= item <= 255 for item in value):
        return bytes(value)
    raise TypeError(f"{helper} expects bytes or byte values")


def xor(*parts):
    arrays = [_as_bytes(part, "xor") for part in parts]
    if len(arrays) < 2 or any(len(part) != len(arrays[0]) for part in arrays[1:]):
        raise ValueError("xor expects at least two equal-length byte strings")
    return bytes(reduce(lambda left, right: left ^ right, values) for values in zip(*arrays))


def blocks(data, size=16):
    data = _as_bytes(data, "blocks")
    if type(size) is not int or size < 1 or len(data) % size:
        raise ValueError("blocks expects a positive exact block size")
    return [data[index:index + size] for index in range(0, len(data), size)]


def concat(*parts):
    return b"".join(_as_bytes(part, "concat") for part in parts)


def equal(left, right):
    return _as_bytes(left, "equal") == _as_bytes(right, "equal")


def complement(data):
    return bytes(value ^ 0xFF for value in _as_bytes(data, "complement"))


def fill(length, value=0):
    if type(length) is not int or not 0 <= length <= 4096 or type(value) is not int or not 0 <= value <= 255:
        raise ValueError("fill expects a length from 0 to 4096 and a byte value")
    return bytes([value]) * length
