def recover(oracle) -> bytes:
    sample = oracle.examples(1)
    known = sample["known"]
    half_bits = sample["halfBits"]
    size = 1 << half_bits
    known_left = known >> half_bits
    left = (known_left + 1) % size
    recovered = (left << half_bits) | (known & (size - 1))
    return bytes([recovered])
