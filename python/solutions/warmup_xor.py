def recover(oracle) -> bytes:
    sample = oracle.examples(128)
    known = sample["known"]
    half_bits = sample["halfBits"]
    ciphertexts = sample["ciphertexts"]
    size = 1 << half_bits
    known_left = known >> half_bits
    votes = [0] * size
    for tweak in range(sample["tweaks"]):
        a_known = ciphertexts[2 * tweak] >> half_bits
        a_target = ciphertexts[2 * tweak + 1] >> half_bits
        votes[a_target ^ a_known ^ known_left] += 1
    best = max(range(size), key=lambda candidate: (votes[candidate], -candidate))
    return bytes([(best << half_bits) | (known & (size - 1))])
