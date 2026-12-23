def recover(oracle) -> bytes:
    sample = oracle.examples(128)  # the most tweaks the warm-up allows
    known = sample['known']
    half_bits = sample['halfBits']
    tweak_count = sample['tweaks']
    ciphertexts = sample['ciphertexts']
    size = 1 << half_bits
    known_left = known >> half_bits
    # Left-Half Recovery. The cipher adds halves with xor. For each tweak, the
    # left halves A (target) and A' (known) of the two ciphertexts satisfy
    # A xor A' = L xor L' more often than any other value. So each tweak votes
    # for A xor A' xor L', and the most frequent vote is our guess for L.
    votes = [0] * size
    for tweak in range(tweak_count):
        known_cipher_left = ciphertexts[2 * tweak] >> half_bits
        target_cipher_left = ciphertexts[2 * tweak + 1] >> half_bits
        votes[target_cipher_left ^ known_cipher_left ^ known_left] += 1
    # The value with the most votes wins; a tie goes to the smallest value.
    best = max(range(size), key=lambda candidate: (votes[candidate], -candidate))
    # The target shares its right half with the known message.
    recovered = (best << half_bits) | (known & (size - 1))
    return bytes([recovered])
