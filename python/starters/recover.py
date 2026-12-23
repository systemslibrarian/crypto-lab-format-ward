def recover(oracle) -> bytes:
    # oracle.examples(q) may be called once per game, with 1 <= q <= 8192
    # (1 <= q <= 128 in the warm-up). It returns a dict:
    #   sample['known']        the known message X' as a number (its "code")
    #   sample['domainBits']   bits in one message: 8 in the warm-up, 4 otherwise
    #   sample['halfBits']     bits in one half: 4 in the warm-up, 2 otherwise
    #   sample['tweaks']       q, the number of tweaks you asked for
    #   sample['ciphertexts']  2q bytes. For tweak t, ciphertexts[2 * t] is the
    #                          ciphertext of X' and ciphertexts[2 * t + 1] is the
    #                          ciphertext of the target X.
    # A code keeps the left half in the high bits:
    #   left = code >> half_bits,  right = code & ((1 << half_bits) - 1)
    sample = oracle.examples(1)
    print(sample)  # look at one answer; remove this line once you ask for many tweaks
    known = sample['known']
    half_bits = sample['halfBits']
    size = 1 << half_bits
    known_left = known >> half_bits
    right = known & (size - 1)  # X and X' share this right half
    # TODO: ask for more tweaks and use the ciphertext pairs to find L,
    # the left half of the target X.
    # Placeholder: one guess at a left half other than L'.
    left = (known_left + 1) % size
    return bytes([(left << half_bits) | right])
