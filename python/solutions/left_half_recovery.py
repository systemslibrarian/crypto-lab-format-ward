def recover(oracle) -> bytes:
    sample = oracle.examples(8192)  # the most tweaks this game allows
    known = sample['known']
    half_bits = sample['halfBits']
    tweak_count = sample['tweaks']
    ciphertexts = sample['ciphertexts']
    size = 1 << half_bits

    # FF3-1 does not use xor. It adds halves modulo 4, and it adds the numbers
    # of the REVERSED halves: the half with bits "ab" counts as 2b + a. So swap
    # the two bits of a half before adding or subtracting.
    def numeral(half: int) -> int:
        return ((half & 1) << 1) | (half >> 1)

    # Left-Half Recovery in FF3-1's own group: for each tweak, A - A' is a little
    # more often L - L' than any other value. Each tweak votes for A - A' + L'.
    known_left = numeral(known >> half_bits)
    votes = [0] * size
    for tweak in range(tweak_count):
        known_cipher_left = numeral(ciphertexts[2 * tweak] >> half_bits)
        target_cipher_left = numeral(ciphertexts[2 * tweak + 1] >> half_bits)
        vote = (target_cipher_left - known_cipher_left + known_left) % size
        votes[vote] += 1
    # The bias is small, so thousands of votes are needed. A tie goes to the smallest value.
    best = max(range(size), key=lambda candidate: (votes[candidate], -candidate))
    # Turn the winning number back into a half (the swap undoes itself) and keep
    # the right half that the target shares with the known message.
    recovered = (numeral(best) << half_bits) | (known & (size - 1))
    return bytes([recovered])
