"""Public deterministic test vectors. Run with --check-subsets for the interpolation check."""
import hashlib
import itertools
import json
import sys


def product(x, y):
    full = 0
    for bit in range(8):
        if y & (1 << bit):
            full ^= x << bit
    for bit in range(14, 7, -1):
        if full & (1 << bit):
            full ^= 0x11b << (bit - 8)
    return full


field = [bytes(product(x, y) for y in range(256)) for x in range(256)]
inverse = [0] + [row.index(1) for row in field[1:]]


def evaluate(secret, coefficients, x):
    values = bytearray(32)
    for row in reversed([secret] + coefficients):
        values = bytearray(field[x][previous] ^ addend for previous, addend in zip(values, row))
    return bytes(values)


def interpolate_at_zero(coordinates, shares):
    result = bytearray(32)
    for x in coordinates:
        weight = 1
        for y in coordinates:
            if y != x:
                weight = field[weight][field[y][inverse[x ^ y]]]
        for i, value in enumerate(shares[x - 1]):
            result[i] ^= field[weight][value]
    return bytes(result)


rows = []
subsets = 0
for threshold in range(2, 16):
    stream = hashlib.shake_256(f'QV public Shamir oracle t={threshold}'.encode('ascii')).digest(32 * threshold)
    secret = stream[:32]
    coefficients = [stream[start:start + 32] for start in range(32, len(stream), 32)]
    shares = [evaluate(secret, coefficients, x) for x in range(1, 17)]
    frames = b''.join(b'QVSH\x00\x01\x00\x00' + bytes([x]) + share for x, share in enumerate(shares, 1))
    rows.append(dict(threshold=threshold, secret=secret.hex(), coefficients=stream[32:].hex(), framesSha3_512=hashlib.sha3_512(frames).hexdigest()))
    if '--check-subsets' in sys.argv[1:]:
        for n in range(threshold + 1, 17):
            for basis in itertools.combinations(range(1, n + 1), threshold):
                assert interpolate_at_zero(basis, shares) == secret
                subsets += 1
        corrupted = [bytes([shares[0][0] ^ 1]) + shares[0][1:]] + shares[1:]
        assert interpolate_at_zero(tuple(range(1, threshold + 1)), corrupted) != secret
if '--check-subsets' in sys.argv[1:]:
    assert subsets == 130903
    print(f'{subsets} correct subsets, 14 corrupted-share controls', file=sys.stderr)
print(json.dumps(rows, indent=2))
