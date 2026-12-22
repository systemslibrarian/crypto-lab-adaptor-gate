"""secp256k1 and BIP-340 verification in plain Python, for this classroom game only.

It is slow, it is not constant time, and nobody has checked it against side channels: never use
it for a real key. It follows the text of BIP 340
(https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki, sections Specification and
Verification). tests/test_kit.py checks it against all published BIP 340 test vectors.

Your own program does not need this file: both exercises need only arithmetic modulo n.
"""

import hashlib

# The field size p, the group order n and the generator G of secp256k1 (BIP 340, Specification).
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def add(a, b):
    """Add two points. None is the point at infinity."""
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def negate(a):
    """The point with the same x and the other y."""
    return None if a is None else (a[0], (P - a[1]) % P)


def multiply(k, point=G):
    """k times a point, by double and add."""
    result = None
    for bit in bin(k % N)[2:]:
        result = add(result, result)
        if bit == "1":
            result = add(result, point)
    return result


def even_y(k):
    """The one of k and n - k whose point has an even y, and that point (BIP 340, Default Signing)."""
    point = multiply(k)
    return (k, point) if point[1] % 2 == 0 else (N - k, negate(point))


def lift_x(x):
    """The point with this x coordinate and an even y, or None (BIP 340, lift_x)."""
    if not 0 <= x < P:
        return None
    c = (pow(x, 3, P) + 7) % P
    y = pow(c, (P + 1) // 4, P)
    if y * y % P != c:
        return None
    return x, (y if y % 2 == 0 else P - y)


def to_bytes(number):
    """A number below 2^256 -> 32 bytes, most significant byte first."""
    return number.to_bytes(32, "big")


def tagged_hash(tag, data):
    """SHA256(SHA256(tag) || SHA256(tag) || data)."""
    tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()


def challenge(sum_x, public, message):
    """The number e that ties a signature to its nonce point, its key and its message."""
    return int.from_bytes(tagged_hash("BIP0340/challenge", sum_x + public + message), "big") % N


def verify(public, message, signature):
    """BIP 340 Verification: True when the signature is valid."""
    if len(signature) != 64 or len(public) != 32:
        return False
    point = lift_x(int.from_bytes(public, "big"))
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if point is None or r >= P or s >= N:
        return False
    e = challenge(signature[:32], public, message)
    total = add(multiply(s), negate(multiply(e, point)))
    return total is not None and total[1] % 2 == 0 and total[0] == r
