"""
curve.py - A minimal, readable elliptic-curve implementation over Python big-ints.

We use the real, well-documented short-Weierstrass curve **secp256k1**
    y^2 = x^3 + 7   (mod p)
because its parameters are public, standard, and easy to audit. The stealth
address scheme itself is *group-agnostic*: it only needs a cyclic group of
prime order with a hard discrete-log problem. Monero/CryptoNote use the
Edwards curve Ed25519 instead, but the algebra below is identical in spirit.

Everything here is pure Python standard library. This is an EDUCATIONAL
reference: the field/scalar arithmetic is NOT constant-time and leaks timing,
so it must never be used to protect real funds. See the README disclaimer.
"""

from __future__ import annotations

# --- secp256k1 domain parameters (SEC 2, v2) ------------------------------
# Prime field modulus.
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
# Curve coefficients y^2 = x^3 + A*x + B.
A = 0
B = 7
# Order of the base point G (a prime; scalars live in Z_N).
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
# Generator / base point G.
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


class Point:
    """An affine point on secp256k1, or the point at infinity (x=y=None)."""

    __slots__ = ("x", "y")

    def __init__(self, x, y):
        self.x = x
        self.y = y

    # The identity element of the group (a.k.a. "point at infinity").
    @classmethod
    def infinity(cls) -> "Point":
        return cls(None, None)

    def is_infinity(self) -> bool:
        return self.x is None

    def __eq__(self, other) -> bool:
        return isinstance(other, Point) and self.x == other.x and self.y == other.y

    def __hash__(self):
        return hash((self.x, self.y))

    def __repr__(self):
        if self.is_infinity():
            return "Point(infinity)"
        return "Point(0x%064x, 0x%064x)" % (self.x, self.y)

    def on_curve(self) -> bool:
        if self.is_infinity():
            return True
        return (self.y * self.y - (self.x * self.x * self.x + A * self.x + B)) % P == 0


G = Point(GX, GY)


def _inv_mod(k: int, m: int) -> int:
    """Modular inverse via Python's extended-Euclid (pow with -1, Py3.8+)."""
    return pow(k % m, -1, m)


def point_add(p: Point, q: Point) -> Point:
    """Group addition on secp256k1 in affine coordinates."""
    if p.is_infinity():
        return q
    if q.is_infinity():
        return p
    if p.x == q.x and (p.y + q.y) % P == 0:
        # P + (-P) = O
        return Point.infinity()
    if p.x == q.x and p.y == q.y:
        # Doubling: slope = (3x^2 + A) / (2y)
        s = (3 * p.x * p.x + A) * _inv_mod(2 * p.y, P) % P
    else:
        # Chord: slope = (y2 - y1) / (x2 - x1)
        s = (q.y - p.y) * _inv_mod(q.x - p.x, P) % P
    rx = (s * s - p.x - q.x) % P
    ry = (s * (p.x - rx) - p.y) % P
    return Point(rx, ry)


def scalar_mul(k: int, p: Point) -> Point:
    """Compute k*P via double-and-add. NOT constant-time (educational)."""
    k %= N
    result = Point.infinity()
    addend = p
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def mul_g(k: int) -> Point:
    """Convenience: k*G."""
    return scalar_mul(k, G)


def encode_point(p: Point) -> bytes:
    """SEC1 compressed encoding: 0x02/0x03 || x. Used as hash input."""
    if p.is_infinity():
        return b"\x00"
    prefix = b"\x03" if (p.y & 1) else b"\x02"
    return prefix + p.x.to_bytes(32, "big")
