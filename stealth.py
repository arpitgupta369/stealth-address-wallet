"""
stealth.py - Dual-key stealth addresses (CryptoNote / Monero style).

THE PROBLEM
-----------
If a recipient publishes one fixed public key and everyone pays it, every
payment is trivially linkable on-chain to that recipient. Stealth addresses
fix this: the *sender* derives a fresh, unlinkable one-time public key for
each payment, using Diffie-Hellman, so an outside observer cannot tell that
two outputs belong to the same person, and cannot even tell they belong to
the published address.

THE DUAL-KEY IDEA (why two keypairs?)
-------------------------------------
The recipient owns TWO keypairs:

  * scan / view key   (a, A = a*G)   -- used to *detect* incoming payments
  * spend key         (b, B = b*G)   -- used to *spend* a detected payment

The public address is the pair (A, B). Splitting the roles means you can hand
your *view key* a to a watch-only wallet or an auditor so they can find your
incoming payments, WITHOUT giving them the ability to spend (that needs b).

THE MATH (per output)
---------------------
Sender, paying address (A, B), picks a fresh random scalar r and publishes:

    R = r*G                                  (the "transaction public key")
    P = H_s( r*A || i ) * G  +  B            (the "one-time output key")

where i is the output index and H_s hashes a curve point to a scalar.

By Diffie-Hellman  r*A = r*(a*G) = a*(r*G) = a*R, so the recipient recomputes
the SAME shared secret from the public R using only the view key a:

    P' = H_s( a*R || i ) * G + B     and checks  P' == P     (detection)

If it matches, the output is theirs. The spendable one-time PRIVATE key is

    x = H_s( a*R || i ) + b   (mod N)        and indeed   x*G == P

because P = H_s*G + B = H_s*G + b*G = (H_s + b)*G. Computing x needs b, so a
watch-only holder of a can detect but not spend. Unlinkability comes from r
being fresh and secret per payment: R and P look like independent random
points to anyone without a.

All secret scalars come from `secrets` / `os.urandom` (a CSPRNG). The stdlib
`random` module is NEVER used for key material.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

from curve import N, G, Point, mul_g, scalar_mul, point_add, encode_point


# --------------------------------------------------------------------------
# Scalars and the hash-to-scalar function H_s
# --------------------------------------------------------------------------
def random_scalar() -> int:
    """A uniform non-zero scalar in [1, N-1] from the OS CSPRNG.

    secrets.randbelow uses os.urandom under the hood -- cryptographically
    secure. We never use the `random` module for anything secret.
    """
    return 1 + secrets.randbelow(N - 1)


def hash_to_scalar(*chunks: bytes) -> int:
    """H_s: hash arbitrary bytes to a scalar mod N (SHA-256 reduced mod N).

    Reducing a 256-bit digest mod N introduces a negligible modular bias
    (N is within 2^-128 of 2^256); acceptable for this teaching demo. A
    production scheme uses Keccak (Monero) plus wide reduction.
    """
    h = hashlib.sha256()
    for c in chunks:
        h.update(c)
    return int.from_bytes(h.digest(), "big") % N


def _index_bytes(i: int) -> bytes:
    return i.to_bytes(4, "big")


# --------------------------------------------------------------------------
# Key material and on-chain data
# --------------------------------------------------------------------------
@dataclass
class StealthKeys:
    """A recipient's full wallet: private scan/spend scalars + public points."""

    a: int          # private view / scan key
    b: int          # private spend key
    A: Point        # public view key  A = a*G
    B: Point        # public spend key B = b*G

    @property
    def address(self) -> "StealthAddress":
        """The shareable public address (A, B) -- no secrets in it."""
        return StealthAddress(self.A, self.B)


@dataclass
class StealthAddress:
    """The public dual-key address a sender pays to."""

    A: Point
    B: Point


@dataclass
class Output:
    """What the sender publishes on-chain for one payment.

    Carries NO information linking it to the recipient without the view key.
    `amount` is plaintext here purely so the demo can print something; real
    CryptoNote hides it with a commitment.
    """

    R: Point        # transaction public key r*G
    P: Point        # one-time output public key
    index: int      # output index i within the transaction
    amount: int     # cleartext for the demo only


def generate_keys() -> StealthKeys:
    """Create a fresh recipient wallet with independent scan and spend keys."""
    a = random_scalar()
    b = random_scalar()
    return StealthKeys(a=a, b=b, A=mul_g(a), B=mul_g(b))


# --------------------------------------------------------------------------
# Sender side
# --------------------------------------------------------------------------
def send_to(addr: StealthAddress, amount: int, index: int = 0) -> Output:
    """Derive a one-time output paying `addr`, using a fresh ephemeral r.

    Returns the public Output (R, P, index) that would go on-chain. The
    sender learns NOTHING that lets them later recognise the recipient
    spending it -- they don't know b.
    """
    r = random_scalar()                       # fresh per payment -> unlinkable
    R = mul_g(r)                              # transaction public key
    shared = scalar_mul(r, addr.A)           # r*A  == a*R  (ECDH shared point)
    h = hash_to_scalar(encode_point(shared), _index_bytes(index))
    P = point_add(mul_g(h), addr.B)          # P = H_s(rA||i)*G + B
    return Output(R=R, P=P, index=index, amount=amount)


# --------------------------------------------------------------------------
# Recipient side
# --------------------------------------------------------------------------
def is_mine(keys: StealthKeys, out: Output) -> bool:
    """Detection: does this output pay ME? Needs only the VIEW key a.

    Recompute the shared secret from public R via a*R, rebuild the expected
    one-time key, and compare to the published P.
    """
    shared = scalar_mul(keys.a, out.R)       # a*R == r*A
    h = hash_to_scalar(encode_point(shared), _index_bytes(out.index))
    expected_P = point_add(mul_g(h), keys.B)
    return expected_P == out.P


def one_time_private_key(keys: StealthKeys, out: Output) -> int:
    """Spend: derive the one-time PRIVATE key x for an output that is ours.

    x = H_s(a*R || i) + b  (mod N).  Requires the SPEND key b, so a
    watch-only wallet holding only a cannot compute this. Raises if the
    output is not actually ours.
    """
    if not is_mine(keys, out):
        raise ValueError("output does not belong to these keys")
    shared = scalar_mul(keys.a, out.R)
    h = hash_to_scalar(encode_point(shared), _index_bytes(out.index))
    return (h + keys.b) % N


def scan(keys: StealthKeys, outputs) -> list:
    """Watch-only scan: return the subset of outputs addressed to `keys`."""
    return [o for o in outputs if is_mine(keys, o)]


# --------------------------------------------------------------------------
# Proving control: a tiny Schnorr signature under the one-time key
# --------------------------------------------------------------------------
# Spending an output means proving you hold its one-time private key x with
# P = x*G. We demonstrate that with a textbook Schnorr signature. This is a
# teaching primitive, not a hardened, malleability-checked implementation.
def schnorr_sign(x: int, msg: bytes) -> tuple:
    """Sign msg with one-time private key x. Returns (R_point, s)."""
    k = random_scalar()                      # per-signature nonce, CSPRNG
    Rp = mul_g(k)
    e = hash_to_scalar(encode_point(Rp), encode_point(mul_g(x)), msg)
    s = (k + e * x) % N
    return Rp, s


def schnorr_verify(P: Point, msg: bytes, sig: tuple) -> bool:
    """Verify a Schnorr signature against one-time PUBLIC key P."""
    Rp, s = sig
    e = hash_to_scalar(encode_point(Rp), encode_point(P), msg)
    # Check s*G == R + e*P
    return mul_g(s) == point_add(Rp, scalar_mul(e, P))
