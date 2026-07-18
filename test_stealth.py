"""
test_stealth.py - Correctness tests for the stealth-address wallet.

Run:  python -m unittest -v test_stealth
      python test_stealth.py

These verify the properties the scheme promises:
  * ECDH agreement:            r*A == a*R
  * detection round-trip:      recipient recognises their own outputs
  * key derivation:            x*G == P for detected outputs
  * spend proof:               Schnorr sig under x verifies; forgeries fail
  * non-detection:             other people's outputs are NOT detected
  * unlinkability:             repeat payments produce distinct (R, P)
  * watch-only safety:         view key detects but cannot spend
"""

import unittest

from curve import N, G, mul_g, scalar_mul, point_add, encode_point, Point
from stealth import (
    generate_keys,
    send_to,
    is_mine,
    one_time_private_key,
    scan,
    schnorr_sign,
    schnorr_verify,
    random_scalar,
)


class CurveTests(unittest.TestCase):
    def test_generator_on_curve(self):
        self.assertTrue(G.on_curve())

    def test_order_of_g(self):
        # N*G must be the identity element.
        self.assertTrue(scalar_mul(N, G).is_infinity())

    def test_distributive_scalar_mul(self):
        k = random_scalar()
        # k*G == G + G + ... via associativity check against doubling path
        self.assertEqual(scalar_mul(k, G), mul_g(k))

    def test_ecdh_agreement(self):
        a = random_scalar()
        r = random_scalar()
        A = mul_g(a)
        R = mul_g(r)
        # r*A == a*R  (the shared secret both sides can compute)
        self.assertEqual(scalar_mul(r, A), scalar_mul(a, R))


class StealthTests(unittest.TestCase):
    def setUp(self):
        self.recipient = generate_keys()
        self.other = generate_keys()

    def test_detection_roundtrip(self):
        out = send_to(self.recipient.address, amount=100)
        self.assertTrue(is_mine(self.recipient, out))

    def test_not_detected_by_stranger(self):
        out = send_to(self.recipient.address, amount=100)
        self.assertFalse(is_mine(self.other, out))

    def test_derived_key_matches_output(self):
        out = send_to(self.recipient.address, amount=7)
        x = one_time_private_key(self.recipient, out)
        # The one-time private key must generate exactly the published P.
        self.assertEqual(mul_g(x), out.P)

    def test_derive_rejects_foreign_output(self):
        out = send_to(self.other.address, amount=5)
        with self.assertRaises(ValueError):
            one_time_private_key(self.recipient, out)

    def test_spend_signature_verifies(self):
        out = send_to(self.recipient.address, amount=1)
        x = one_time_private_key(self.recipient, out)
        msg = b"pay to carol"
        sig = schnorr_sign(x, msg)
        self.assertTrue(schnorr_verify(out.P, msg, sig))

    def test_forged_spend_signature_rejected(self):
        out = send_to(self.recipient.address, amount=1)
        x = one_time_private_key(self.recipient, out)
        msg = b"pay to carol"
        sig = schnorr_sign(x, msg)
        # Tampering with the signed message must break verification.
        self.assertFalse(schnorr_verify(out.P, b"pay to attacker", sig))
        # A signature by a random key must not verify against P.
        wrong = schnorr_sign(random_scalar(), msg)
        self.assertFalse(schnorr_verify(out.P, msg, wrong))

    def test_scan_selects_correct_subset(self):
        mine_a = send_to(self.recipient.address, amount=10)
        mine_b = send_to(self.recipient.address, amount=20)
        theirs = send_to(self.other.address, amount=30)
        ledger = [mine_a, theirs, mine_b]
        found = scan(self.recipient, ledger)
        self.assertEqual(found, [mine_a, mine_b])

    def test_unlinkability_distinct_outputs(self):
        # Two payments to the SAME address must produce different public data.
        o1 = send_to(self.recipient.address, amount=100)
        o2 = send_to(self.recipient.address, amount=100)
        self.assertNotEqual(o1.R, o2.R)
        self.assertNotEqual(o1.P, o2.P)
        # ...yet both are still detectable as ours.
        self.assertTrue(is_mine(self.recipient, o1))
        self.assertTrue(is_mine(self.recipient, o2))

    def test_watch_only_cannot_spend(self):
        out = send_to(self.recipient.address, amount=100)

        # Auditor holds the view key a but NOT the spend key b.
        class WatchOnly:
            a = self.recipient.a
            b = 0                       # unknown to the auditor
            A = self.recipient.A
            B = self.recipient.B

        auditor = WatchOnly()
        # Detection still works with only the view key.
        self.assertTrue(is_mine(auditor, out))
        # But the derived key does NOT control the output.
        forged_x = one_time_private_key(auditor, out)
        self.assertNotEqual(mul_g(forged_x), out.P)


if __name__ == "__main__":
    unittest.main(verbosity=2)
