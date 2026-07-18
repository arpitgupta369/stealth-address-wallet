"""
demo.py - End-to-end walkthrough of dual-key stealth addresses.

Run:  python demo.py --demo

The story:
  1. Recipient "Nidhi" publishes a dual-key stealth address (A, B).
  2. Two DIFFERENT senders each pay her; a third, unrelated person pays
     someone else. All three outputs land in the same public "ledger".
  3. An outside observer stares at the ledger and cannot link any of it.
  4. Nidhi scans with her VIEW key, finds exactly her two outputs, and
     derives the one-time spend keys -- then actually signs to prove she
     can spend them.
  5. A watch-only auditor (view key only) can detect but NOT spend.
"""

from __future__ import annotations

import sys

from curve import mul_g, encode_point
from stealth import (
    generate_keys,
    send_to,
    scan,
    is_mine,
    one_time_private_key,
    schnorr_sign,
    schnorr_verify,
)


def short(point) -> str:
    """Short hex fingerprint of a point for tidy printing."""
    return encode_point(point).hex()[:20] + "..."


def rule(title: str) -> None:
    print("\n" + "=" * 66)
    print(title)
    print("=" * 66)


def run_demo() -> None:
    rule("1. Recipient publishes a dual-key stealth address")
    nidhi = generate_keys()
    print("Nidhi's PUBLIC address (safe to post anywhere):")
    print("  A (scan/view pub) :", short(nidhi.address.A))
    print("  B (spend pub)     :", short(nidhi.address.B))
    print("Her private scan key a and spend key b never leave her wallet.")

    # An unrelated recipient, to prove scans don't cross-detect.
    stranger = generate_keys()

    rule("2. Different senders each pay her; outputs hit the public ledger")
    out1 = send_to(nidhi.address, amount=150, index=0)      # sender Alice
    out2 = send_to(nidhi.address, amount=999, index=0)      # sender Bob
    out3 = send_to(stranger.address, amount=42, index=0)    # pays someone else
    ledger = [out1, out2, out3]
    for n, o in enumerate(ledger):
        print("output #%d  R=%s  P=%s" % (n, short(o.R), short(o.P)))

    rule("3. Outside observer tries to link -- and cannot")
    print("Both of Nidhi's outputs point at the SAME address (A, B), yet:")
    print("  out#0.P == out#1.P ?", out1.P == out2.P, " (one-time keys differ)")
    print("  out#0.R == out#1.R ?", out1.R == out2.R, " (tx keys differ too)")
    print("Nothing public reveals that out#0 and out#1 share a recipient.")
    print("Linking would require Nidhi's secret view key a (see step 4).")

    rule("4. Nidhi scans with her VIEW key and finds exactly hers")
    mine = scan(nidhi, ledger)
    print("Outputs detected as Nidhi's:",
          [ledger.index(o) for o in mine], "-> expected [0, 1]")
    print("Stranger's output #2 detected by Nidhi?", is_mine(nidhi, out3),
          "(correctly False)")

    rule("5. Nidhi derives one-time spend keys and proves she can spend")
    for o in mine:
        x = one_time_private_key(nidhi, o)      # needs the SPEND key b
        derived_pub = mul_g(x)
        ok_key = derived_pub == o.P             # x*G must equal P
        sig = schnorr_sign(x, b"spend:" + encode_point(o.P))
        ok_sig = schnorr_verify(o.P, b"spend:" + encode_point(o.P), sig)
        print("output amount=%3d  x*G==P: %s  spend-signature valid: %s"
              % (o.amount, ok_key, ok_sig))

    rule("6. Watch-only auditor: view key detects, but cannot spend")
    # An auditor is given ONLY the view key a (spend key b withheld).
    class WatchOnly:
        a = nidhi.a
        b = 0                 # unknown -> auditor cannot know the real b
        A = nidhi.A
        B = nidhi.B
    auditor = WatchOnly()
    detected = [ledger.index(o) for o in ledger if is_mine(auditor, o)]
    print("Auditor (view key only) detects Nidhi's outputs:", detected)
    forged_x = one_time_private_key(auditor, out1)   # uses wrong b=0
    print("Auditor's derived key controls the output (x*G==P)?",
          mul_g(forged_x) == out1.P, "(False -> cannot spend without b)")

    rule("Summary")
    print("Unlinkable on-chain, detectable with the view key, spendable only")
    print("with the spend key. That is a dual-key stealth address.")


def main(argv) -> int:
    if "--demo" in argv or len(argv) == 0:
        run_demo()
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
