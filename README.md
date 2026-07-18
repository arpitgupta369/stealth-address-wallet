# Stealth Address Wallet

**Dual-key (CryptoNote/Monero-style) stealth addresses in pure Python: unlinkable on-chain, detectable with a view key, spendable only with a spend key.**

## What this is

A stealth address lets a payer send funds to a fixed public address while producing a *fresh, unlinkable* destination key on-chain for every single payment. This is the privacy technique behind CryptoNote and Monero: instead of everyone paying one reused key (trivially traceable), the **sender** derives a one-time output key from the recipient's address using Elliptic-Curve Diffie-Hellman (ECDH). An outside observer cannot tell that two outputs belong to the same recipient, nor even connect an output back to the published address.

This repo implements the full **dual-key** variant: the recipient owns two keypairs, a **scan/view key** (to *detect* incoming payments) and a **spend key** (to *spend* them). That separation is what makes watch-only wallets and auditors possible without handing over spending power.

## How it works

The recipient publishes an address `(A, B)` where `A = a*G` (public view key) and `B = b*G` (public spend key), with `a`, `b` secret scalars and `G` a curve generator.

**Sender** (paying `(A, B)`, per output index `i`) picks a fresh random scalar `r` and publishes two points:

```
R = r*G                          # "transaction public key"
P = H_s( r*A || i ) * G  +  B    # "one-time output key"
```

**Recipient detection** uses the ECDH identity `r*A = r*(a*G) = a*(r*G) = a*R`, so from the public `R` and the *view key* `a` alone the recipient recomputes the same shared secret and checks:

```
P' = H_s( a*R || i ) * G + B      ->   is  P' == P ?
```

**Spending** an output that matches requires the *spend key* `b`. The one-time private key is:

```
x = H_s( a*R || i ) + b   (mod N)          and indeed   x*G == P
```

because `P = H_s*G + B = H_s*G + b*G = (H_s + b)*G`. Since `x` needs `b`, a watch-only holder of `a` can *find* payments but can never *spend* them.

**Unlinkability** follows from `r` being fresh and secret per payment: `R` and `P` look like independent random points to anyone without `a`. `H_s` is a hash-to-scalar function.

The curve is the real, well-documented **secp256k1** (`y^2 = x^3 + 7`), implemented over Python big-ints in `curve.py`. The scheme itself is group-agnostic; Monero uses Ed25519 instead, but the algebra is identical. See the disclaimer below on simplifications.

## Features

- Dual-keypair wallet: independent **scan/view** and **spend** keys (`generate_keys`).
- Sender-side one-time output derivation via ECDH (`send_to`).
- Recipient **detection** using only the view key (`is_mine`, `scan`).
- One-time **private key** derivation for spending (`one_time_private_key`), with `x*G == P` verified.
- A textbook **Schnorr signature** under the one-time key proving the recipient can actually spend, with forgery rejection.
- Demonstrated **unlinkability**: repeat payments to one address yield distinct `(R, P)`.
- **Watch-only** separation shown explicitly: view key detects, cannot spend.
- Pure Python standard library, no third-party dependencies.
- `secrets` / `os.urandom` (CSPRNG) for all key and nonce material - never `random`.

## Tech stack

- Python 3.8+ (uses `pow(k, -1, m)` modular inverse).
- Standard library only: `hashlib` (SHA-256), `secrets`, `dataclasses`.
- secp256k1 elliptic curve implemented from scratch over big-ints.

## Installation

```bash
git clone https://github.com/arpitgupta369/stealth-address-wallet.git
cd stealth-address-wallet
python --version          # 3.8 or newer; no pip install needed (stdlib only)
```

## Usage

Run the end-to-end demo:

```bash
python demo.py --demo
```

Expected output (key fingerprints are random each run):

```
==================================================================
4. Nidhi scans with her VIEW key and finds exactly hers
==================================================================
Outputs detected as Nidhi's: [0, 1] -> expected [0, 1]
Stranger's output #2 detected by Nidhi? False (correctly False)

==================================================================
5. Nidhi derives one-time spend keys and proves she can spend
==================================================================
output amount=150  x*G==P: True  spend-signature valid: True
output amount=999  x*G==P: True  spend-signature valid: True

==================================================================
6. Watch-only auditor: view key detects, but cannot spend
==================================================================
Auditor (view key only) detects Nidhi's outputs: [0, 1]
Auditor's derived key controls the output (x*G==P)? False (False -> cannot spend without b)
```

Run the test suite:

```bash
python -m unittest -v test_stealth
```

Expected:

```
test_ecdh_agreement (test_stealth.CurveTests.test_ecdh_agreement) ... ok
test_detection_roundtrip (test_stealth.StealthTests.test_detection_roundtrip) ... ok
test_derived_key_matches_output (test_stealth.StealthTests.test_derived_key_matches_output) ... ok
test_unlinkability_distinct_outputs (test_stealth.StealthTests.test_unlinkability_distinct_outputs) ... ok
test_watch_only_cannot_spend (test_stealth.StealthTests.test_watch_only_cannot_spend) ... ok
...
----------------------------------------------------------------------
Ran 13 tests in 1.0s

OK
```

## Project structure

```
stealth-address-wallet/
├── curve.py           # secp256k1 over big-ints: Point, add, scalar_mul, encode
├── stealth.py         # dual-key stealth scheme: keygen, send, scan, derive, Schnorr
├── demo.py            # narrated end-to-end walkthrough (python demo.py --demo)
├── test_stealth.py    # 13 correctness tests (unittest)
├── README.md
├── LICENSE
└── .gitignore
```

## Security / Educational disclaimer

**This is an educational / reference implementation. It is NOT audited, NOT constant-time, and NOT for production or real funds.**

Deliberate simplifications, stated plainly so the demonstrated pipeline stays correct while the code stays readable:

- **secp256k1, not Ed25519.** Monero/CryptoNote use Ed25519; the stealth scheme is group-agnostic so the math is identical, but this is not wire-compatible with any real chain.
- **Not constant-time.** The affine point arithmetic and `pow`-based inverse leak timing and are trivially side-channel-vulnerable. Real wallets use constant-time field arithmetic.
- **`H_s` is SHA-256 reduced mod N.** This has a negligible but nonzero modular bias; Monero uses Keccak with wide reduction. The Schnorr signature here is a textbook teaching primitive without malleability hardening or domain separation guarantees.
- **Amounts are cleartext** so the demo can print them; real CryptoNote hides amounts with commitments and range proofs.
- No sub-address derivation, no key images / double-spend protection, no transaction structure - only the stealth-address key derivation and detection are modeled.

Use it to learn how stealth addresses work. Do not use it to guard anything valuable.

---

Built by **Arpit Gupta** - [GitHub](https://github.com/arpitgupta369) . [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/)
