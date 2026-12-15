# ECDSA (Elliptic Curve Digital Signature Algorithm) in Python

A from-scratch Python implementation of the Elliptic Curve Digital Signature Algorithm (ECDSA) over **NIST P-256 (`secp256r1`)** with **SHA-256**, developed for the **ECRYP** course (Winter 2026/2027) at Warsaw University of Technology.

All core cryptographic primitives—finite field arithmetic, elliptic curve point operations, key generation, signing, verification, and serialization—are implemented manually without third-party cryptographic libraries. Only Python's standard library (`hashlib` for SHA-256 and `secrets` for cryptographically secure random number generation) is used.

## Authors
* **Sachit Mina** — Finite field arithmetic, elliptic curve engine, and math unit tests
* **Kidus Addis** — ECDSA protocol layer, serialization, CLI, and protocol/reference tests

## Requirements
* Python 3.10+ (no external packages required)

## Repository Structure
```text
.
├── src/
│   ├── field.py        # Iterative Extended Euclidean Algorithm and modular inverse
│   ├── curve.py        # Short Weierstrass curve math (add, double, scalar_mul) & SECP256R1
│   ├── ecdsa.py        # Keygen, sign, verify, and hex/SEC1 serialization
│   └── cli.py          # Command-line interface (keygen, sign, verify)
├── tests/
│   ├── test_math.py    # Unit tests for finite field and elliptic curve operations
│   └── test_ecdsa.py   # RFC 6979, NIST CAVP FIPS 186-4, negative, and nonce-reuse tests
├── docs/               # Project report and console screenshots
├── main.py             # Application entry point
└── README.md

```

## Key & Signature Formats

* **Private key:** 64 hex characters (32-byte big-endian integer in $[1, n-1]$)
* **Public key:** Uncompressed SEC1 format `04 || X || Y` (130 hex characters)
* **Signature:** Concatenated `r || s` (128 hex characters)

## Usage

### 1. Generate a Key Pair

Print keys to the console:

```bash
python main.py keygen

```

Save keys to `<name>.priv` (with `0600` permissions on Unix) and `<name>.pub`:

```bash
python main.py keygen -o mykey

```

*(Add `--force` to overwrite existing key files.)*

### 2. Sign a Message or File

Sign a text string and print the hex signature:

```bash
python main.py sign -k mykey.priv -m "Hello, ECDSA!"

```

Sign a file and write the signature to disk:

```bash
python main.py sign -k mykey.priv -f document.txt -o document.sig

```

### 3. Verify a Signature

Verify using a signature file:

```bash
python main.py verify -p mykey.pub -f document.txt -S document.sig

```

Verify using an inline hex signature:

```bash
python main.py verify -p mykey.pub -m "Hello, ECDSA!" -s <128-hex-char-signature>

```

### Exit Codes

* `0` — Success / Valid signature
* `1` — Error (invalid arguments, missing file, malformed key or signature)
* `2` — Invalid signature

## Running Tests

Run the complete test suite (27 tests covering field/curve math, RFC 6979 Appendix A.2.5 signing vectors, 10 official NIST CAVP FIPS 186-4 `[P-256, SHA-256]` vectors, negative edge cases, and a nonce-reuse private key recovery demo):

```bash
python -m unittest discover -s tests -v

```

```

Commit and push it to `main`:
```fish
git add README.md
git commit -m "docs: add project README with usage and test instructions"
git push origin main
```