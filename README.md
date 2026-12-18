
**Copyright (c) 2026 Manan Jain. All rights reserved.**

Unauthorized copying, redistribution, or modification of this project's source code is not permitted without prior written permission.

---


# RSA-Slicer: Automated RSA Cryptanalysis Toolkit

An educational command-line toolkit that analyses RSA public keys and ciphertexts to identify known weaknesses and attempt supported cryptanalytic attacks.

## Current Implementation Status

### RSA Core
- GCD calculation
- Extended Euclidean Algorithm
- Modular inverse
- Modular exponentiation
- Prime generation and primality testing (Miller-Rabin)
- RSA key generation
- RSA encryption and decryption
- Textbook RSA digital signatures and verification

### Implemented Cryptanalytic Attacks
- Fermat Factorization Attack
- Small Public Exponent Attack

### Automated Diagnosis
- Checks whether the ciphertext is an exact small-exponent power.
- Checks whether the RSA prime factors are close together, using a bounded Fermat probe.
- Records the evidence, the reason and a status for every check.
- Recommends the implemented attacks that apply.
- Supports automatic and manual attack selection.

Each check has one of four statuses:

| Status | Meaning |
|---|---|
| Confirmed vulnerability | The mathematical condition is proven by the numbers. |
| Potential vulnerability | The numbers suggest a weakness, but a missing value prevents proof. |
| No known weakness detected | The check's condition was not met. This does not prove the key is secure. |
| Attack unsuccessful or inconclusive | An attack ran, but its result could not be trusted. |

### Verification
- Recovered factors are checked to be distinct primes whose product is `n`.
- A recovered plaintext is encrypted again and must give back the ciphertext `c`.
- Invalid challenge files are reported with a clear message.

## Installation

Clone or download the repository, then open a terminal in the project folder.

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it.

Windows (PowerShell):

```powershell
.venv\Scripts\activate
```

Linux or macOS:

```bash
source .venv/bin/activate
```

Install the project and the test tools:

```bash
pip install -e ".[dev]"
```

This installs the `rsa-slicer` command, which then works from any folder.

## Usage

Display the available commands:

```bash
rsa-slicer --help
```

Display the analysis options:

```bash
rsa-slicer analyze --help
```

Analyse a challenge automatically. The tool diagnoses it and runs the recommended attacks:

```bash
rsa-slicer challenges/fermat.txt
```

This is the same as `rsa-slicer analyze challenges/fermat.txt`.

Run one attack only, for manual testing:

```bash
rsa-slicer analyze --attack fermat challenges/fermat.txt
rsa-slicer analyze --attack small_exponent challenges/small_exponent.txt
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Plaintext recovered and verified |
| 1 | Missing or invalid challenge file, or the challenge cannot be diagnosed in automatic mode |
| 2 | An attack ran but did not recover a verified plaintext, or the command was not understood |
| 3 | No weakness was detected, so no attack was run |

## Challenge File Format

A challenge file contains the public RSA parameters, one per line:

```text
n = 3233
e = 17
c = 2790
```

Where:
- `n` is the RSA modulus. It must be an odd number of at least 3.
- `e` is the public exponent. It must be an odd number greater than 1.
- `c` is the ciphertext. It must satisfy `0 <= c < n`.

Lines starting with `#` are comments. Each field may appear only once.

## Demonstration Challenges

Create the Fermat challenge, where the two primes are close together:

```bash
python -m rsa_slicer.key_generator
```

Create the small exponent challenge:

```bash
python -c "from pathlib import Path; from rsa_slicer.key_generator import generate_small_exponent_challenge as g, write_challenge as w; w(g(), Path('challenges/small_exponent.txt'))"
```

The file `challenges/safe_key.txt` contains an ordinary key that the tool should not break. Running `rsa-slicer challenges/safe_key.txt` should report that no weakness was detected and exit with code 3.

## Digital Signatures

```python
from rsa_slicer.rsa_core import generate_keypair, sign, verify_signature

n, e, d, p, q = generate_keypair(bits=64)
s = sign(42, d, n)
verify_signature(42, s, e, n)  # True
verify_signature(43, s, e, n)  # False: the message was changed
```

These are textbook signatures. They sign the raw number with no hashing or padding, so they are for learning only. Real systems use RSA-PSS.

## Project Structure

```text
RSA slicer/
│
├── rsa_slicer/
│   ├── attacks/
│   │   ├── fermat.py            implemented
│   │   ├── small_exponent.py    implemented
│   │   ├── wiener.py            placeholder, not implemented
│   │   ├── common_modulus.py    placeholder, not implemented
│   │   └── broadcast.py         placeholder, not implemented
│   │
│   ├── utils/                   shared helpers (currently unused)
│   ├── number_theory.py
│   ├── prime_generator.py
│   ├── rsa_core.py
│   ├── key_generator.py
│   ├── parser.py
│   ├── diagnosis.py
│   ├── verifier.py
│   ├── reporter.py
│   └── main.py
│
├── challenges/                  demonstration challenge files
├── tests/                       automated tests
├── docs/                        architecture, mathematics, attacks and usage notes
├── pyproject.toml
└── README.md
```

## Running Tests

Run the complete automated test suite:

```bash
python -m pytest -v
```

The suite currently contains 200 tests.

## Limitations

- Only two attacks are implemented: Fermat Factorization and Small Public Exponent.
- Wiener, Common Modulus and Broadcast attacks are planned but not yet implemented, so diagnosis never recommends them.
- The Fermat probe stops after 1000 steps. Failing to find close factors within that limit does not prove the modulus is secure.
- The demonstration keys are small (64 bits by default) so that they run instantly. Real RSA uses 2048 bits or more, where these attacks do not work.
- Textbook RSA signatures are for education only and are not secure for production use.

## Disclaimer

RSA-Slicer is an educational cryptanalysis project intended for authorised testing and learning. It is not a production cryptographic security tool.