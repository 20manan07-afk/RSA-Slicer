
# RSA-Slicer: Automated RSA Cryptanalysis Toolkit

An educational command-line toolkit that analyses RSA public keys and ciphertexts to identify known weaknesses and attempt supported cryptanalytic attacks.

## Current Implementation Status

### RSA Core
- GCD calculation
- Extended Euclidean Algorithm
- Modular inverse
- Modular exponentiation
- Prime generation and primality testing
- RSA key generation
- RSA encryption and decryption
- RSA digital signatures and verification

### Implemented Cryptanalytic Attacks
- Fermat Factorization Attack
- Small Exponent Attack

### Automated Diagnosis
- Checks for small-exponent vulnerabilities.
- Checks whether RSA prime factors are close.
- Provides evidence for detected weaknesses.
- Recommends applicable implemented attacks.
- Supports automatic and manual attack selection.

### Verification
- Recovered factors are verified.
- Recovered plaintext is verified through encryption.
- Invalid challenge inputs are handled.

## Installation

Clone or download the repository.

Create and activate a virtual environment:

```bash
python -m venv .venv
```

Windows:

```powershell
.venv\Scripts\activate
```

Install the project:

```bash
pip install -e ".[dev]"
```

## Usage

Display available commands:

```bash
rsa-slicer --help
```

Display analysis options:

```bash
rsa-slicer analyze --help
```

Automatically analyse a challenge:

```bash
rsa-slicer analyze challenges/fermat.txt
```

Manually select Fermat:

```bash
rsa-slicer analyze --attack fermat challenges/fermat.txt
```

Manually select Small Exponent:

```bash
rsa-slicer analyze --attack small_exponent challenges/small_exponent.txt
```

## Challenge File Format

A challenge file contains the public RSA parameters:

```text
n = 3233
e = 17
c = 2790
```

Where:
- n = RSA modulus
- e = Public exponent
- c = Ciphertext

## Project Structure

```text
RSA-SLICER/
│
├── rsa_slicer/
│   ├── attacks/
│   │   ├── fermat.py
│   │   ├── small_exponent.py
│   │   ├── wiener.py
│   │   ├── common_modulus.py
│   │   └── broadcast.py
│   │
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
├── challenges/
├── tests/
├── docs/
├── pyproject.toml
└── README.md
```

## Running Tests

Run the complete automated test suite:

```bash
python -m pytest -v
```

## Limitations

- Currently implemented attacks are Fermat Factorization and Small Exponent.
- Wiener, Common Modulus and Broadcast attacks are not yet implemented.
- Textbook RSA signatures are educational demonstrations and are not secure for production use.
- A preliminary diagnosis that detects no weakness does not prove that an RSA key is secure.

## Disclaimer

RSA-Slicer is an educational cryptanalysis project intended for authorised testing and learning. It is not a production cryptographic security tool.
