# RSA-Slicer: Usage Guide

## 1. Installation

Clone the repository:

    git clone https://github.com/20manan07-afk/RSA-Slicer.git

Navigate into the project:

    cd RSA-Slicer

Create a virtual environment:

    python -m venv .venv

Activate it on Windows:

    .venv\Scripts\activate

Install the project:

    pip install -e ".[dev]"

## 2. Run the CLI

Run RSA-Slicer using:

    rsa-slicer --help

## 3. Analyze an RSA Challenge

Provide a challenge file containing:

    n = 3233
    e = 17
    c = 2790

Run:

    rsa-slicer challenge.txt

The toolkit analyzes the RSA parameters,
detects potential weaknesses and attempts
the applicable implemented attacks.

## 4. Available Attacks

- Fermat Factorization
- Small Exponent Attack

## 5. Digital Signatures

RSA-Slicer also supports RSA digital signature
operations.

## 6. Run Tests

Execute:

    python -m pytest -q

## 7. Important Note

RSA-Slicer is an educational cryptanalysis
toolkit. It is not intended for production
cryptographic security.