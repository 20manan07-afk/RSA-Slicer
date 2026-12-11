# RSA Slicer

A command-line tool that breaks weak RSA keys. Given the public values of a challenge (`n`, `e`, `c`), it recovers the secret message.

## Status

Work in progress.

- **Done:** RSA math and key generation, prime testing, challenge parser, the Fermat factorization attack, verifier, reporter, and the `analyze` command. All 39 tests pass.
- **Planned:** small exponent, Wiener, common modulus, and broadcast attacks. Connecting attack suggestions (`diagnosis.py`) to the command.

## Quick start

Run these from the project folder:

```
pip install -e .
python -m pytest
python -m rsa_slicer.key_generator
rsa-slicer analyze challenges/fermat.txt
```

- `pip install -e .` installs the `rsa-slicer` command.
- `python -m pytest` runs the tests.
- `python -m rsa_slicer.key_generator` creates a new weak challenge in `challenges/fermat.txt`.
- `rsa-slicer analyze challenges/fermat.txt` solves it and prints the recovered message.

## How it works

1. A challenge file holds only `n`, `e`, and `c`.
2. The Fermat attack works when the two secret primes are close together. It searches for `a` with `a² − n` a perfect square, which gives `p = a − b` and `q = a + b`.
3. From `p` and `q` it computes the private key `d`, then decrypts `c` to get the message.

## Project layout

- `rsa_slicer/`: the tool itself
  - `number_theory.py`, `prime_generator.py`, `rsa_core.py`: the math and RSA operations
  - `key_generator.py`: builds challenges
  - `parser.py`: reads challenge files
  - `attacks/`: attack modules (Fermat so far)
  - `verifier.py`, `diagnosis.py`, `reporter.py`, `main.py`: checking, suggestions, output, and the command
- `tests/`: automated checks for the code
- `challenges/`: puzzle files
- `docs/`: notes on the math and attacks (in progress)

## Limitations

- Key sizes are small (64 bits by default) so the demo runs instantly. Real RSA uses 2048 bits or more, where these attacks don't work.
- Only the Fermat attack is implemented. The command always uses it.