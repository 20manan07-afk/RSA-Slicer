
# RSA-Slicer Architecture

## 1. Project Overview

RSA-Slicer is a command-line tool that analyses RSA challenge files, checks for selected weaknesses, recommends applicable attacks, and attempts to recover the original message.

The current implementation supports:
- Small Exponent Attack
- Fermat Factorization Attack
- Automatic attack selection
- Manual attack selection
- Verification of recovered plaintext and factors

## 2. Overall Workflow

1. The user provides a challenge file containing `n`, `e`, and `c`.
2. The parser reads and validates the input.
3. The diagnosis module checks for selected RSA weaknesses.
4. The tool recommends applicable attacks.
5. The CLI selects and executes an implemented attack.
6. The verifier checks the recovered result.
7. The reporter displays the result, evidence, and execution time.

## 3. Main Modules

| File | Responsibility |
|---|---|
| `main.py` | Handles CLI commands, attack selection, execution, and output. |
| `parser.py` | Reads and validates RSA challenge files. |
| `diagnosis.py` | Checks for weaknesses and recommends attacks. |
| `rsa_core.py` | Implements RSA key generation, encryption, decryption, and signatures. |
| `number_theory.py` | Provides mathematical operations such as GCD, modular inverse, and modular exponentiation. |
| `prime_generator.py` | Generates prime numbers for RSA key generation. |
| `key_generator.py` | Provides key-generation functionality. |
| `verifier.py` | Validates recovered factors and plaintext. |
| `reporter.py` | Formats attack results for display. |

## 4. Attack Modules

### Fermat Factorization

File: `attacks/fermat.py`

Attempts to factor the RSA modulus when its two prime factors are close together.

After recovering the factors, it calculates the private exponent and decrypts the ciphertext.

### Small Exponent Attack

File: `attacks/small_exponent.py`

Checks whether the ciphertext is an exact integer power of the message.

If `c = m^e` without modular reduction, the integer e-th root of `c` reveals the message.

## 5. Automatic and Manual Modes

### Automatic Mode

The diagnosis module recommends attacks based on detected weaknesses. The CLI runs the recommended implemented attacks in priority order.

### Manual Mode

The user can specify an attack using the `--attack` option. The CLI then runs only that attack.

## 6. Verification

The recovered plaintext is encrypted again using the public key.

If the resulting ciphertext matches the original ciphertext, the plaintext passes verification.

When factors are recovered, the tool also checks that they are distinct primes whose product equals `n`.

## 7. Important Limitation

Diagnosis is preliminary. Failure to detect a weakness does not prove that an RSA key is secure.

Only the attacks currently implemented in the toolkit can be executed. Other attack modules are not yet part of the working implementation.
