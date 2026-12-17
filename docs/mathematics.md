# Mathematics behind RSA Slicer

This document explains the mathematics used by the project. Each step matches the code in `rsa_slicer/number_theory.py`, `prime_generator.py` and `rsa_core.py`.

## 1. Notation

- p and q: two distinct prime numbers
- n = p × q: the modulus, which is public
- φ(n) = (p − 1)(q − 1): Euler's totient of n, which is secret
- e: the public exponent
- d: the private exponent
- m: the message, with 0 ≤ m < n
- c: the ciphertext
- s: a signature
- a mod m: the remainder when a is divided by m

## 2. Prime generation

The function `random_prime` builds a random number with an exact bit length. It sets the highest bit, so the size is exact, and the lowest bit, so the number is odd. It then tests the number with the Miller-Rabin test.

For an odd number n > 2, write n − 1 = 2^s × d with d odd. Pick a random base a. The number passes a round if either a^d ≡ 1 (mod n), or a^(2^r × d) ≡ −1 (mod n) for some r < s. A composite number fails each round with probability at most 1/4. With 20 rounds, the error chance is at most 4^(−20), so a number that passes is almost certainly prime. The test is probabilistic, not a proof.

## 3. Euler's totient

For n = p × q with distinct primes p and q:

φ(n) = (p − 1)(q − 1)

φ(n) counts the numbers from 1 to n that share no factor with n. Computing it requires p and q, so only the key owner can compute it. Anyone who can factor n can compute φ(n).

## 4. Key generation

The function `generate_keypair` follows these steps:

1. Choose distinct primes p and q of about half the key size each. Reject the pair if n = p × q does not have the requested bit length.
2. Compute φ = (p − 1)(q − 1).
3. Choose a public exponent e that is odd, at least 3, and satisfies gcd(e, φ) = 1. The default is e = 65537.
4. Compute the private exponent d = e⁻¹ (mod φ).

The public key is (n, e). The private key is d, which is kept with n.

## 5. Euclid's algorithm and the Extended Euclidean Algorithm

Euclid's algorithm finds the greatest common divisor, gcd(a, b). Replace the pair (a, b) with (b, a mod b) until the second number is 0. The last non-zero number is the gcd.

The Extended Euclidean Algorithm does the same work while tracking two extra numbers x and y, so that:

a × x + b × y = gcd(a, b)

The function `extended_gcd` returns (g, x, y). It handles negative inputs by working with absolute values and restoring the signs at the end.

## 6. Modular inverse

The inverse of a modulo m is a number x such that a × x ≡ 1 (mod m). It exists only when gcd(a, m) = 1.

If gcd(a, m) = 1, the Extended Euclidean Algorithm gives x and y with a × x + m × y = 1. Then a × x ≡ 1 (mod m), and x mod m is the inverse.

Examples:
- The inverse of 3 modulo 7 is 5, because 3 × 5 = 15 = 2 × 7 + 1.
- The inverse of 6 modulo 9 does not exist, because gcd(6, 9) = 3.

## 7. Private exponent

The private exponent is d = e⁻¹ (mod φ(n)). It satisfies e × d ≡ 1 (mod φ(n)).

Example with p = 61, q = 53 and e = 17:
- n = 61 × 53 = 3233
- φ(n) = 60 × 52 = 3120
- d = 2753, because 17 × 2753 = 46801 = 15 × 3120 + 1

## 8. Modular exponentiation

The function `mod_pow` computes a^k mod m by repeated squaring. It squares the base at each step and multiplies it into the result only for the bits of k that are set. This needs about log₂(k) squarings instead of k multiplications.

Example: 2^10 mod 1000 = 1024 mod 1000 = 24.

Negative exponents are handled by first taking the modular inverse of the base.

## 9. Encryption

Encryption computes:

c = m^e (mod n)

The message must satisfy 0 ≤ m < n.

Example with n = 3233 and e = 17: the message 65 encrypts to c = 2790, because 65^17 mod 3233 = 2790.

## 10. Decryption

Decryption computes:

m = c^d (mod n)

It works because raising to e and then to d multiplies the exponents:

c^d = (m^e)^d = m^(ed)

Since e × d ≡ 1 (mod φ(n)), we can write ed = 1 + k × φ(n) for some whole number k. Euler's theorem then gives m^(ed) ≡ m (mod n) for messages that share no factor with n. Such messages are almost all messages, and the tool does not need the general case.

Example: 2790^2753 mod 3233 = 65.

## 11. Digital signatures

The project uses textbook RSA signatures, which apply the same arithmetic with the roles of the keys reversed:

- Signing: s = m^d (mod n), using the private key.
- Verifying: check that s^e (mod n) equals m, using the public key.

Example: signing 65 with d = 2753 gives s = 588. Verifying 588 with e = 17 gives 588^17 mod 3233 = 65, so the signature is valid.

If the message is changed to 43, the same signature fails, because 588^17 mod 3233 is 65, not 43.

These signatures sign the raw number with no hashing and no padding. They are for education only. Real systems use RSA-PSS, which adds randomised padding and a secure hash.

## 12. How the attacks use this mathematics

- **Fermat factorisation** works when p and q are close together. Then n = a² − b² for a = (p + q) / 2 and b = (q − p) / 2, so a search for a such that a² − n is a perfect square finds p and q. Once p and q are known, φ(n) and d follow.
- **Small public exponent** works when m^e < n. Then c = m^e exactly, with no reduction, so the integer e-th root of c is m.

See `attacks.md` for the preconditions and limitations of each attack.