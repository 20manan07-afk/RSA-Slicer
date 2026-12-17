
# RSA-Slicer: Implemented Attacks

RSA-Slicer currently implements two RSA cryptanalysis techniques.

## 1. Fermat Factorization Attack

**File:** `rsa_slicer/attacks/fermat.py`

### Objective

Factor the RSA modulus `n` into its two prime factors `p` and `q` when those factors are close to each other.

RSA uses:

`n = p × q`

Fermat's method represents an odd number as the difference of two squares:

`n = a² - b²`

Rearranging:

`n = (a - b)(a + b)`

Therefore:

- `p = a - b`
- `q = a + b`

### How the attack works

1. Calculate the integer square root of `n`.
2. Start with the smallest integer `a` whose square is greater than or equal to `n`.
3. Calculate `b² = a² - n`.
4. Check whether `b²` is a perfect square.
5. If it is, calculate the factors using `p = a - b` and `q = a + b`.
6. If it is not, increase `a` and repeat until factors are found or the step limit is reached.

### What happens after factorization?

Once `p` and `q` are recovered:

1. Calculate Euler's totient: `φ(n) = (p - 1)(q - 1)`.
2. Calculate the private exponent: `d = e⁻¹ mod φ(n)`.
3. Decrypt the ciphertext using `m = c^d mod n`.
4. Verify the recovered factors.

### Limitation

Fermat factorization is effective when the two prime factors are sufficiently close. It may fail within the configured step limit when the factors are too far apart.

The implementation uses a default maximum of 1,000,000 search steps.

---

## 2. Small Exponent Attack

**File:** `rsa_slicer/attacks/small_exponent.py`

### Objective

Recover the plaintext when RSA encryption produces an ordinary integer power without modular reduction.

RSA encryption is:

`c = m^e mod n`

If `m^e < n`, modular reduction does not change the result:

`c = m^e`

The plaintext can then be recovered by calculating the integer e-th root of `c`.

### How the attack works

1. Read `n`, `e`, and `c` from the challenge.
2. Validate the modulus, public exponent, and ciphertext.
3. Calculate the integer e-th root of `c`.
4. Check whether the recovered integer satisfies `m^e = c`.
5. If the equality holds, return the recovered plaintext.

### Example

Suppose:

`m = 42`

`e = 3`

Then:

`c = 42³ = 74088`

If `n` is greater than `74088`, the ciphertext remains `74088` because no modular reduction occurs.

Taking the integer cube root:

`∛74088 = 42`

The original plaintext is recovered.

### Limitation

This attack does not work against every RSA key with a small public exponent.

It requires the ciphertext to be an exact integer e-th power, which commonly occurs in textbook RSA when the message is small enough that `m^e < n`.

---

## 3. Comparison

| Feature | Fermat | Small Exponent |
|---|---|---|
| Main target | RSA modulus `n` | Ciphertext `c` |
| Weakness | Close prime factors | No modular reduction |
| Recovers | `p`, `q`, private exponent, plaintext | Plaintext |
| Main technique | Difference of squares | Integer e-th root |
| Main limitation | Factors must be sufficiently close | Ciphertext must be an exact e-th power |

## 4. Current Implementation Status

The following attacks are implemented:

- Fermat Factorization Attack
- Small Exponent Attack

Other attack modules, such as Wiener, Common Modulus, and Broadcast, are not currently implemented as working attacks.
