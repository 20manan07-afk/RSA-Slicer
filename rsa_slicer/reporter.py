def format_result(attack: str, result: dict | None, elapsed: float, error: str | None = None) -> str:
    lines = [f"Attack used:       {attack}", f"Time taken:        {elapsed:.3f} s"]

    if error is not None or result is None or "m" not in result:
        lines.append("Status:            failed")
        lines.append(f"Reason:            {error or 'no message was recovered'}")
        return "\n".join(lines)

    lines.append("Status:            solved")
    lines.append(f"Recovered message: {result['m']}")
    if "p" in result and "q" in result:
        lines.append(f"Factors:           p = {result['p']}, q = {result['q']}")
    if "steps" in result:
        lines.append(f"Iterations:        {result['steps']}")
    lines.append(f"Why it worked:     {explain_success(attack)}")
    return "\n".join(lines)


def explain_success(attack: str) -> str:
    explanations = {
        "fermat": "the two primes are close together, so n is close to a perfect square",
        "small_exponent": "the message raised to the small exponent is smaller than n, so no reduction happened",
    }
    return explanations.get(attack, "the attack's conditions were met")