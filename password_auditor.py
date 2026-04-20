#!/usr/bin/env python3
"""
Password Security Auditor
=========================
Analyses password strength using security heuristics, checks against
common password lists, estimates crack time, and generates a detailed
security report. Demonstrates defensive security and risk assessment thinking.

Author : Mohamed Hishamudeen
Purpose: Cybersecurity portfolio — defensive security tooling
Usage  : python3 password_auditor.py
"""

import re
import math
import hashlib
import datetime
import json
import argparse
import getpass
from pathlib import Path

# ── Top 50 most commonly used passwords (attacker's first guesses) ──────────
COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "1234567",
    "password1", "iloveyou", "admin", "welcome", "monkey", "dragon",
    "master", "abc123", "letmein", "login", "hello", "qwerty", "111111",
    "sunshine", "princess", "shadow", "superman", "michael", "jessica",
    "passw0rd", "password123", "admin123", "root", "toor", "test",
    "guest", "user", "changeme", "1q2w3e4r", "qazwsx", "zxcvbn",
    "trustno1", "baseball", "football", "soccer", "hockey", "batman",
    "p@ssword", "p@$$word", "pass@123", "singapore", "s1ngapore"
}

# ── Keyboard walk patterns ───────────────────────────────────────────────────
KEYBOARD_WALKS = [
    "qwerty", "asdfgh", "zxcvbn", "qweasd", "1234567890",
    "!@#$%^", "qwertyuiop", "asdfghjkl"
]

# ── Character set sizes for entropy calculation ──────────────────────────────
CHARSET_SIZES = {
    "lowercase": 26, "uppercase": 26,
    "digits": 10,    "special": 32
}


def check_character_classes(password: str) -> dict:
    """Analyse which character classes are present."""
    return {
        "has_lowercase": bool(re.search(r"[a-z]", password)),
        "has_uppercase": bool(re.search(r"[A-Z]", password)),
        "has_digits":    bool(re.search(r"\d", password)),
        "has_special":   bool(re.search(r"[!@#$%^&*()\-_=+\[\]{}|;:',.<>?/`~\\\"\ ]", password)),
    }


def calculate_charset_size(classes: dict) -> int:
    """Calculate effective character set size from detected classes."""
    size = 0
    if classes["has_lowercase"]: size += CHARSET_SIZES["lowercase"]
    if classes["has_uppercase"]: size += CHARSET_SIZES["uppercase"]
    if classes["has_digits"]:    size += CHARSET_SIZES["digits"]
    if classes["has_special"]:   size += CHARSET_SIZES["special"]
    return size or 1


def calculate_entropy(password: str, charset_size: int) -> float:
    """Calculate Shannon entropy in bits: log2(charset^length)."""
    return len(password) * math.log2(charset_size)


def estimate_crack_time(entropy: float) -> dict:
    """
    Estimate time to crack at different attack speeds.
    Online attack  : ~1,000 guesses/sec (rate-limited login)
    Offline (GPU)  : ~10 billion guesses/sec (bcrypt cracking rig)
    """
    combinations = 2 ** entropy
    speeds = {
        "online_attack_1k_per_sec":       combinations / 1_000,
        "offline_gpu_10billion_per_sec":  combinations / 10_000_000_000,
    }

    def humanise(seconds: float) -> str:
        if seconds < 1:         return "Instantly"
        if seconds < 60:        return f"{seconds:.1f} seconds"
        if seconds < 3600:      return f"{seconds/60:.1f} minutes"
        if seconds < 86400:     return f"{seconds/3600:.1f} hours"
        if seconds < 31536000:  return f"{seconds/86400:.1f} days"
        if seconds < 3.15e9:    return f"{seconds/31536000:.1f} years"
        return f"{seconds/3.15e10:.1f} centuries"

    return {k: humanise(v) for k, v in speeds.items()}


def check_patterns(password: str) -> list:
    """Detect weak patterns that attackers exploit."""
    warnings = []
    low = password.lower()

    if low in COMMON_PASSWORDS:
        warnings.append("CRITICAL: This is one of the most commonly used passwords worldwide")

    for walk in KEYBOARD_WALKS:
        if walk in low:
            warnings.append(f"Keyboard walk pattern detected: '{walk}'")

    if re.search(r"(.)\1{2,}", password):
        warnings.append("Repeated characters detected (e.g. 'aaa', '111')")

    if re.search(r"(012|123|234|345|456|567|678|789|890|987|876|765|654|543|432|321|210)", password):
        warnings.append("Sequential number pattern detected")

    if re.search(r"(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq)", low):
        warnings.append("Sequential letter pattern detected")

    year_match = re.search(r"(19|20)\d{2}", password)
    if year_match:
        warnings.append(f"Year pattern detected: '{year_match.group()}' — common in targeted attacks")

    if re.search(r"password|passwd|pass|pwd", low):
        warnings.append("Contains the word 'password' — first thing attackers try")

    if re.search(r"admin|root|user|login|guest", low):
        warnings.append("Contains a default/generic username — highly guessable")

    return warnings


def score_password(password: str) -> dict:
    """Score password from 0–100 and assign a grade."""
    score = 0
    classes = check_character_classes(password)
    charset = calculate_charset_size(classes)
    entropy = calculate_entropy(password, charset)
    patterns = check_patterns(password)

    # Length scoring (up to 40 pts)
    length = len(password)
    if length >= 20: score += 40
    elif length >= 16: score += 35
    elif length >= 12: score += 25
    elif length >= 10: score += 15
    elif length >= 8:  score += 8
    else:              score += 0

    # Character diversity (up to 40 pts)
    score += 10 * sum(classes.values())

    # Entropy bonus (up to 20 pts)
    if entropy >= 80:   score += 20
    elif entropy >= 60: score += 15
    elif entropy >= 40: score += 10
    elif entropy >= 25: score += 5

    # Penalty for patterns
    score -= len(patterns) * 15
    score = max(0, min(100, score))

    # Grade assignment
    if score >= 85:   grade, label = "A", "Very Strong"
    elif score >= 70: grade, label = "B", "Strong"
    elif score >= 50: grade, label = "C", "Moderate"
    elif score >= 30: grade, label = "D", "Weak"
    else:             grade, label = "F", "Very Weak"

    return {
        "score": score, "grade": grade, "label": label,
        "entropy_bits": round(entropy, 2),
        "charset_size": charset,
        "length": length,
        "character_classes": classes,
        "pattern_warnings": patterns,
        "crack_estimates": estimate_crack_time(entropy)
    }


def sha1_hash(password: str) -> str:
    """Return SHA-1 hash of password (used for HaveIBeenPwned k-anonymity check)."""
    return hashlib.sha1(password.encode()).hexdigest().upper()


def print_report(password: str, result: dict, mask: bool = True) -> None:
    """Print a human-readable audit report to the terminal."""
    display = ("*" * len(password)) if mask else password
    grade   = result["grade"]
    label   = result["label"]
    score   = result["score"]

    # Colour-coded grade indicator (terminal)
    colors = {"A": "\033[92m", "B": "\033[92m", "C": "\033[93m",
              "D": "\033[91m", "F": "\033[91m"}
    reset = "\033[0m"
    c = colors.get(grade, "")

    print("\n" + "═" * 58)
    print("  PASSWORD SECURITY AUDIT REPORT")
    print("═" * 58)
    print(f"  Password   : {display}")
    print(f"  Length     : {result['length']} characters")
    print(f"  Charset    : {result['charset_size']} possible characters")
    print(f"  Entropy    : {result['entropy_bits']} bits")
    print(f"  Score      : {score}/100")
    print(f"  Grade      : {c}{grade} — {label}{reset}")
    print()

    print("  CHARACTER CLASSES PRESENT:")
    cc = result["character_classes"]
    print(f"    Lowercase letters : {'✓' if cc['has_lowercase'] else '✗'}")
    print(f"    Uppercase letters : {'✓' if cc['has_uppercase'] else '✗'}")
    print(f"    Numbers           : {'✓' if cc['has_digits'] else '✗'}")
    print(f"    Special chars     : {'✓' if cc['has_special'] else '✗'}")
    print()

    print("  ESTIMATED CRACK TIME:")
    for method, time in result["crack_estimates"].items():
        label_str = method.replace("_", " ").title()
        print(f"    {label_str:<40}: {time}")
    print()

    if result["pattern_warnings"]:
        print("  ⚠  SECURITY WARNINGS:")
        for w in result["pattern_warnings"]:
            print(f"    • {w}")
        print()

    sha1 = sha1_hash(password)
    print(f"  SHA-1 (k-anon prefix for HaveIBeenPwned check): {sha1[:5]}...")
    print("  → Check manually at: https://haveibeenpwned.com/Passwords")
    print()

    print("  RECOMMENDATIONS:")
    if result["length"] < 16:
        print("    • Increase length to 16+ characters")
    if not cc["has_uppercase"]:
        print("    • Add uppercase letters")
    if not cc["has_digits"]:
        print("    • Add numbers")
    if not cc["has_special"]:
        print("    • Add special characters (!@#$%^)")
    if result["pattern_warnings"]:
        print("    • Remove predictable patterns identified above")
    if score >= 85:
        print("    • Great password! Store it in a password manager.")
    print("═" * 58)


def main():
    parser = argparse.ArgumentParser(
        description="Password Security Auditor — Defensive cybersecurity tool"
    )
    parser.add_argument("--password", help="Password to audit (omit to enter securely)")
    parser.add_argument("--show",     action="store_true", help="Show password in output (default: masked)")
    parser.add_argument("--output",   help="Save full report to JSON file")
    parser.add_argument("--batch",    help="Audit passwords from a text file (one per line)")
    args = parser.parse_args()

    print("\n  Password Security Auditor | Mohamed Hishamudeen")
    print("  For defensive security education and testing only\n")

    if args.batch:
        # Batch mode — audit a list of passwords
        path = Path(args.batch)
        if not path.exists():
            print(f"[!] File not found: {args.batch}")
            return
        passwords = path.read_text().splitlines()
        results = []
        for pw in passwords:
            if pw.strip():
                r = score_password(pw.strip())
                results.append({"password_masked": "*" * len(pw), **r})
                print(f"  {pw[:3]}{'*'*(len(pw)-3):<20} Score: {r['score']:>3}/100  Grade: {r['grade']}  ({r['label']})")
        if args.output:
            with open(args.output, "w") as f:
                json.dump({"batch_audit": results, "timestamp": datetime.datetime.now().isoformat()}, f, indent=2)
            print(f"\n[*] Batch report saved to: {args.output}")
    else:
        # Single password mode
        if args.password:
            password = args.password
        else:
            password = getpass.getpass("  Enter password to audit (input hidden): ")

        result = score_password(password)
        print_report(password, result, mask=not args.show)

        if args.output:
            report = {
                "audit_metadata": {
                    "timestamp": datetime.datetime.now().isoformat(),
                    "tool": "PasswordAuditor v1.0 — Mohamed Hishamudeen"
                },
                "result": result
            }
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2)
            print(f"[*] Report saved to: {args.output}")


if __name__ == "__main__":
    main()
