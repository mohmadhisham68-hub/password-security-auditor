# 🔐 Password Security Auditor

A Python-based defensive security tool that analyses password strength using real attacker methodologies — entropy calculation, pattern detection, crack time estimation, and common password checking.

> Built to demonstrate **defensive security thinking**: understanding how attackers break passwords so we can build better defences.

---

## Features

- 📊 **Entropy analysis** — calculates Shannon entropy bits (the real measure of password strength)
- ⏱️ **Crack time estimation** — estimates time to crack via online attack vs offline GPU rig
- ⚠️ **Pattern detection** — flags keyboard walks, sequential numbers, years, repeated chars
- 🚨 **Common password check** — validates against top 50 most-used passwords
- 🔬 **SHA-1 prefix** — generates k-anonymity hash prefix for HaveIBeenPwned lookup
- 📝 **JSON reports** — exportable audit results
- 📋 **Batch mode** — audit an entire list of passwords at once

---

## Usage

```bash
# Interactive mode (password input hidden)
python3 password_auditor.py

# Audit a specific password
python3 password_auditor.py --password "MyP@ssw0rd123!"

# Export report to JSON
python3 password_auditor.py --output report.json

# Batch audit a password list
python3 password_auditor.py --batch wordlist.txt --output batch_report.json
```

---

## Example Output

```
══════════════════════════════════════════════════════
  PASSWORD SECURITY AUDIT REPORT
══════════════════════════════════════════════════════
  Password   : ****************
  Length     : 16 characters
  Charset    : 94 possible characters
  Entropy    : 105.2 bits
  Score      : 91/100
  Grade      : A — Very Strong

  CHARACTER CLASSES PRESENT:
    Lowercase letters : ✓
    Uppercase letters : ✓
    Numbers           : ✓
    Special chars     : ✓

  ESTIMATED CRACK TIME:
    Online Attack 1K Per Sec          : 3.2 centuries
    Offline Gpu 10Billion Per Sec     : 12.6 years

  RECOMMENDATIONS:
    • Great password! Store it in a password manager.
══════════════════════════════════════════════════════
```

---

## Security Concepts Demonstrated

| Concept | Implementation |
|---|---|
| Shannon Entropy | `H = L × log₂(N)` where L=length, N=charset size |
| Brute Force Math | Combinations = charset^length |
| k-Anonymity | SHA-1 prefix for safe HIBP API lookup |
| Pattern Analysis | Regex-based detection of attacker heuristics |
| Defence in Depth | Multiple independent scoring dimensions |

---

## Skills Demonstrated

- Cryptographic concepts (entropy, hashing, SHA-1)
- Defensive security and password policy design
- Regular expressions for security pattern matching
- Python `getpass`, `hashlib`, `argparse`, `json`
- Risk assessment and reporting

---

## Requirements

```bash
# Pure Python standard library — no pip install needed
python3 --version  # Python 3.8+
```

---

*Part of my cybersecurity portfolio — Mohamed Hishamudeen*
