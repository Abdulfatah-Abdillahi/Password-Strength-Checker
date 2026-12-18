# Password Strength Checker

A command-line tool that estimates how hard a password is to guess, and explains why. Written in Python with no dependencies.

Many checkers only count character types, so `Password123!` passes. This one looks for the predictable parts an attacker would try first and scores them accordingly.

> **Demonstration project.** Built to illustrate password security concepts. It is not a security product and has not been audited.

## Features

- Checks known data breaches through [Have I Been Pwned](https://haveibeenpwned.com/Passwords)
- Detects common passwords, including swaps such as `P@ssw0rd`
- Detects words, keyboard runs, sequences, repeats, years and dates
- Estimates entropy and offline crack time
- Explains each issue and suggests fixes
- Accepts a custom wordlist and personal terms to check against
- Hides input, and never prints, stores or sends the password

## Getting started

Requires Python 3.10 or later.

```bash
git clone https://github.com/Abdulfatah-Abdillahi/Password-Strength-Checker.git
cd Password-Strength-Checker
python password_checker.py
```

### Options

| Option | Purpose |
|---|---|
| `--personal WORD [WORD ...]` | Penalize names, pets or places found in the password |
| `--wordlist FILE` | Add common passwords from a file, one per line |
| `--offline` | Skip the breach check |

## Example

Checking `Elephant2024!` with `--offline`:

```text
Strength:   [######--------------] Weak
Entropy:    about 32.0 bits
Crack time: less than a second (offline attack, 10 billion guesses/sec)

Issues:
  - Contains what looks like a word or name
  - Contains a year

Suggestions:
  - Replace the predictable parts with random characters or words
  - Easiest fix: 5 or more random words, or a password manager
```

More results, also with `--offline`:

| Password | Rating | Estimated entropy |
|---|---|---|
| `Elephant2024!` | Weak | 32 bits |
| `Password123!` | Weak | 34 bits |
| `walnut-copper-jigsaw-meadow-tunnel` | Strong | 78 bits |
| `xK9#mQ2$vL7pR4!z` | Very strong | 105 bits |

These are published examples, so don't use them as real passwords.

## How it works

1. **Find patterns.** Each predictable section gets a low cost in bits. A year costs about 7 bits, for example.
2. **Find the cheapest route.** Dynamic programming finds the lowest-cost way to build the password from patterns and single characters, since an attacker takes the easiest path.
3. **Rate the total.**

| Bits | Rating |
|---|---|
| Under 28 | Very weak |
| 28 to 44 | Weak |
| 45 to 59 | Moderate |
| 60 to 79 | Strong |
| 80 or more | Very strong |

Passwords that are under 8 characters or found in a breach are always rated Very weak.

### Breach check

The password never leaves your computer. The program hashes it with SHA-1 and sends only the first 5 characters of the hash. Have I Been Pwned returns every breached hash starting with those characters, and the program looks for a match locally. This technique is called k-anonymity.

## Tests

```bash
python -m unittest -v
```

## Limitations

- The built-in list has only about 100 common passwords. Use `--wordlist` for broader coverage.
- Word detection is a heuristic based on pronounceable text, so it can misjudge some strings.
- Crack times are rough. They assume a fast, unsalted hash; slow hashes such as bcrypt or Argon2 take far longer.
- A password that isn't found in a breach is not necessarily safe. It just isn't in that database.

## License

[MIT](LICENSE)
