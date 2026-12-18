#!/usr/bin/env python3
"""Password strength checker (standard library only).

Estimates how hard a password is to guess. Predictable parts (common passwords,
words, sequences, keyboard runs, repeats, years) count for far less than
random characters. Also checks Have I Been Pwned for known breaches.

Usage:
    python password_checker.py
    python password_checker.py --personal abdul toronto
    python password_checker.py --wordlist rockyou.txt
    python password_checker.py --offline

The password is read from a hidden prompt, and is never printed or stored.
"""

import argparse
import getpass
import hashlib
import math
import re
import string
import sys
import urllib.request
from dataclasses import dataclass, field

MIN_LENGTH = 8
GOOD_LENGTH = 12
GUESSES_PER_SECOND = 1e10  # offline attack on a fast, unsalted hash

# (minimum bits, label), strongest first
RATINGS = [
    (80, "Very strong"),
    (60, "Strong"),
    (45, "Moderate"),
    (28, "Weak"),
    (0, "Very weak"),
]

COMMON = set(
    """password passw0rd 123456 123456789 12345678 12345 1234567 qwerty abc123
    111111 123123 000000 iloveyou admin administrator welcome monkey dragon
    letmein login princess sunshine football baseball basketball superman
    batman master shadow michael jennifer jordan hunter ashley charlie
    trustno1 starwars freedom whatever secret summer winter spring autumn
    hello computer internet samsung google pokemon soccer hockey killer
    pepper ginger cookie cheese banana chocolate flower purple orange
    silver golden diamond mustang ferrari yankees liverpool chelsea
    arsenal access test guest root user changeme default temp love
    correcthorsebatterystaple""".split()
)

LEET = str.maketrans("@4310$57!", "aaeiosst" + "i")
KEY_ROWS = ["`1234567890-=", "qwertyuiop[]", "asdfghjkl;'", "zxcvbnm,./"]
SEQUENCES = [string.ascii_lowercase, "0123456789", *KEY_ROWS]
YEAR = re.compile(r"(?<!\d)(?:19|20)\d{2}(?!\d)")
DATE = re.compile(r"(?<!\d)\d{1,2}([/.\-])\d{1,2}\1(?:\d{4}|\d{2})(?!\d)")
REPEAT = re.compile(r"(.+?)\1{2,}|(.{2,})\2", re.DOTALL)
# One word: all lowercase, all uppercase, or Capitalised
WORD = re.compile(r"[A-Z]?[a-z]{3,}|[A-Z]{4,}")


@dataclass
class Match:
    start: int
    end: int
    bits: float
    reason: str


@dataclass
class Result:
    rating: str
    bits: float
    crack_time: str
    issues: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)


def pool_size(password: str) -> int:
    """Size of the character set an attacker would have to try."""
    size = 0
    if any(c in string.ascii_lowercase for c in password):
        size += 26
    if any(c in string.ascii_uppercase for c in password):
        size += 26
    if any(c in string.digits for c in password):
        size += 10
    if any(c in string.punctuation + " " for c in password):
        size += 33
    if any(ord(c) > 126 for c in password):
        size += 100
    return max(size, 1)


def lower(text: str) -> str:
    """Lowercase ASCII only, so that the length never changes."""
    return "".join(c.lower() if c.isascii() else c for c in text)


def find_listed(password: str, words: set[str], bits: float, reason: str):
    """Find listed words inside the password, including l33t spellings."""
    plain = lower(password)
    variants = {plain, plain.translate(LEET)}
    n = len(password)
    for start in range(n):
        for end in range(start + 4, n + 1):
            if any(v[start:end] in words for v in variants):
                chunk = password[start:end]
                extra = 0 if chunk == chunk.lower() else 1
                extra += 0 if chunk.isalpha() or chunk.isdigit() else 2
                yield Match(start, end, bits + extra, reason)


def find_sequences(password: str):
    """Find runs such as abcd, 4321, qwer or lkjh (4 or more characters)."""
    text = lower(password)
    for base in SEQUENCES:
        for line in (base, base[::-1]):
            start = 0
            while start < len(text) - 3:
                end = start + 4
                if text[start:end] not in line:
                    start += 1
                    continue
                while end < len(text) and text[start : end + 1] in line:
                    end += 1
                bits = 6 + math.log2(end - start)
                yield Match(start, end, bits, "Contains a keyboard run or sequence")
                start = end


def looks_like_word(text: str) -> bool:
    """Rough test for pronounceable text, to catch words not in any list."""
    text = text.lower()
    ratio = sum(c in "aeiouy" for c in text) / len(text)
    return 0.2 <= ratio <= 0.7 and not re.search(r"[^aeiouy]{5}", text)


def find_patterns(password: str, pool: int):
    char_bits = math.log2(pool)
    for m in REPEAT.finditer(password):
        unit = m.group(1) or m.group(2)
        times = len(m.group()) / len(unit)
        bits = len(unit) * char_bits + math.log2(times)
        yield Match(m.start(), m.end(), bits, "Contains repeated characters or blocks")
    for m in DATE.finditer(password):
        yield Match(m.start(), m.end(), 16, "Contains a date")
    for m in YEAR.finditer(password):
        yield Match(m.start(), m.end(), 7, "Contains a year")
    for m in WORD.finditer(password):
        if looks_like_word(m.group()):
            # About 13 bits for a random word from a 7,776-word list
            bits = max(13, 2.3 * len(m.group()))
            yield Match(m.start(), m.end(), bits, "Contains what looks like a word or name")


def cheapest_split(password: str, matches: list[Match], pool: int):
    """Find the cheapest way to build the password from patterns and characters.

    An attacker takes the easiest route, so we use the minimum total.
    """
    by_end: dict[int, list[Match]] = {}
    for m in matches:
        by_end.setdefault(m.end, []).append(m)

    char_bits = math.log2(pool)
    best: list[tuple[float, Match | None]] = [(0.0, None)]
    for i in range(1, len(password) + 1):
        c = password[i - 1]
        # A separator that was already used (word-word-word) adds very little
        reused = not c.isalnum() and c in password[: i - 1]
        options = [(best[i - 1][0] + (1 if reused else char_bits), None)]
        options += [(best[m.start][0] + m.bits, m) for m in by_end.get(i, [])]
        best.append(min(options, key=lambda option: option[0]))

    used, i = [], len(password)
    while i > 0:
        match = best[i][1]
        if match:
            used.append(match)
            i = match.start
        else:
            i -= 1
    return best[-1][0], used[::-1]


def format_time(bits: float) -> str:
    """Average time to guess, at GUESSES_PER_SECOND."""
    seconds = 2 ** min(bits - 1, 500) / GUESSES_PER_SECOND
    if seconds < 1:
        return "less than a second"
    for name, size in [
        ("year", 31_557_600), ("day", 86_400), ("hour", 3_600),
        ("minute", 60), ("second", 1),
    ]:
        if seconds >= size:
            count = seconds / size
            if name == "year" and count > 1e6:
                return "over a million years"
            count = round(count)
            return f"about {count:,} {name}{'' if count == 1 else 's'}"
    return "less than a second"


def breach_count(password: str) -> int | None:
    """Times the password appears in known breaches, or None if the check fails.

    Only the first 5 characters of the SHA-1 hash are sent. The site returns
    every hash that starts with them, and we look for ours on this computer.
    """
    digest = hashlib.sha1(password.encode()).hexdigest().upper()
    request = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{digest[:5]}",
        headers={"User-Agent": "password-strength-checker"},
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            lines = response.read().decode().splitlines()
    except OSError:
        return None
    counts = dict(line.split(":") for line in lines)
    return int(counts.get(digest[5:], 0))


def check_password(password, personal=(), common=COMMON, breaches=0) -> Result:
    """Rate a password and explain the rating."""
    if not password:
        return Result("Very weak", 0.0, format_time(0), ["Password is empty"],
                      [f"Use at least {GOOD_LENGTH} characters"])

    pool = pool_size(password)
    personal_words = {lower(p) for p in personal if len(p) >= 4}
    matches = [
        *find_listed(password, common, 7, "Contains a very common password or word"),
        *find_listed(password, personal_words, 3, "Contains your personal information"),
        *find_sequences(password),
        *find_patterns(password, pool),
    ]
    bits, used = cheapest_split(password, matches, pool)

    issues = list(dict.fromkeys(m.reason for m in used))
    if len(password) < MIN_LENGTH:
        bits = min(bits, 27.9)  # too short to rate above Very weak
        issues.insert(0, f"Only {len(password)} characters long")
    if breaches:
        bits = min(bits, 27.9)  # attackers already have it
        issues.insert(0, f"Found {breaches:,} times in known data breaches")

    rating = next(label for minimum, label in RATINGS if bits >= minimum)

    suggestions = []
    if breaches:
        suggestions.append("Don't use this password, and change it anywhere you already do")
    if bits < 60:
        if len(password) < GOOD_LENGTH:
            suggestions.append(f"Use at least {GOOD_LENGTH} characters; length helps the most")
        if used:
            suggestions.append("Replace the predictable parts with random characters or words")
        if pool < 60:
            suggestions.append("Mix in other character types (upper, lower, digits, symbols)")
        suggestions.append("Easiest fix: 5 or more random words, or a password manager")
    return Result(rating, round(bits, 1), format_time(bits), issues, suggestions)


def print_report(result: Result) -> None:
    filled = min(20, round(result.bits / 100 * 20))
    print(f"\nStrength:   [{'#' * filled}{'-' * (20 - filled)}] {result.rating}")
    print(f"Entropy:    about {result.bits} bits")
    print(f"Crack time: {result.crack_time} (offline attack, 10 billion guesses/sec)")
    for title, lines in [("Issues", result.issues), ("Suggestions", result.suggestions)]:
        if lines:
            print(f"\n{title}:")
            for line in lines:
                print(f"  - {line}")
    print()


def run_check(password, personal, common, offline) -> None:
    breaches = 0 if offline or not password else breach_count(password)
    print_report(check_password(password, personal, common, breaches or 0))
    if breaches is None:
        print("Note: could not reach Have I Been Pwned, so breaches were not checked.\n")


def load_wordlist(path: str) -> set[str]:
    with open(path, encoding="utf-8", errors="ignore") as f:
        return {lower(line.strip()) for line in f if len(line.strip()) >= 4}


def main() -> int:
    parser = argparse.ArgumentParser(description="Check how strong a password is.")
    parser.add_argument("--personal", nargs="+", default=[], metavar="WORD",
                        help="names, pets, places etc. that the password should not contain")
    parser.add_argument("--wordlist", metavar="FILE",
                        help="extra common passwords, one per line")
    parser.add_argument("--offline", action="store_true",
                        help="skip the Have I Been Pwned breach check")
    args = parser.parse_args()

    common = COMMON
    if args.wordlist:
        try:
            common = COMMON | load_wordlist(args.wordlist)
        except OSError as error:
            print(f"Could not read the wordlist: {error}", file=sys.stderr)
            return 2

    if not sys.stdin.isatty():  # piped input: check one password
        password = sys.stdin.readline().rstrip("\r\n")
        run_check(password, args.personal, common, args.offline)
        return 0

    print("Password Strength Checker (input is hidden; press Enter on its own to quit)")
    try:
        while password := getpass.getpass("Password: "):
            run_check(password, args.personal, common, args.offline)
    except (EOFError, KeyboardInterrupt):
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
