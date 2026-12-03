#!/usr/bin/env python3
"""Reproduces data/hc640_words.txt from the Monero English word list.

Usage: python3 proof/wordlist_select.py path/to/monero/src/mnemonics/english.h
Prints the SHA-256 of the result; it must equal words::LIST_SHA256 in src/words.rs.
Source: https://github.com/monero-project/monero/blob/master/src/mnemonics/english.h (BSD-3-Clause)
"""
import hashlib, os, re, sys

here = os.path.dirname(os.path.abspath(__file__))
src = open(sys.argv[1]).read()
words = re.findall(r'"([a-z]+)"', src)
assert len(words) == 1626 and len(set(words)) == 1626, "unexpected source list"
excluded = set(open(os.path.join(here, "wordlist_excluded.txt")).read().split())

def soundex(s):
    codes = {**dict.fromkeys("bfpv", "1"), **dict.fromkeys("cgjkqsxz", "2"), **dict.fromkeys("dt", "3"),
             "l": "4", **dict.fromkeys("mn", "5"), "r": "6"}
    out, prev = s[0], codes.get(s[0], "")
    for ch in s[1:]:
        c = codes.get(ch, "")
        if c and c != prev:
            out += c
        if ch not in "hw":
            prev = c
    return (out + "000")[:4]

def edit(a, b):
    d = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        p, d[0] = d[0], i
        for j, cb in enumerate(b, 1):
            p, d[j] = d[j], min(d[j] + 1, d[j - 1] + 1, p + (ca != cb))
    return d[-1]

cand = sorted((w for w in words if 4 <= len(w) <= 7 and w not in excluded), key=lambda w: (len(w), w))
kept, sounds = [], set()
for w in cand:                                  # shortest first
    if soundex(w) in sounds or any(edit(w, k) < 2 for k in kept):
        continue
    kept.append(w)
    sounds.add(soundex(w))
kept.sort()
step = len(kept) / 640
pick = sorted(kept[int(i * step)] for i in range(640))   # evenly across the alphabet
text = "\n".join(pick) + "\n"
print(hashlib.sha256(text.encode()).hexdigest())
if len(sys.argv) > 2 and sys.argv[2] == "--write":
    open(os.path.join(here, "..", "data", "hc640_words.txt"), "w").write(text)
