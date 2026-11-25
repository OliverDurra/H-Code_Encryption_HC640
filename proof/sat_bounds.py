#!/usr/bin/env python3
"""Proves lower bounds on active S-boxes in HC640 trails with a SAT solver (CryptoMiniSat).

Same model as active_sboxes.py (bit-exact linear layer, relaxed S-box: zero in <=> zero out, any
non-zero output allowed), asked as a yes/no question:
    "Is there an R-round trail with at most K active S-boxes?"
UNSAT is a proof that every R-round trail has >= K+1 active S-boxes (in the relaxed model, hence in
the real cipher too). The first K that is SAT gives the exact minimum of the relaxed model, with a
witness trail.

  Differential trails: a[r+1] = L  * s[r]
  Linear trails:       a[r+1] = Mt * s[r],  Mt = (L^-1)^T

Usage: python3 proof/sat_bounds.py [--kind differential|linear] [--rounds 2 3 4 5] [--timeout S]
"""
import json, os, sys, time, argparse
import pycryptosat

here = os.path.dirname(os.path.abspath(__file__))
layers = json.load(open(os.environ.get("HC640_LAYERS", os.path.join(here, "layers.json"))))
MATS = {"differential": [int(r, 16) for r in layers["L"]], "linear": [int(r, 16) for r in layers["Mt"]]}

def at_least(s, new, X, L):
    """Clauses for sum(X) >= L, via sum(not X) <= len(X) - L (sequential counter)."""
    at_most(s, new, [-x for x in X], len(X) - L)

def at_most(s, new, X, K):
    """Sequential counter (Sinz 2005): sum(X) <= K. Literals may be negative."""
    m = len(X)
    if K >= m:
        return
    if K == 0:
        for x in X:
            s.add_clause([-x])
        return
    S = [[new() for _ in range(K)] for _ in range(m)]
    s.add_clause([-X[0], S[0][0]])
    for j in range(1, K):
        s.add_clause([-S[0][j]])
    for i in range(1, m):
        s.add_clause([-X[i], S[i][0]])
        s.add_clause([-S[i-1][0], S[i][0]])
        for j in range(1, K):
            s.add_clause([-X[i], -S[i-1][j-1], S[i][j]])
            s.add_clause([-S[i-1][j], S[i][j]])
        s.add_clause([-X[i], -S[i-1][K-1]])

# Proven facts usable as lemmas: LEMMA[w] = minimum active S-boxes over any w consecutive rounds.
# w=1: a non-zero difference/mask never vanishes (bijective S-box, invertible L).
# w=2: the byte branch number, proven exhaustively (examples/linear.rs): 5 for HC640 v3 (8 for v2).
#      Override with --lemma 2=8 when analysing the v2 layers (proof/v2/layers.json).
LEMMA = {1: 1, 2: 5}

def build(rows, R, K, threads=None):
    s = pycryptosat.Solver(threads=threads or os.cpu_count() or 1)
    n = [0]
    def new():
        n[0] += 1
        return n[0]
    a = [[new() for _ in range(128)] for _ in range(R)]
    o = [[new() for _ in range(128)] for _ in range(R)]
    A = [[new() for _ in range(16)] for _ in range(R)]
    for r in range(R):
        for i in range(16):
            ins, outs = a[r][8*i:8*i+8], o[r][8*i:8*i+8]
            for b in ins + outs:
                s.add_clause([-b, A[r][i]])            # any bit set -> active
            s.add_clause([-A[r][i]] + ins)             # active -> some input bit set
            s.add_clause([-A[r][i]] + outs)            # active -> some output bit set
    for r in range(R - 1):
        for k in range(128):
            js = [o[r][j] for j in range(128) if (rows[k] >> j) & 1]
            s.add_xor_clause(js + [a[r+1][k]], False)  # a[r+1][k] = XOR of selected output bits
    s.add_clause(A[0])                                 # non-zero trail
    # Redundant but proven lemmas: every window of w < R consecutive rounds has >= LEMMA[w] active.
    for w, L in LEMMA.items():
        if w >= R:
            continue
        for r in range(R - w + 1):
            at_least(s, new, [v for rr in range(r, r + w) for v in A[rr]], L)
    at_most(s, new, [v for row in A for v in row], K)
    return s, A

def query(rows, R, K, timeout, threads=None):
    s, A = build(rows, R, K, threads)
    t0 = time.time()
    sat, model = s.solve(time_limit=timeout) if timeout else s.solve()
    dt = time.time() - t0
    if sat is None:
        return None, None, dt
    pattern = None
    if sat:
        pattern = ["".join("x" if model[v] else "." for v in A[r]) for r in range(R)]
    return sat, pattern, dt

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kind", choices=["differential", "linear", "both"], default="both")
    ap.add_argument("--rounds", type=int, nargs="+", default=[2, 3, 4])
    ap.add_argument("--start", type=int, default=0, help="first K to try (default: previous result)")
    ap.add_argument("--timeout", type=float, default=0, help="seconds per query (0 = none)")
    ap.add_argument("--threads", type=int, default=0)
    ap.add_argument("--lemma", type=str, nargs="*", default=[], help="extra proven lemmas w=L, e.g. 3=11")
    a = ap.parse_args()
    kinds = ["differential", "linear"] if a.kind == "both" else [a.kind]
    for l in a.lemma:
        w, L = l.split("="); LEMMA[int(w)] = int(L)
    for kind in kinds:
        rows = MATS[kind]
        prev = 0
        for R in a.rounds:
            # Lower bound from lemmas alone (wide-trail style): pairs of rounds plus a leftover round.
            lb = (R // 2) * LEMMA[2] + (R % 2) * LEMMA[1]
            for w, L in LEMMA.items():
                if w < R:
                    lb = max(lb, (R // w) * L + (R % w))
            K = max(a.start, prev + 1, lb)
            while True:
                sat, pat, dt = query(rows, R, K, a.timeout, a.threads or None)
                if sat is None:
                    print(f"{kind:12} {R} rounds: K={K:3d} TIMEOUT after {dt:.0f}s -> proven >= {K} active S-boxes", flush=True)
                    prev = K - 1
                    break
                if sat:
                    print(f"{kind:12} {R} rounds: K={K:3d} SAT ({dt:.1f}s)   -> minimum = {K} (relaxed). Active pattern per round: {' '.join(pat)}", flush=True)
                    prev = K
                    LEMMA[R] = K   # proven minimum for R rounds is now a lemma for longer trails
                    break
                print(f"{kind:12} {R} rounds: K={K:3d} UNSAT ({dt:.1f}s) -> PROVEN >= {K+1} active S-boxes", flush=True)
                K += 1

if __name__ == "__main__":
    main()
