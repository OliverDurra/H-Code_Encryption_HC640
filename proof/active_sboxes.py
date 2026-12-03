#!/usr/bin/env python3
"""Lower bounds on active S-boxes in HC640 differential and linear trails, by MILP (HiGHS).

Model (bit-level, exact linear layer, relaxed S-box):
  a[r][k]  input difference/mask bit k of round r's S-box layer   (k = 8*byte + bit)
  s[r][k]  output difference/mask bit of round r's S-box layer
  A[r][i]  1 if S-box i of round r is active
  S-box (relaxed): A = 0  <=>  all 8 input bits 0  <=>  all 8 output bits 0.
                   Any non-zero output is allowed for a non-zero input. Real S-boxes allow fewer,
                   so the minimum found here is a LOWER BOUND on real trails.
  Linear layer (exact): a[r+1] = M * s[r] over GF(2), one XOR constraint per bit:
                   sum_j M[k][j] * s[r][j] + a[r+1][k] = 2 * t,  t integer.
                   Differential trails: M = L.  Linear trails: M = Mt = (L^-1)^T.
  Objective: minimise sum of A over r rounds, subject to at least one active S-box in round 1.

If the solver stops on its time limit, its best dual bound is still a valid lower bound.

Usage: python3 proof/active_sboxes.py [rounds...] [--time SECONDS]
"""
import json, sys, time, os
import highspy

here = os.path.dirname(os.path.abspath(__file__))
layers = json.load(open(os.path.join(here, "layers.json")))
MATS = {name: [int(r, 16) for r in layers[key]] for name, key in (("differential", "L"), ("linear", "Mt"))}

def solve(rows, R, time_limit):
    h = highspy.Highs()
    h.setOptionValue("output_flag", False)
    h.setOptionValue("time_limit", float(time_limit))
    h.setOptionValue("threads", os.cpu_count() or 1)
    inf = highspy.kHighsInf
    nv = [0]
    def var(lo, hi, cost, integer):
        h.addVar(lo, hi)
        i = nv[0]; nv[0] += 1
        if cost:
            h.changeColCost(i, cost)
        if integer:
            h.changeColIntegrality(i, highspy.HighsVarType.kInteger)
        return i
    def row(lo, hi, idx, val):
        h.addRow(lo, hi, len(idx), idx, val)
    a = [[var(0, 1, 0, True) for _ in range(128)] for _ in range(R)]
    s = [[var(0, 1, 0, True) for _ in range(128)] for _ in range(R)]
    A = [[var(0, 1, 1, True) for _ in range(16)] for _ in range(R)]
    for r in range(R):
        for i in range(16):
            ins, outs = a[r][8*i:8*i+8], s[r][8*i:8*i+8]
            for b in ins + outs:
                row(-inf, 0, [b, A[r][i]], [1, -1])          # bit <= A
            row(0, inf, ins + [A[r][i]], [1]*8 + [-1])        # sum(in) >= A
            row(0, inf, outs + [A[r][i]], [1]*8 + [-1])       # sum(out) >= A
    for r in range(R - 1):
        for k in range(128):
            js = [j for j in range(128) if (rows[k] >> j) & 1]
            t = var(0, (len(js) + 1) // 2, 0, True)
            row(0, 0, [s[r][j] for j in js] + [a[r+1][k], t], [1]*len(js) + [1, -2])
    row(1, inf, A[0], [1]*16)                                 # non-trivial trail
    t0 = time.time()
    h.run()
    info = h.getInfo()
    status = h.modelStatusToString(h.getModelStatus())
    best = info.objective_function_value
    bound = info.mip_dual_bound
    return status, best, bound, time.time() - t0

def main():
    args = sys.argv[1:]
    tl = 600
    if "--time" in args:
        i = args.index("--time"); tl = float(args[i+1]); del args[i:i+2]
    rounds = [int(x) for x in args] or [1, 2, 3, 4]
    for kind, rows in MATS.items():
        for R in rounds:
            status, best, bound, dt = solve(rows, R, tl)
            proven = int(-(-bound // 1) if bound == bound else 0)  # ceil of dual bound
            print(f"{kind:12} {R} rounds: proven >= {proven:3d} active S-boxes  "
                  f"(best trail in relaxed model {best:.0f}, status {status}, {dt:.0f}s)", flush=True)

if __name__ == "__main__":
    main()
