#!/usr/bin/env python3
"""Yardstick figures quoted in PAPER.md Section 5.5.

Evaluates two published cost formulas for the CICO-1 problem (one fixed input
element, one fixed output element) on a Rescue-type permutation, for the
width and S-box exponent of the Rp64_256 instance used in the paper.

These are PROXY figures. The construction relies on a problem with four fixed
elements (the capacity), which none of the cited papers analyses for a
Rescue-Prime permutation of width 12. The figures are not the cost of any
attack on the construction.

Standard library only. Run:  python3 -I docs/analysis/cico1_yardstick.py
Exits non-zero if the self-check against the source table fails.
"""

import math
import sys

LOG2 = math.log2

# Parameters of the Rp64_256 instance (PAPER.md Section 2).
T = 12          # state width
ALPHA = 7       # S-box exponent
ROUNDS = 7      # rounds


def bariant_eq9_alpha3(t, r, alpha=3):
    """log2 cost of iteRes for alpha = 3.

    Source: IACR ePrint 2025/259 (Bariant, Boeuf, Briaud, Hostettler,
    Oygarden, Raddum), Section 5.1, Equation (9):
        C = O(9 n (alpha dP(h) + 1) (2 alpha - 1)^(n-1) log(D) log(log(D))),
        D = alpha dP(h) (2 alpha - 1)^(n-1).
    For Rescue, Section 5.4: n = t (r - 1) (one round bypassed), dP(h) = 1.
    Hidden constant taken as 1 and logarithms base 2, as for the paper's
    Table 3.
    """
    n = t * (r - 1)
    d = 1
    log_d_big = LOG2(alpha * d) + (n - 1) * LOG2(2 * alpha - 1)  # log2 D
    return (LOG2(9 * n * (alpha * d + 1)) + (n - 1) * LOG2(2 * alpha - 1)
            + LOG2(log_d_big) + LOG2(LOG2(log_d_big)))


def bariant_alpha_gt3(t, r, alpha):
    """log2 cost of iteRes for alpha > 3.

    Source: IACR ePrint 2025/259, Section 5.1, the bound stated after
    Equation (9):
        C = O(dP(h) (2 alpha - 1)^(n+1) (n + 1) alpha log(alpha) log(D) log(log(D))),
        D = alpha dP(h) (2 alpha - 1)^(n+1),
    with n = t (r - 1) and dP(h) = 1 for Rescue (Section 5.4).
    Hidden constant 1, logarithms base 2.
    """
    n = t * (r - 1)
    log_d_big = LOG2(alpha) + (n + 1) * LOG2(2 * alpha - 1)
    return ((n + 1) * LOG2(2 * alpha - 1) + LOG2(n + 1)
            + LOG2(alpha * LOG2(alpha)) + LOG2(log_d_big) + LOG2(LOG2(log_d_big)))


def bak_sftm_log2_ideal_degree(t, r, alpha):
    """log2 of the ideal degree D_I = alpha^(t (r - 1) + 1).

    Source: IACR ePrint 2026/1281 (Bak, Bariant, Hostettler, Neiger),
    Section 5.2 (application to Rescue-Prime).
    """
    return (t * (r - 1) + 1) * LOG2(alpha)


def bak_sftm_leading(t, r, alpha, omega=2.81):
    """log2 of the leading term alpha^((4 omega - 2)(t (r - 1) + 1) / (3 omega - 1)).

    Source: IACR ePrint 2026/1281, Section 5.2. omega = 2.81 as in that
    paper's Table 1. Logarithmic factors and the round split are omitted, so
    this is the leading power only (the paper's Table 1 figures for width 3
    sit above this bare power).
    """
    return bak_sftm_log2_ideal_degree(t, r, alpha) * (4 * omega - 2) / (3 * omega - 1)


def self_check():
    """Reproduce the iteRes column of Table 3 of ePrint 2025/259
    (Rescue, t = alpha = 3): r = 6, 7, 8, 12, 18, 35, 66 give
    49, 57, 64, 93, 137, 257, 475."""
    table3 = {6: 49, 7: 57, 8: 64, 12: 93, 18: 137, 35: 257, 66: 475}
    ok = True
    for r, printed in table3.items():
        got = bariant_eq9_alpha3(3, r)
        match = round(got) == printed
        ok = ok and match
        print(f"  r = {r:2d}: computed {got:6.1f}, Table 3 prints {printed:3d}  "
              f"{'ok' if match else 'MISMATCH'}")
    return ok


def main():
    print("Self-check: ePrint 2025/259, Table 3, iteRes column (t = alpha = 3)")
    ok = self_check()
    print(f"Self-check: {'PASS' if ok else 'FAIL'}")
    print()
    print(f"Yardstick (CICO-1 proxy, NOT the four-fixed-element problem): "
          f"width {T}, alpha {ALPHA}, {ROUNDS} rounds")
    print(f"  2025/259 Sect. 5.1 (alpha > 3) iteRes:          "
          f"{bariant_alpha_gt3(T, ROUNDS, ALPHA):6.1f} bits")
    print(f"  2026/1281 Sect. 5.2 leading term, omega = 2.81:  "
          f"{bak_sftm_leading(T, ROUNDS, ALPHA):6.1f} bits")
    print(f"  2026/1281 Sect. 5.2 log2 D_I:                    "
          f"{bak_sftm_log2_ideal_degree(T, ROUNDS, ALPHA):6.1f} bits")
    print()
    print("Growth with the round count (2026/1281 Sect. 5.2 leading term, omega = 2.81; CICO-1 proxy):")
    for r in (6, 7, 8):
        print(f"  r = {r}: {bak_sftm_leading(T, r, ALPHA):6.1f} bits")
    print(f"  per round: {bak_sftm_leading(T, 8, ALPHA) - bak_sftm_leading(T, 7, ALPHA):5.1f} bits")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
