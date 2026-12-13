#!/usr/bin/env python3
"""Estimate of what the batching term omitted by the security calculator may cost (PAPER.md 2, 8).

OUR ESTIMATE. NOT A RESULT OF THE CALCULATOR AND NOT A BOUND. The formula below has been compared
with the calculator's source (proven_security_list_decoding_m) by a second reader; the form of the
added term is assumed, not proven; it has not been reviewed outside the project.

The calculator the paper uses (p3-uni-stark 0.6.1, src/security.rs, list-decoding regime, called
as plonky3/tests/security_level.rs calls it) has terms for the constraint batching, the
out-of-domain step, the folding rounds and the queries, and no term for the first step of the
low-degree test, where every opened column is folded into one function with powers of a single
challenge.

This script
  1. re-implements the calculator's list-decoding formula with the release configuration
     (quadratic extension, blowup 8, 56 queries, 16 bits of query proof of work, degree_bits 8,
     two out-of-domain points, maximum constraint degree 8) and checks that it gives the
     calculator's figures, 96 bits with the proof of work and 83 without, for every constraint
     count from 1 to 5,000 (the published statements' counts lie in that range, and the figure
     does not depend on the count there): the SELF-CHECK;
  2. adds ONE term, the calculator's own per-round "linear" error multiplied by N - 1, which is
     the form proximity-gap results give for batching N functions with powers of one challenge
     (ASSUMED form), and searches the proximity parameter again as the calculator does.

N, the number of functions batched, is not known exactly without reading how the library builds
its reduced openings, so three counts are printed per statement: the trace columns; each trace
column and each of the 4 random columns at both out-of-domain points, 2 (columns + 4); and twice
that, 4 (columns + 4), as an allowance for the quotient and randomisation columns. Trace widths:
opening and public-value opening 24 columns, transfer 348 (PAPER.md 3.6; plonky3/src).

Usage: python3 -I docs/analysis/batching_term_estimate.py   (standard library only)
Exit status 0 when the self-check passes.
"""
from math import ceil, floor, log2, sqrt

EXT_BITS = 128.0   # quadratic extension of a 64-bit field
BLOWUP = 8
QUERIES = 56
QUERY_POW = 16
COMMIT_POW = 0
DOMAIN = 256.0     # 2^degree_bits, the committed trace domain
MAX_DEGREE = 8.0
MAX_COMBO = 2.0    # out-of-domain points
FOLDING = 2.0


def list_decoding_bits(m, constraints, query_pow=QUERY_POW, batched=None):
    """proven_security_list_decoding_m of the calculator, plus the optional batching term."""
    rho = 1.0 / BLOWUP
    sr = sqrt(rho)
    ms = m + 0.5
    pp = 1.0 - sr * (1.0 + 0.5 / m)
    alpha = (1.0 + 0.5 / m) * sr
    lst = ms / sr
    n = DOMAIN * BLOWUP
    if pp <= 0.0 or DOMAIN + MAX_COMBO >= (1.0 - pp) * n or alpha >= 1.0:
        return 0
    terms = []
    terms.append(-log2(lst) - log2(constraints) + EXT_BITS)                       # constraint batching
    deep = MAX_DEGREE * (DOMAIN + MAX_COMBO - 1.0) + (DOMAIN - 1.0)
    terms.append(-log2(lst) - log2(deep) + EXT_BITS)                              # out-of-domain step
    linear = ((2.0 * ms ** 5 + 3.0 * ms * pp * rho) * n) / (3.0 * rho * sr) + ms / sr
    powers = EXT_BITS - log2(linear * max(FOLDING - 1.0, 1.0)) + COMMIT_POW
    n_over_q = EXT_BITS - log2(FOLDING) - log2(n + 1.0) - log2(2.0 * m + 1.0) + 0.5 * log2(rho) + COMMIT_POW
    terms.append(min(powers, n_over_q))                                           # folding rounds
    terms.append(query_pow - QUERIES * log2(alpha))                               # queries
    if batched is not None:
        terms.append(EXT_BITS - log2(linear * (batched - 1)))                     # THE ADDED TERM
    return floor(max(min(terms), 0.0))


def best(constraints, query_pow=QUERY_POW, batched=None):
    m_max = min(ceil(1.0 / (2.0 * (sqrt((DOMAIN + 2.0) / DOMAIN) - 1.0))), 1000)
    return max(list_decoding_bits(m, constraints, query_pow, batched) for m in range(3, m_max + 1))


def main():
    ok = all((best(c), best(c, query_pow=0)) == (96, 83) for c in range(1, 5001))
    print("SELF-CHECK: the re-implementation gives the calculator's 96 (with the 16-bit proof of work)"
          " and 83 (without) for every constraint count 1 to 5000: %s" % ("PASS" if ok else "FAIL"))
    print("ESTIMATE (assumed form of the omitted term, not proven; not a calculator figure; formula compared with the calculator source by a second reader; not reviewed outside the project)")
    print("statement           N batched  with proof of work  without")
    for name, columns in (("opening", 24), ("public-value opening", 24), ("transfer", 348)):
        for n in (columns, 2 * (columns + 4), 4 * (columns + 4)):
            # the constraint count does not move the result in this range; 401 is used throughout
            print("%-20s %6d  %18d  %7d" % (name, n, best(401.0, batched=n), best(401.0, query_pow=0, batched=n)))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
