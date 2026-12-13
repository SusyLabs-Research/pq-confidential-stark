#!/usr/bin/env python3
"""Check of the Rescue-Prime parameter procedures against the Rp64_256 instance (PAPER.md 5.6).

The construction uses the Rp64_256 instance of Rescue-Prime exactly as the Winterfell library
ships it (winter-crypto 0.9.0, src/hash/rescue/rp64_256/mod.rs); plonky3/src/constants.rs is a
copy of its tables. The library's source says its round constants were "computed using
algorithm 5" of the Rescue-Prime specification (Szepieniec, Ashur, Dhooghe, IACR ePrint
2020/1143). This script records our attempt to reproduce them.

The procedures, as implemented here (written from the specification; this repository does not
contain its text, so a comparison against that text is still owed; the implementations are
validated by reproducing published instances, below):

  Algorithm 5 (round constants):
    bytes_per_int = ceil(bit length of p / 8) + 1
    seed          = "Rescue-XLIX(%i,%i,%i,%i)" % (p, m, capacity, security_level)   (ASCII)
    stream        = SHAKE-256(seed), 2 m N bytes_per_int bytes
    constant i    = (chunk i of the stream, little-endian) mod p
    round r: constants 2mr .. 2mr+m-1 after the first MDS, the next m after the second.
  Algorithm 4 (MDS matrix): g the smallest primitive element of F_p; the m by 2m matrix
    g^(i j); its reduced row echelon form; the MDS matrix is the transpose of the right half.
  Algorithm 7 (round count): l1 the smallest N with binomial(v + d, v)^2 > 2^security, where
    v = m (N - 1) + rate and d = floor(0.5 (alpha - 1) m (N - 1) + 2);
    rounds = ceil(1.5 max(5, l1)).

What it prints:
  SELF-CHECK (exit status 2 if any fails):
    a. algorithm 5 with (p, 8, 4, 128) gives all 112 round constants of RpJive64_256;
    b. algorithm 4 gives all 144 entries of the MDS matrix of Rp62_248 (whose source says
       "Computed using algorithm 4");
    c. plonky3/src/constants.rs equals the Rp64_256 tables of the library.
  RESULT:
    1. algorithm 5 with (p, 12, 4, 128): how many of the 168 Rp64_256 constants it gives;
    2. whether the library's Rp64_256 MDS matrix is circulant;
    3. algorithm 7 for (p, 12, 4, alpha 7, 128): the round count of the specification's rule;
    4. with --search: seeds of the same form over width 1..32, capacity 0..32, security level
       1..300, four moduli, 8-byte and 9-byte chunks (1,267,200 seeds, a few minutes), counting
       streams whose first four values include any Rp64_256 constant.

Usage (Python 3, standard library only; run from the repository root):
  1. Obtain the Winterfell crate source, for example
       cargo download winter-crypto==0.9.0        (or)
       curl -L https://crates.io/api/v1/crates/winter-crypto/0.9.0/download | tar xz
     or use the copy Cargo keeps under ~/.cargo/registry/src/*/winter-crypto-0.9.0 after
     building plonky3/.
  2. python3 -I docs/analysis/rescue_constants_check.py <path to winter-crypto-0.9.0> [--search]
Exit status: 0 when the self-check passes (whatever the result), 2 when it fails.
"""
import hashlib
import math
import os
import re
import sys

P64 = 2**64 - 2**32 + 1
P62 = 2**62 - 111 * 2**39 + 1
REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")


def alg5(p, m, capacity, security_level, count, bytes_per_int=None):
    if bytes_per_int is None:
        bytes_per_int = math.ceil(p.bit_length() / 8) + 1
    seed = "Rescue-XLIX(%i,%i,%i,%i)" % (p, m, capacity, security_level)
    s = hashlib.shake_256(seed.encode("ascii")).digest(bytes_per_int * count)
    return [int.from_bytes(s[bytes_per_int * i:bytes_per_int * (i + 1)], "little") % p
            for i in range(count)]


def alg5_tables(p, m, capacity, security_level, rounds):
    c = alg5(p, m, capacity, security_level, 2 * m * rounds)
    ark1 = sum((c[2 * m * r:2 * m * r + m] for r in range(rounds)), [])
    ark2 = sum((c[2 * m * r + m:2 * m * r + 2 * m] for r in range(rounds)), [])
    return ark1, ark2


def prime_factors(n):
    f, d = set(), 2
    while d * d <= n:
        while n % d == 0:
            f.add(d)
            n //= d
        d += 1
    if n > 1:
        f.add(n)
    return f


def alg4(p, m):
    fs = prime_factors(p - 1)
    g = next(x for x in range(2, 1000) if all(pow(x, (p - 1) // q, p) != 1 for q in fs))
    a = [[pow(g, i * j, p) for j in range(2 * m)] for i in range(m)]
    r = 0
    for c in range(2 * m):
        piv = next((i for i in range(r, m) if a[i][c]), None)
        if piv is None:
            continue
        a[r], a[piv] = a[piv], a[r]
        inv = pow(a[r][c], p - 2, p)
        a[r] = [x * inv % p for x in a[r]]
        for i in range(m):
            if i != r and a[i][c]:
                f = a[i][c]
                a[i] = [(x - f * y) % p for x, y in zip(a[i], a[r])]
        r += 1
        if r == m:
            break
    return [[a[i][m + j] for i in range(m)] for j in range(m)]


def alg7(m, capacity, alpha, security_level):
    rate = m - capacity
    n = 1
    while True:
        v = m * (n - 1) + rate
        d = math.floor(0.5 * (alpha - 1) * m * (n - 1) + 2)
        if math.comb(v + d, v) ** 2 > 2**security_level:
            break
        n += 1
    return n, math.ceil(1.5 * max(5, n))


def r0_ok(rows):
    return len(rows) == 12 and all(len(r) == 12 for r in rows)


def rust_consts(path, name):
    src = open(path).read()
    i = re.search(r"^(?:pub )?const %s: " % name, src, re.M).start()  # top-level item, not the impl alias
    j = src.index("];\n", i)
    return [int(x) for x in re.findall(r"BaseElement::new\((\d+)\)", src[i:j])]


def repo_tables():
    src = open(os.path.join(REPO, "plonky3", "src", "constants.rs")).read()
    out = []
    for name in ("ARK1", "ARK2"):
        mt = re.search(r"pub const %s: \[\[u64; 12\]; 7\] = \[(.*?)\n\];" % name, src, re.S)
        out.append([int(x) for x in re.findall(r"\d+", mt.group(1))])
    return out


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        print(__doc__)
        return 2
    rescue = os.path.join(args[0], "src", "hash", "rescue")
    rp = os.path.join(rescue, "rp64_256", "mod.rs")
    jive = os.path.join(rescue, "rp64_256_jive", "mod.rs")
    rp62 = os.path.join(rescue, "rp62_248", "mod.rs")

    ok = True
    j1, j2 = alg5_tables(P64, 8, 4, 128, 7)
    pub = rust_consts(jive, "ARK1") + rust_consts(jive, "ARK2")
    a = (j1 + j2 == pub)
    print("SELF-CHECK a. algorithm 5, (p, 8, 4, 128) against RpJive64_256: %d of %d constants equal: %s"
          % (sum(x == y for x, y in zip(j1 + j2, pub)), len(pub), "PASS" if a else "FAIL"))
    mds = sum(alg4(P62, 12), [])
    pub = rust_consts(rp62, "MDS")
    b = (mds == pub)
    print("SELF-CHECK b. algorithm 4, Rp62_248 field, width 12, against its MDS matrix: %d of %d entries equal: %s"
          % (sum(x == y for x, y in zip(mds, pub)), len(pub), "PASS" if b else "FAIL"))
    lib = rust_consts(rp, "ARK1") + rust_consts(rp, "ARK2")
    r1, r2 = repo_tables()
    c = (r1 + r2 == lib and len(lib) == 168)
    print("SELF-CHECK c. plonky3/src/constants.rs equals the library's Rp64_256 tables (168 constants): %s"
          % ("PASS" if c else "FAIL"))
    ok = a and b and c
    print("Self-check: %s" % ("PASS" if ok else "FAIL"))
    print()

    g1, g2 = alg5_tables(P64, 12, 4, 128, 7)
    same = sum(x == y for x, y in zip(g1 + g2, lib))
    anywhere = len(set(g1 + g2) & set(lib))
    print("RESULT 1. algorithm 5, (p, 12, 4, 128) against Rp64_256: %d of 168 constants equal "
          "(%d shared in any position)" % (same, anywhere))
    mds = rust_consts(rp, "MDS")
    rows = [mds[12 * k:12 * k + 12] for k in range(12)]
    circ = all(rows[r] == rows[0][-r:] + rows[0][:-r] for r in range(12)) if r0_ok(rows) else False
    print("RESULT 2. Rp64_256 MDS matrix: circulant %s, first row %s (the library's notes say it replaces "
          "the specification's Vandermonde construction)" % (circ, rows[0]))
    l1, rounds = alg7(12, 4, 7, 128)
    print("RESULT 3. algorithm 7, (p, 12, 4, alpha 7, 128): l1 = %d, rounds = %d (Rp64_256 uses 7)" % (l1, rounds))

    if "--search" in sys.argv:
        wanted = set(lib)
        tried = hits = 0
        for p in (P64, P62, 2**64, 2**62):
            for m in range(1, 33):
                for cap in range(0, 33):
                    for sec in range(1, 301):
                        tried += 1
                        for bpi in (8, 9):
                            for v in alg5(p, m, cap, sec, 4, bpi):
                                if v % P64 in wanted:
                                    hits += 1
                                    print("   HIT: p=%d m=%d capacity=%d security=%d chunk=%d" % (p, m, cap, sec, bpi))
        print("RESULT 4. search: %d seeds (two chunk sizes each), %d streams start with a Rp64_256 constant"
              % (tried, hits))
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
