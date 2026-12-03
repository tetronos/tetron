# Z3 triage of derive_ip_with_index (src/addressing.rs). The FNV-1a hash is an
# arbitrary 32-bit value, so "proved" holds for every identity and collision
# index. The mask mirrors subnet_host_mask (u32::MAX >> prefix, 0 at /32).
# derive_ip_with_index alone is checked: assign_ip additionally skips the
# broadcast address and new subnets are bounded to /1../29 (see the Lean
# model), so the counterexamples below are exactly what those guards exclude.
# Run: uv run --with z3-solver python3 -I derive_ip_subnet_check.py
from z3 import BitVec, BitVecVal, If, ULE, Solver, sat, Not, And


def rust_host_mask(prefix):
    if prefix >= 32:
        return 0
    return 0xFFFFFFFF >> prefix


def check(prefix):
    h = BitVec("hash", 32)
    base = BitVec("base", 32)
    mask = BitVecVal(rust_host_mask(prefix), 32)
    net = base & ~mask
    hb = h & mask
    hb = If(ULE(hb, 1), hb + 2, hb)
    ip = net | hb
    props = (
        ("in_subnet", (ip & ~mask) == net),
        ("not_net_gw_bcast", And(ip != net, ip != net + 1, ip != (net | mask))),
    )
    out = {}
    for name, prop in props:
        s = Solver()
        s.add(Not(prop))
        if s.check() == sat:
            m = s.model()
            out[name] = "COUNTEREXAMPLE hash=%s base=%s" % (m[h], m[base])
        else:
            out[name] = "proved"
    return out


for p in (0, 1, 8, 16, 24, 29, 30, 31, 32):
    print("/%d" % p, check(p))
