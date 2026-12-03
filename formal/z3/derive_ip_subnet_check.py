# Z3 triage of derive_ip_with_index (src/addressing.rs). The FNV-1a hash is an
# arbitrary 32-bit value, so "proved" holds for every identity and collision
# index. The mask uses Rust release-build shift semantics (amount & 31).
# Run: uv run --with z3-solver python3 -I derive_ip_subnet_check.py
from z3 import BitVec, BitVecVal, If, ULE, Solver, sat, Not, And


def rust_host_mask(prefix):
    if prefix >= 32:
        return 0
    return ((1 << ((32 - prefix) & 31)) - 1) & 0xFFFFFFFF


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


for p in (0, 1, 8, 16, 24, 30, 31, 32):
    print("/%d" % p, check(p))
