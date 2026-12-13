#!/usr/bin/env python3
"""Turn <dir>/{proof,config,vectors}.json into a Fe test fixture and a per-configuration module.

Usage: emit_fe.py <dir> <fixture .fe> <config .fe> <name> [--vectors] [--min-bits N] [--air fib|mul|golden]

  fixture .fe   the flat proof words (`<air>_proof()`), the public values and the Fiat-Shamir
                challenges printed by Plonky3 (`TR_*`); with --vectors also the extension-field and
                challenger vectors (only the small demo fixture carries them).
  config .fe    the per-configuration module: `PARAMS` (FriParams), `FIXED_PROOF_WORDS`,
                `MAX_PROOF_WORDS`, `verify`.
                With --min-bits N it also asserts at compile time that the conjectured soundness
                (Plonky3's `log_blowup * num_queries + query_pow_bits`) is at least N.
                The module always `static_assert`s `air_checked` (widths, public count, chunk count).

Only data is converted; no value is computed here except the proof length, which is asserted
against the length of the emitted word list.
"""
import json
import sys


def hx(s):
    assert s.startswith("0x") and len(s) == 66
    return s


def arr(items):
    return "[" + ", ".join(items) + "]"


def ints(xs):
    return arr([str(x) for x in xs])


P = 0x7F000001
R_INV = pow(2**32, -1, P)


def mont(x):
    """serde_json of a Plonky3 KoalaBear is its Montgomery form (value * 2^32 mod p)."""
    assert 0 <= x < P
    return x * R_INV % P


def root(com):
    """A Merkle commitment (`MerkleCap`, cap height 0): its single root."""
    cap = com["cap"]
    assert len(cap) == 1, "only Merkle cap height 0 is supported"
    return cap[0]


def seed_felts(name, pattern_hash, label):
    """Plonky3 0.8 `DomainSeparator::seed` for a KoalaBear alphabet: the field elements absorbed
    (length, then the seed bytes packed 3 per element, little-endian)."""
    pid = bytes([1]) + name + bytes(62 - len(name)) + bytes([len(name)])
    lab = b"".join((8).to_bytes(4, "big") + v.to_bytes(8, "big") for v in label)
    seed = pid + pattern_hash + len(lab).to_bytes(4, "big") + lab + bytes([0x80])
    return [len(seed)] + [int.from_bytes(seed[i:i + 3], "little") for i in range(0, len(seed), 3)]


def ext_list(xs):
    return arr([ints(x) for x in xs])


# --air value -> (Fe module in verifier/fri, Fe type, constant prefix of the fixture)
AIRS = {
    "fib": ("air_fib", "FibonacciAir", "FIB"),
    "mul": ("air_mul", "MulAir", "MUL"),
    "golden": ("air_golden", "GoldenAir", "GOLDEN"),
}


def main():
    flags = sys.argv[1:]
    args = []
    opts = {}
    i = 0
    while i < len(flags):
        if flags[i] in ("--air", "--min-bits"):
            opts[flags[i]] = flags[i + 1]
            i += 2
        elif flags[i].startswith("--"):
            opts[flags[i]] = True
            i += 1
        else:
            args.append(flags[i])
            i += 1
    with_vectors = "--vectors" in opts
    air = opts.get("--air", "fib")
    assert air in AIRS, air
    air_mod, air_ty, pre = AIRS[air]
    min_bits = int(opts["--min-bits"]) if "--min-bits" in opts else None
    d, out, cfg_out, name = args[:4]
    proof = json.load(open(f"{d}/proof.json"))
    cfg = json.load(open(f"{d}/config.json"))
    vec = json.load(open(f"{d}/vectors.json"))
    width = cfg.get("trace_width", 2)
    npub = len(cfg["public_values"])
    log_n, log_b, log_f = cfg["log_trace_rows"], cfg["log_blowup"], cfg["log_final_poly_len"]
    nq = cfg["num_queries"]
    f = log_n - log_f
    lh = log_n + log_b

    ov = proof["opened_values"]
    op = proof["opening_proof"]
    assert proof["commitments"]["random"] is None
    assert ov["preprocessed_local"] is None and ov["preprocessed_next"] is None
    kchunks = len(ov["quotient_chunks"])
    assert ov["random"] is None and 1 <= kchunks <= 16 and kchunks & (kchunks - 1) == 0
    assert log_n + kchunks.bit_length() - 1 <= 24
    assert proof["degree_bits"] == log_n
    # zero-bit grinding sites of this configuration: Plonky3 pins the witnesses to zero
    assert proof["ood_pow_witness"] == 0 and op["batch_pow_witness"] == 0
    assert len(op["commit_phase_commits"]) == f and len(op["commit_phase_openings"]) == f
    assert len(op["final_poly"]) == 1 << log_f
    assert len(op["commit_pow_witnesses"]) == f
    ins = op["input_openings"]
    assert len(ins) == 2

    # ---- flat proof words, in the layout documented in src/verifier/fri.fe
    words = []

    def felts(xs):
        words.extend(str(mont(x)) for x in xs)

    def exts(xs):
        for e in xs:
            assert len(e) == 4
            felts(e)

    words.append(hx(root(proof["commitments"]["trace"])))
    words.append(hx(root(proof["commitments"]["quotient_chunks"])))
    exts(ov["trace_local"])
    exts(ov["trace_next"])
    for chunk in ov["quotient_chunks"]:
        assert len(chunk) == 4
        exts(chunk)
    words.extend(hx(root(c)) for c in op["commit_phase_commits"])
    felts(op["commit_pow_witnesses"])
    exts(op["final_poly"])
    felts([op["query_pow_witness"]])
    for b in ins:
        assert len(b["opened_values"]) == nq
    for r in op["commit_phase_openings"]:
        assert len(r["sibling_values"]) == nq
    for q in range(nq):
        tr_row, = ins[0]["opened_values"][q]
        qu_mats = ins[1]["opened_values"][q]
        assert len(tr_row) == width and len(qu_mats) == kchunks
        felts(tr_row)
        for qu_row in qu_mats:
            assert len(qu_row) == 4
            felts(qu_row)
        for r in op["commit_phase_openings"]:
            sib, = r["sibling_values"][q]
            exts([sib])
    # pruned Merkle multi-openings: trace, quotient, then one per fold round
    mps = [ins[0]["opening_proof"], ins[1]["opening_proof"]] + [r["opening_proof"] for r in op["commit_phase_openings"]]
    counts = []
    for k, mp in enumerate(mps):
        hs = mp["sibling_hashes"]
        levels = lh if k < 2 else lh - 1 - (k - 2)
        assert len(hs) <= nq * levels
        counts.append(len(hs))
    words.extend(str(n) for n in counts)
    for mp in mps:
        words.extend(hx(h) for h in mp["sibling_hashes"])

    # proof length from the layout formula (must equal src/verifier/fri.fe `proof_words`)
    qw = width + 4 * kchunks + 4 * f
    total = 2 + 8 * width + 16 * kchunks + 2 * f + 4 * (1 << log_f) + 1 + nq * qw + (2 + f) + sum(counts)
    assert len(words) == total, (len(words), total)
    fixed = total - sum(counts)
    maxw = fixed + nq * (2 * lh + sum(lh - 1 - j for j in range(f)))

    # ---- transcript patterns (domain separators), checked against Plonky3's own seed elements
    seeds = vec["transcript"]["seeds"]
    labels = {
        "stark": (b"p3-uni-stark", [log_n, log_n, width, 0, 0, kchunks, 1, 0]),
        "pcs": (b"p3-fri-pcs", [2, 1, 2, kchunks] + [1] * kchunks),
        "fri": (b"p3-fri", [log_b, 1] + [1] * f),
    }
    patterns = {}
    for key, (pname, label) in labels.items():
        sd = seeds[key]
        patterns[key] = hx(sd["pattern_hash"])
        assert seed_felts(pname, bytes.fromhex(sd["pattern_hash"][2:]), label) == sd["felts"], key

    conj = cfg["soundness"]["conjectured_bits"]
    assert conj == log_b * nq + cfg["query_proof_of_work_bits"]
    if min_bits is not None:
        assert conj >= min_bits, f"conjectured {conj} < required {min_bits}"

    # ---- configuration module
    c = []
    w = c.append
    w(f"//! GENERATED by fe-zk-gen plonky3 (vectors/plonky3-stark/emit_fe.py) from {d.rstrip('/')}/config.json. Do not edit.")
    w(f"//! FRI/STARK configuration `{name}`: trace 2^{log_n} rows, log_blowup {log_b}, final polynomial")
    w(f"//! 2^{log_f} coefficients, {nq} queries, commit PoW {cfg['commit_proof_of_work_bits']} bits, query PoW")
    w(f"//! {cfg['query_proof_of_work_bits']} bits. Conjectured soundness (Plonky3 `log_blowup * num_queries + query_pow_bits`):")
    w(f"//! {conj} bits; proven estimates in `docs/DESIGN.md`.")
    w("use core::ptr::MemArray")
    w("use ingot::verifier::fri::FriParams")
    w("use ingot::verifier::fri::verify as verify_with")
    w("use ingot::verifier::fri::public_values")
    w("use ingot::verifier::fri::air_checked")
    w(f"use ingot::verifier::fri::{air_mod}::{air_ty}")
    w("")
    w("pub const PARAMS: FriParams = FriParams {")
    w(f"    width: {width},")
    w(f"    quotient_chunks: {kchunks},")
    w(f"    log_n: {log_n},")
    w(f"    log_blowup: {log_b},")
    w(f"    log_final: {log_f},")
    w(f"    num_queries: {nq},")
    w(f"    commit_pow_bits: {cfg['commit_proof_of_work_bits']},")
    w(f"    query_pow_bits: {cfg['query_proof_of_work_bits']},")
    w(f"    stark_pattern: {patterns['stark']},")
    w(f"    pcs_pattern: {patterns['pcs']},")
    w(f"    fri_pattern: {patterns['fri']},")
    w("}")
    w("/// Proof length without the pruned Merkle siblings, and the largest valid length (every")
    w("/// multi-opening unpruned). The length of a proof is fixed by the sibling counts it declares")
    w("/// (`ingot::verifier::fri::proof_words`).")
    w(f"pub const FIXED_PROOF_WORDS: usize = {fixed}")
    w(f"pub const MAX_PROOF_WORDS: usize = {maxw}")
    w("/// Plonky3 `FriParameters::conjectured_soundness_bits` of this configuration.")
    w(f"pub const CONJECTURED_BITS: u256 = {conj}")
    if min_bits is not None:
        w(f"static_assert(CONJECTURED_BITS >= {min_bits})")
    w("/// Width, public count and quotient chunk count, computed from `eval`.")
    w(f"static_assert(air_checked<{air_ty}>())")
    w("")
    w("/// `proof` is `proof_words(PARAMS, proof)` words, at most `MAX_PROOF_WORDS` (`MemArray`: see")
    w("/// `docs/DESIGN.md`).")
    w(f"pub fn verify(_ proof: MemArray<u256>, _ public: [u256; {npub}]) -> bool {{")
    w(f"    verify_with<{air_ty}>(PARAMS, proof, public_values(public))")
    w("}")
    open(cfg_out, "w").write("\n".join(c) + "\n")

    # ---- fixture module
    o = []
    w = o.append
    w(f"//! GENERATED by fe-zk-gen plonky3 (vectors/plonky3-stark/emit_fe.py) from {d.rstrip('/')}/*.json. Do not edit.")
    w(f"//! Plonky3 p3-uni-stark 0.8.0 proof of the {air_ty} (flat words), values printed by Plonky3.")
    w("use core::ptr::MemArray")
    w("")
    if with_vectors:
        keys = ["a", "b", "add", "sub", "mul", "sq", "inv", "pow_1000003"]
        cases = vec["ext"]["cases"]
        w(f"pub const EXT_CASES: [[[u256; 4]; 8]; {len(cases)}] = [")
        for cs in cases:
            w("    " + ext_list([cs[k] for k in keys]) + ",")
        w("]")
        w(f"pub const TWO_ADIC_GENERATORS: [u256; {len(vec['ext']['two_adic_generators'])}] = "
          + ints(vec["ext"]["two_adic_generators"]))
        w(f"pub const TWO_ADIC_GENERATOR_24: u256 = {vec['ext']['two_adic_generator_24']}")
        w(f"pub const GENERATOR: u256 = {vec['ext']['generator']}")
        w("")
        ch = vec["challenger"]
        ops = ch["ops"]
        assert [x["op"] for x in ops] == (
            ["observe_felts", "sample_ext", "observe_hash", "sample_bits"]
            + ["sample_ext"] * 6 + ["grind_check", "sample_ext"]
        ), "challenger script changed: update the Fe test"
        exts_out = [x for x in ch["outputs"] if isinstance(x, list)]
        bits = [x for x in ch["outputs"] if not isinstance(x, list)]
        assert len(bits) == 1
        w(f"pub const CHAL_FELTS: [u256; 4] = {ints(ops[0]['vals'])}")
        w(f"pub const CHAL_HASH: u256 = {hx(ops[2]['hash'])}")
        w(f"pub const CHAL_BITS: u256 = {bits[0]}")
        w(f"pub const CHAL_GRIND_BITS: u256 = {ops[10]['bits']}")
        w(f"pub const CHAL_WITNESS: u256 = {ops[10]['witness']}")
        w(f"pub const CHAL_EXT: [[u256; 4]; {len(exts_out)}] = {ext_list(exts_out)}")
        w("")

    tr = vec["transcript"]
    assert tr["pow_ok"]
    w(f"pub const TR_ALPHA: [u256; 4] = {ints(tr['alpha'])}")
    w(f"pub const TR_ZETA: [u256; 4] = {ints(tr['zeta'])}")
    w(f"pub const TR_FRI_ALPHA: [u256; 4] = {ints(tr['fri_alpha'])}")
    w(f"pub const TR_BETAS: [[u256; 4]; {f}] = {ext_list(tr['betas'])}")
    w(f"pub const TR_INDICES: [u256; {nq}] = {ints(tr['indices'])}")
    w("")
    w(f"pub const {pre}_PUBLIC: [u256; {npub}] = {ints(cfg['public_values'])}")
    w(f"pub const {pre}_PROOF_WORDS: usize = {total}")
    w("")
    w("/// The proof as a runtime-length memory array (what `verify` takes).")
    w(f"pub fn {pre.lower()}_proof() -> MemArray<u256> {{")
    w(f"    let words: [u256; {total}] = [")
    for i in range(0, len(words), 4):
        w("        " + ", ".join(words[i:i + 4]) + ",")
    w("    ]")
    w(f"    var m = unsafe {{ MemArray<u256>::new_uninit({total}) }}")
    w("    var i: usize = 0")
    w(f"    while i < {total} {{")
    w("        m[i] = words[i]")
    w("        i += 1")
    w("    }")
    w("    m")
    w("}")
    open(out, "w").write("\n".join(o) + "\n")


main()
