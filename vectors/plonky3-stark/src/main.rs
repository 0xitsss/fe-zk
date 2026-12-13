//! Fixture generator for the fe-zk FRI/STARK verifier.
//!
//! Proves a Fibonacci AIR with Plonky3 `p3-uni-stark` 0.8.0 over KoalaBear, degree-4 binomial
//! extension challenge field, FRI (arity 2), Keccak-256 Merkle commitments over serialized
//! field elements, and `SerializingChallenger32<HashChallenger<u8, Keccak256Hash, 32>>`.
//! Writes `fib/proof.json`, `fib/config.json` and `fib/vectors.json` (extension field and
//! challenger test vectors computed by Plonky3 itself). See `README.md`.

use std::borrow::Borrow;
use std::fs;
use std::path::PathBuf;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_challenger::{
    CanObserve, CanSampleBits, FieldChallenger, GrindingChallenger, HashChallenger,
    SerializingChallenger32,
};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::{
    BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField64, TwoAdicField,
};
use p3_challenger::fs::{DomainSeparator, FieldUnit};
use p3_fri::{FriParameters, FriShape, PcsShape, TwoAdicFriPcs};
use p3_keccak::Keccak256Hash;
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::{prove, verify, StarkConfig, StarkShape};
use serde_json::{json, Value};

/// Proof configuration. Defaults are the small demo fixture (`fib/`); `--log-trace`, `--log-blowup`,
/// `--log-final`, `--queries`, `--commit-pow`, `--query-pow` override them (see `README.md`).
#[derive(Clone, Copy)]
struct Cfg {
    log_trace_rows: usize,
    log_blowup: usize,
    log_final_poly_len: usize,
    num_queries: usize,
    commit_pow_bits: usize,
    query_pow_bits: usize,
    /// `fib` (default), `mul` (`MulAir`) or `golden` (`GoldenAir`).
    air: WhichAir,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WhichAir {
    Fib,
    Mul,
    Golden,
}

/// Grinding bits of the scripted challenger session (independent of the proof configuration).
const CHALLENGER_SCRIPT_POW_BITS: usize = 3;

impl Cfg {
    fn parse() -> (PathBuf, Cfg) {
        let mut c = Cfg {
            log_trace_rows: 4,
            log_blowup: 2,
            log_final_poly_len: 1,
            num_queries: 4,
            commit_pow_bits: 0,
            query_pow_bits: 3,
            air: WhichAir::Fib,
        };
        let mut out = PathBuf::from("fib");
        let mut args = std::env::args().skip(1);
        while let Some(a) = args.next() {
            let mut num = || -> usize { args.next().expect("value").parse().expect("number") };
            match a.as_str() {
                "--log-trace" => c.log_trace_rows = num(),
                "--log-blowup" => c.log_blowup = num(),
                "--log-final" => c.log_final_poly_len = num(),
                "--queries" => c.num_queries = num(),
                "--commit-pow" => c.commit_pow_bits = num(),
                "--query-pow" => c.query_pow_bits = num(),
                "--air" => match args.next().expect("air").as_str() {
                    "fib" => c.air = WhichAir::Fib,
                    "mul" => c.air = WhichAir::Mul,
                    "golden" => c.air = WhichAir::Golden,
                    other => panic!("unknown air {other}"),
                },
                other => out = PathBuf::from(other),
            }
        }
        (out, c)
    }

    /// Plonky3's `FriParameters::conjectured_soundness_bits` (ethSTARK conjecture).
    fn conjectured_bits(&self) -> usize {
        self.log_blowup * self.num_queries + self.query_pow_bits
    }

    /// Soundness estimates in bits (floating point), see `docs/DESIGN.md`. The `proven_*` figures
    /// take the query-phase error of the decoding regime plus the grinding bits and combine it with
    /// the commit-phase / field error (extension field of size about 2^124).
    fn soundness(&self) -> Value {
        let rho = 0.5f64.powi(self.log_blowup as i32);
        let q = self.num_queries as f64;
        let pow = (self.query_pow_bits + self.commit_pow_bits) as f64;
        // unique decoding: per-query error (1 + rho) / 2
        let uniq_q = -((1.0 + rho) / 2.0).log2() * q + pow;
        // Johnson bound with multiplicity m: per-query error (1 + 1/(2m)) sqrt(rho)
        let m = 10.0f64;
        let john_q = -((1.0 + 1.0 / (2.0 * m)) * rho.sqrt()).log2() * q + pow;
        // BCIKS'20 round-by-round FRI error: (m + 1/2)^7 / (3 rho^1.5) * n^2 / |F|, n = LDE size
        let log_n = (self.log_trace_rows + self.log_blowup) as f64;
        let log_f = 4.0 * 31.0; // |F| ~ (2^31)^4
        let eps_commit =
            (m + 0.5).log2() * 7.0 - (3.0f64).log2() - 1.5 * rho.log2() + 2.0 * log_n - log_f;
        let comb = |bits: f64| -((-bits).exp2() + eps_commit.exp2()).log2();
        json!({
            "conjectured_bits": self.conjectured_bits(),
            "conjectured_formula": "log_blowup * num_queries + query_proof_of_work_bits (p3_fri FriParameters::conjectured_soundness_bits)",
            "proven_unique_decoding_bits": comb(uniq_q),
            "proven_johnson_m10_bits": comb(john_q),
            "log2_eps_commit_phase": eps_commit,
        })
    }
}

pub struct FibonacciAir {}

impl<F> BaseAir<F> for FibonacciAir {
    fn width(&self) -> usize {
        2
    }

    fn num_public_values(&self) -> usize {
        3
    }
}

impl<AB: AirBuilder> Air<AB> for FibonacciAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let pis = builder.public_values();
        let a = pis[0];
        let b = pis[1];
        let x = pis[2];
        let local: &FibonacciRow<AB::Var> = main.current_slice().borrow();
        let next: &FibonacciRow<AB::Var> = main.next_slice().borrow();

        let mut when_first_row = builder.when_first_row();
        when_first_row.assert_eq(local.left.clone(), a);
        when_first_row.assert_eq(local.right.clone(), b);

        let mut when_transition = builder.when_transition();
        when_transition.assert_eq(local.right.clone(), next.left.clone());
        when_transition.assert_eq(local.left.clone() + local.right.clone(), next.right.clone());

        builder.when_last_row().assert_eq(local.right.clone(), x);
    }
}

/// Plonky3's `MulAir` (p3-uni-stark `tests/mul_air.rs`) with `REPS` repetitions of the triple
/// `(a, b, c)`, degree 2 (`a * b = c`) and the transition constraints, plus one public value
/// (`a` of the first repetition in the first row). Width `3 * REPS`. Constraint order, per
/// repetition `i`: `a_i * b_i - c_i = 0` (every row), `a_i + 1 - next a_i = 0` (transition);
/// then first row: `a_0 - pv_0 = 0`.
pub const MUL_REPS: usize = 2;
pub struct MulAir {}

impl<F> BaseAir<F> for MulAir {
    fn width(&self) -> usize {
        3 * MUL_REPS
    }

    fn num_public_values(&self) -> usize {
        1
    }
}

impl<AB: AirBuilder> Air<AB> for MulAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let pis = builder.public_values();
        let pv0 = pis[0];
        let (local, next) = (main.current_slice(), main.next_slice());
        for i in 0..MUL_REPS {
            let s = 3 * i;
            let a = local[s].clone();
            let b = local[s + 1].clone();
            let c = local[s + 2].clone();
            builder.assert_zero(a.clone() * b - c);
            let next_a = next[s].clone();
            builder.when_transition().assert_eq(a + AB::Expr::ONE, next_a);
        }
        builder.when_first_row().assert_eq(local[0].clone(), pv0);
    }
}

/// Golden section in KoalaBear. One step of `x |-> 1 + 1/x` is `x' * x - x - 1 = 0` (degree 2).
/// A row holds three consecutive terms and one constraint is the product of two steps (degree 4,
/// four quotient chunks). Each step is also asserted on its own, so a row must take both.
/// Width 3, one public value (the first term of the first row).
pub struct GoldenAir {}

impl<F> BaseAir<F> for GoldenAir {
    fn width(&self) -> usize {
        3
    }

    fn num_public_values(&self) -> usize {
        1
    }
}

impl<AB: AirBuilder> Air<AB> for GoldenAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let (local, next) = (main.current_slice(), main.next_slice());
        let x0 = local[0].clone();
        let x1 = local[1].clone();
        let x2 = local[2].clone();
        let step0 = x1.clone() * x0.clone() - x0.clone() - AB::Expr::ONE;
        let step1 = x2.clone() * x1.clone() - x1.clone() - AB::Expr::ONE;
        builder.assert_zero(step0.clone());
        builder.assert_zero(step1.clone());
        builder.assert_zero(step0 * step1);
        let pv0 = builder.public_values()[0].clone();
        let mut when_transition = builder.when_transition();
        when_transition.assert_eq(x1.clone(), next[0].clone());
        when_transition.assert_eq(x2, next[1].clone());
        builder.when_first_row().assert_eq(x0, pv0);
    }
}

/// Orbit of `x |-> 1 + 1/x` starting at 2. Row `r` is `(t_r, t_{r+1}, t_{r+2})`.
fn generate_golden_trace(n: usize) -> (RowMajorMatrix<Val>, Val) {
    let start = Val::from_u64(2);
    let mut terms = Vec::with_capacity(n + 2);
    let mut x = start;
    for _ in 0..n + 2 {
        assert!(!x.is_zero(), "golden orbit hit zero");
        terms.push(x);
        x = (x + Val::ONE) * x.inverse();
    }
    let mut values = Vec::with_capacity(3 * n);
    for r in 0..n {
        values.push(terms[r]);
        values.push(terms[r + 1]);
        values.push(terms[r + 2]);
    }
    (RowMajorMatrix::new(values, 3), start)
}

/// Mul trace: repetition `r` has `a = 5 r + row + 1` (so `a + 1 = next a`), `b` a fixed
/// pseudo-random value, `c = a * b`.
fn generate_mul_trace(n: usize) -> RowMajorMatrix<Val> {
    let mut values = Vec::with_capacity(3 * MUL_REPS * n);
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for row in 0..n {
        for r in 0..MUL_REPS {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let a = Val::from_u64((5 * r + row + 1) as u64);
            let b = Val::from_u64((seed >> 33) % 0x7f00_0001);
            values.push(a);
            values.push(b);
            values.push(a * b);
        }
    }
    RowMajorMatrix::new(values, 3 * MUL_REPS)
}

pub struct FibonacciRow<F> {
    pub left: F,
    pub right: F,
}

impl<F> Borrow<FibonacciRow<F>> for [F] {
    fn borrow(&self) -> &FibonacciRow<F> {
        let (prefix, shorts, suffix) = unsafe { self.align_to::<FibonacciRow<F>>() };
        assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &shorts[0]
    }
}

fn generate_trace(a: u64, b: u64, n: usize) -> RowMajorMatrix<Val> {
    let mut values = Vec::with_capacity(2 * n);
    let (mut l, mut r) = (Val::from_u64(a), Val::from_u64(b));
    for _ in 0..n {
        values.push(l);
        values.push(r);
        let t = l + r;
        l = r;
        r = t;
    }
    RowMajorMatrix::new(values, 2)
}

type Val = KoalaBear;
type Challenge = BinomialExtensionField<Val, 4>;
type ByteHash = Keccak256Hash;
type FieldHash = SerializingHasher<ByteHash>;
type MyCompress = CompressionFunctionFromHasher<ByteHash, 2, 32>;
type ValMmcs = MerkleTreeMmcs<Val, u8, FieldHash, MyCompress, 2, 32>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Challenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
type Dft = Radix2DitParallel<Val>;
type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;
type MyConfig = StarkConfig<Pcs, Challenge, Challenger>;

fn make_config(c: &Cfg) -> MyConfig {
    let byte_hash = ByteHash {};
    let field_hash = FieldHash::new(byte_hash);
    let compress = MyCompress::new(byte_hash);
    let val_mmcs = ValMmcs::new(field_hash, compress, 0);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup: c.log_blowup,
        log_final_poly_len: c.log_final_poly_len,
        max_log_arity: 1,
        num_queries: c.num_queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: c.commit_pow_bits,
        query_proof_of_work_bits: c.query_pow_bits,
        mmcs: challenge_mmcs,
    };
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri_params);
    MyConfig::new(pcs, Challenger::from_hasher(vec![], byte_hash))
}

fn u(v: &Value) -> u64 {
    v.as_u64().expect("u64")
}

/// `Challenge` as its four canonical base-field coefficients.
fn ext(e: &Challenge) -> Value {
    let c: &[Val] = e.as_basis_coefficients_slice();
    json!(c.iter().map(|x| x.as_canonical_u64()).collect::<Vec<_>>())
}

fn ext_list(v: &[Challenge]) -> Value {
    Value::Array(v.iter().map(ext).collect())
}

/// Serialize the proof through serde (shape is whatever Plonky3 serializes) and then
/// normalize it: hashes become 0x-hex strings, extension elements become [u64; 4].
fn normalize(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            // BinomialExtensionField serializes as {"value": [..4..], ..}
            if let Some(Value::Array(a)) = m.get("value") {
                if a.len() == 4 && m.len() <= 2 {
                    return Value::Array(a.clone());
                }
            }
            Value::Object(m.iter().map(|(k, x)| (k.clone(), normalize(x))).collect())
        }
        Value::Array(a) => {
            if a.len() == 32 && a.iter().all(|x| x.as_u64().is_some_and(|n| n < 256)) {
                let hex: String = a.iter().map(|x| format!("{:02x}", u(x))).collect();
                return Value::String(format!("0x{hex}"));
            }
            Value::Array(a.iter().map(normalize).collect())
        }
        _ => v.clone(),
    }
}

fn challenger_vectors() -> Value {
    // Scripted use of the real Plonky3 challenger. The Fe test replays `ops` and compares.
    let mut c = Challenger::from_hasher(vec![], ByteHash {});
    let mut ops = vec![];
    let mut out = vec![];
    let f = |x: u64| Val::from_u64(x);
    // observe base elements, sample ext, observe hash-like bytes, sample bits, grind.
    for x in [1u64, 2, 3, 0x7eff_ffff] {
        c.observe(f(x));
    }
    ops.push(json!({"op": "observe_felts", "vals": [1, 2, 3, 0x7eff_ffffu64]}));
    let e: Challenge = c.sample_algebra_element();
    ops.push(json!({"op": "sample_ext"}));
    out.push(ext(&e));
    let h: [u8; 32] = core::array::from_fn(|i| (i * 7 + 1) as u8);
    c.observe(p3_symmetric::Hash::<Val, u8, 32>::from(h));
    ops.push(json!({"op": "observe_hash", "hash": format!("0x{}", h.iter().map(|b| format!("{b:02x}")).collect::<String>())}));
    let b = c.sample_bits(5);
    ops.push(json!({"op": "sample_bits", "bits": 5}));
    out.push(json!(b));
    // many samples to cross the 32-byte output buffer boundary and force rejection loops
    for _ in 0..6 {
        let e: Challenge = c.sample_algebra_element();
        ops.push(json!({"op": "sample_ext"}));
        out.push(ext(&e));
    }
    let w = c.grind(CHALLENGER_SCRIPT_POW_BITS);
    ops.push(json!({"op": "grind_check", "bits": CHALLENGER_SCRIPT_POW_BITS, "witness": w.as_canonical_u64()}));
    let e: Challenge = c.sample_algebra_element();
    ops.push(json!({"op": "sample_ext"}));
    out.push(ext(&e));
    json!({"ops": ops, "outputs": out})
}

fn ext_vectors() -> Value {
    let mut xs: Vec<Challenge> = vec![];
    let mut seed = 0x1234_5678_9abc_def1u64;
    let mut next = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) % 0x7f00_0001
    };
    for _ in 0..6 {
        let c: [Val; 4] = core::array::from_fn(|_| Val::from_u64(next()));
        xs.push(Challenge::from_basis_coefficients_fn(|i| c[i]));
    }
    let mut cases = vec![];
    for w in xs.windows(2) {
        let (a, b) = (w[0], w[1]);
        cases.push(json!({
            "a": ext(&a), "b": ext(&b),
            "add": ext(&(a + b)), "sub": ext(&(a - b)), "mul": ext(&(a * b)),
            "sq": ext(&(a * a)), "inv": ext(&a.inverse()),
            "pow_1000003": ext(&a.exp_u64(1000003)),
        }));
    }
    json!({
        "cases": cases,
        "two_adic_generators": (0..=8).map(|i| Val::two_adic_generator(i).as_canonical_u64()).collect::<Vec<_>>(),
        "generator": Val::GENERATOR.as_canonical_u64(),
        "two_adic_generator_24": Val::two_adic_generator(24).as_canonical_u64(),
        "w": 3,
    })
}

/// Records every base-field element observed (used to dump the domain-separator seeds).
struct Rec(Vec<u64>);

impl CanObserve<Val> for Rec {
    fn observe(&mut self, v: Val) {
        self.0.push(v.as_canonical_u64());
    }
}

/// The felts a Plonky3 `DomainSeparator` absorbs (`DomainSeparator::seed`), plus its parts:
/// the protocol id, the pattern hash and the instance label (all as byte lists).
fn seed_dump(ds: &DomainSeparator<FieldUnit<Val>>) -> Value {
    let mut r = Rec(vec![]);
    ds.seed(&mut r);
    json!({
        "protocol_id": ds.protocol_id().to_vec(),
        "pattern_hash": format!("0x{}", ds.pattern().pattern_hash().iter().map(|b| format!("{b:02x}")).collect::<String>()),
        "instance_label": ds.instance_label().to_vec(),
        "felts": r.0,
    })
}

/// The three transcript shapes of one proof: uni-stark, PCS (`TwoAdicFriPcs`) and FRI.
fn shapes<A: BaseAir<Val>>(
    cfg: &Cfg,
    air: &A,
    degree_bits: usize,
    num_chunks: usize,
) -> (StarkShape, PcsShape, FriShape) {
    let stark = StarkShape::new::<Val, A>(air, 0, degree_bits, degree_bits, num_chunks, false, 0);
    let w = air.width();
    let pcs = PcsShape {
        claimed_evaluation_counts: vec![vec![vec![w, w]], vec![vec![4]; num_chunks]],
        batch_pow_bits: 0,
    };
    let folds = degree_bits - cfg.log_final_poly_len;
    let fri = FriShape {
        log_arities: vec![1; folds],
        final_poly_len: 1 << cfg.log_final_poly_len,
        commit_pow_bits: cfg.commit_pow_bits,
        query_pow_bits: cfg.query_pow_bits,
        num_queries: cfg.num_queries,
        index_bits: degree_bits + cfg.log_blowup,
        log_blowup: cfg.log_blowup,
        max_log_arity: 1,
    };
    (stark, pcs, fri)
}

/// Replay the verifier's Fiat-Shamir transcript with the real Plonky3 challenger, seeded by
/// Plonky3's own domain separators, and report every derived challenge (independent expected
/// values for the Fe transcript test) and the three seeds.
fn transcript_dump<A: BaseAir<Val>>(
    cfg: &Cfg,
    config: &MyConfig,
    air: &A,
    proof: &p3_uni_stark::Proof<MyConfig>,
    pis: &[Val],
) -> Value {
    use p3_uni_stark::StarkGenericConfig;
    let ov = &proof.opened_values;
    let (stark, pcs, fri) = shapes(cfg, air, proof.degree_bits, ov.quotient_chunks.len());
    let (ds_stark, ds_pcs, ds_fri) = (
        stark.domain_separator::<Val, Challenge>(),
        pcs.domain_separator::<Val, Challenge>(),
        fri.domain_separator::<Val, Challenge>(),
    );
    let mut c = config.initialise_challenger();
    ds_stark.seed(&mut c);
    c.observe(proof.commitments.trace.clone());
    c.observe_slice(pis);
    let alpha: Challenge = c.sample_algebra_element();
    c.observe(proof.commitments.quotient_chunks.clone());
    let zeta: Challenge = c.sample_algebra_element();
    ds_pcs.seed(&mut c);
    c.observe_algebra_slice(&ov.trace_local);
    c.observe_algebra_slice(ov.trace_next.as_ref().expect("next row opened"));
    for chunk in &ov.quotient_chunks {
        c.observe_algebra_slice(chunk);
    }
    let fri_alpha: Challenge = c.sample_algebra_element();
    ds_fri.seed(&mut c);
    let op = &proof.opening_proof;
    let mut betas = vec![];
    for (comm, w) in op.commit_phase_commits.iter().zip(&op.commit_pow_witnesses) {
        c.observe(comm.clone());
        assert!(c.check_witness(cfg.commit_pow_bits, *w));
        let b: Challenge = c.sample_algebra_element();
        betas.push(ext(&b));
    }
    c.observe_algebra_slice(&op.final_poly);
    let pow_ok = c.check_witness(cfg.query_pow_bits, op.query_pow_witness);
    let log_h = op.commit_phase_commits.len() + cfg.log_blowup + cfg.log_final_poly_len;
    let indices: Vec<usize> = (0..cfg.num_queries).map(|_| c.sample_bits(log_h)).collect();
    json!({"alpha": ext(&alpha), "zeta": ext(&zeta), "fri_alpha": ext(&fri_alpha),
           "betas": betas, "pow_ok": pow_ok, "indices": indices,
           "seeds": {"stark": seed_dump(&ds_stark), "pcs": seed_dump(&ds_pcs), "fri": seed_dump(&ds_fri)}})
}

fn main() {
    let (out_dir, cfg) = Cfg::parse();
    fs::create_dir_all(&out_dir).unwrap();

    let n = 1usize << cfg.log_trace_rows;
    let config = make_config(&cfg);
    let (proof, pis, air_name, width, transcript) = match cfg.air {
        WhichAir::Mul => {
            let trace = generate_mul_trace(n);
            let pis = vec![trace.get(0, 0).unwrap()];
            let proof = prove(&config, &MulAir {}, trace, &pis).expect("prove");
            verify(&config, &MulAir {}, &proof, &pis).expect("plonky3 rejects its own proof");
            let tr = transcript_dump(&cfg, &config, &MulAir {}, &proof, &pis);
            (
                proof,
                pis,
                "Mul: REPS=2 triples (a,b,c) per row, width 6; every row a*b=c; transition a'=a+1; first row a_0=pv0 (degree 2, 1 public value)",
                3 * MUL_REPS,
                tr,
            )
        }
        WhichAir::Golden => {
            let (trace, start) = generate_golden_trace(n);
            let pis = vec![start];
            let proof = prove(&config, &GoldenAir {}, trace, &pis).expect("prove");
            verify(&config, &GoldenAir {}, &proof, &pis).expect("plonky3 rejects its own proof");
            assert_eq!(proof.opened_values.quotient_chunks.len(), 4);
            let tr = transcript_dump(&cfg, &config, &GoldenAir {}, &proof, &pis);
            (
                proof,
                pis,
                "Golden: columns (x0,x1,x2); steps x1*x0-x0-1 and x2*x1-x1-1, and their product (degree 4, 4 chunks); transition shifts the window; first row x0=pv0",
                3,
                tr,
            )
        }
        WhichAir::Fib => {
            let trace = generate_trace(0, 1, n);
            let x = trace.get(n - 1, 1).unwrap();
            let pis = vec![Val::ZERO, Val::ONE, x];
            let proof = prove(&config, &FibonacciAir {}, trace, &pis).expect("prove");
            verify(&config, &FibonacciAir {}, &proof, &pis).expect("plonky3 rejects its own proof");
            let tr = transcript_dump(&cfg, &config, &FibonacciAir {}, &proof, &pis);
            (
                proof,
                pis,
                "Fibonacci: columns (left,right); first row left=pv0,right=pv1; transition left'=right, right'=left+right; last row right=pv2",
                2,
                tr,
            )
        }
    };

    let raw = serde_json::to_value(&proof).unwrap();
    let proof_json = normalize(&raw);

    let config_json = json!({
        "plonky3": "p3-uni-stark / p3-fri / p3-challenger / p3-merkle-tree / p3-keccak / p3-koala-bear =0.8.0 (crates.io)",
        "air": air_name,
        "trace_width": width,
        "field": "KoalaBear p = 2^31 - 2^24 + 1",
        "challenge_field": "BinomialExtensionField<KoalaBear,4>, x^4 = 3",
        "hash": "Keccak256Hash over SerializingHasher (little-endian u32 bytes); compress = keccak256(left || right)",
        "challenger": "SerializingChallenger32<KoalaBear, HashChallenger<u8, Keccak256Hash, 32>>, initial state empty",
        "log_trace_rows": cfg.log_trace_rows,
        "log_blowup": cfg.log_blowup,
        "log_final_poly_len": cfg.log_final_poly_len,
        "num_queries": cfg.num_queries,
        "commit_proof_of_work_bits": cfg.commit_pow_bits,
        "query_proof_of_work_bits": cfg.query_pow_bits,
        "soundness": cfg.soundness(),
        "public_values": pis.iter().map(|v| v.as_canonical_u64()).collect::<Vec<_>>(),
        "degree_bits": proof.degree_bits,
        "num_quotient_chunks": proof.opened_values.quotient_chunks.len(),
        "opened_trace_local": ext_list(&proof.opened_values.trace_local),
    });

    fs::write(out_dir.join("proof.json"), serde_json::to_string_pretty(&proof_json).unwrap()).unwrap();
    fs::write(out_dir.join("config.json"), serde_json::to_string_pretty(&config_json).unwrap()).unwrap();
    let vectors = json!({"ext": ext_vectors(), "challenger": challenger_vectors(),
        "transcript": transcript});
    fs::write(out_dir.join("vectors.json"), serde_json::to_string_pretty(&vectors).unwrap()).unwrap();
    eprintln!("wrote {} (proof valid in Plonky3)", out_dir.display());
}
