//! `degree_multiple` from p3-air 0.8.0 `SymbolicAirBuilder`, the table checked by
//! `src/tests/fri_degree.fe`. KoalaBear, trace length 8, no periodic columns: with that
//! layout `get_max_constraint_degree` is the max of the constraint `degree_multiple`s.
//! Selectors are included (`when_first_row` multiplies by `is_first_row`).

use p3_air::symbolic::{
    get_max_constraint_degree, get_symbolic_constraints, AirLayout, BaseEntry, BaseLeaf, ExtEntry,
    ExtLeaf, SymbolicAirBuilder, SymbolicExpr, SymbolicExpression, SymbolicExpressionExt,
    SymbolicVariable, SymbolicVariableExt,
};
use p3_uni_stark::get_log_num_quotient_chunks;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::extension::BinomialExtensionField;
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;

type F = KoalaBear;
type EF = BinomialExtensionField<F, 4>;
type Expr = SymbolicExpression<F>;

const TRACE_LEN: usize = 8;
/// KoalaBear modulus, `2^31 - 2^24 + 1`.
const P: u32 = 0x7f00_0001;

fn con(v: u32) -> Expr {
    SymbolicExpr::Leaf(BaseLeaf::Constant(F::from_u32(v)))
}

fn local(index: usize) -> Expr {
    SymbolicExpr::Leaf(BaseLeaf::Variable(SymbolicVariable::new(
        BaseEntry::Main { offset: 0 },
        index,
    )))
}

fn next(index: usize) -> Expr {
    SymbolicExpr::Leaf(BaseLeaf::Variable(SymbolicVariable::new(
        BaseEntry::Main { offset: 1 },
        index,
    )))
}

fn public(index: usize) -> Expr {
    SymbolicExpr::Leaf(BaseLeaf::Variable(SymbolicVariable::new(
        BaseEntry::Public,
        index,
    )))
}

fn is_const(e: &Expr) -> bool {
    matches!(e, SymbolicExpr::Leaf(BaseLeaf::Constant(_)))
}

fn deg(e: Expr) -> usize {
    e.degree_multiple()
}

fn layout(width: usize, publics: usize) -> AirLayout {
    AirLayout {
        main_width: width,
        num_public_values: publics,
        ..AirLayout::default()
    }
}

/// Record `expr` with `assert_zero` (no selector) and return its `degree_multiple`.
fn recorded(expr: Expr) -> usize {
    let mut builder = SymbolicAirBuilder::<F>::new(layout(2, 1));
    builder.assert_zero(expr);
    let cs = builder.base_constraints();
    assert_eq!(cs.len(), 1);
    cs[0].degree_multiple()
}

fn constraint_degrees<A>(air: &A) -> Vec<usize>
where
    A: Air<SymbolicAirBuilder<F>>,
{
    let shape = layout(air.width(), air.num_public_values());
    get_symbolic_constraints::<F, A>(air, shape)
        .into_iter()
        .map(|c| c.degree_multiple())
        .collect()
}

fn max_degree<A>(air: &A) -> usize
where
    A: Air<SymbolicAirBuilder<F>>,
{
    let shape = layout(air.width(), air.num_public_values());
    get_max_constraint_degree::<F, A>(air, shape, TRACE_LEN)
}

/// `1 << get_log_num_quotient_chunks` with `is_zk = 0`: `next_power_of_two(max(degree, 2) - 1)`.
fn quotient_chunks<A>(air: &A) -> usize
where
    A: Air<SymbolicAirBuilder<F>>,
{
    let shape = layout(air.width(), air.num_public_values());
    1 << get_log_num_quotient_chunks::<F, A>(air, shape, TRACE_LEN, 0)
}

struct FibonacciAir {}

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
        let local = main.current_slice();
        let next = main.next_slice();
        let pis = builder.public_values();
        let (l0, l1) = (local[0].clone(), local[1].clone());
        let (n0, n1) = (next[0].clone(), next[1].clone());
        let (a, b, x) = (pis[0], pis[1], pis[2]);
        builder.when_first_row().assert_eq(l0.clone(), a);
        builder.when_first_row().assert_eq(l1.clone(), b);
        builder.when_transition().assert_eq(l1.clone(), n0.clone());
        builder.when_transition().assert_eq(l0.clone() + l1, n1);
        builder.when_last_row().assert_eq(l1, x);
    }
}

struct MulAir {}

impl<F> BaseAir<F> for MulAir {
    fn width(&self) -> usize {
        6
    }
    fn num_public_values(&self) -> usize {
        1
    }
}

impl<AB: AirBuilder> Air<AB> for MulAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let pv0 = builder.public_values()[0];
        for i in 0..2 {
            let s = 3 * i;
            let a = local[s].clone();
            builder.assert_zero(a.clone() * local[s + 1].clone() - local[s + 2].clone());
            builder
                .when_transition()
                .assert_eq(a + AB::Expr::ONE, next[s].clone());
        }
        builder.when_first_row().assert_eq(local[0].clone(), pv0);
    }
}

struct GoldenAir {}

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
        let local = main.current_slice();
        let next = main.next_slice();
        let x0 = local[0].clone();
        let x1 = local[1].clone();
        let x2 = local[2].clone();
        let step0 = x1.clone() * x0.clone() - x0.clone() - AB::Expr::ONE;
        let step1 = x2.clone() * x1.clone() - x1.clone() - AB::Expr::ONE;
        builder.assert_zero(step0.clone());
        builder.assert_zero(step1.clone());
        builder.assert_zero(step0 * step1);
        let pv0 = builder.public_values()[0].clone();
        builder.when_transition().assert_eq(x1.clone(), next[0].clone());
        builder.when_transition().assert_eq(x2, next[1].clone());
        builder.when_first_row().assert_eq(x0, pv0);
    }
}

struct CubicAir {}

impl<F> BaseAir<F> for CubicAir {
    fn width(&self) -> usize {
        1
    }
}

impl<AB: AirBuilder> Air<AB> for CubicAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let x = main.current_slice()[0].clone();
        let n = main.next_slice()[0].clone();
        builder.assert_zero(x.clone() * x.clone() * x.clone());
        builder.when_transition().assert_eq(x, n);
    }
}

struct TransitionAir {}

impl<F> BaseAir<F> for TransitionAir {
    fn width(&self) -> usize {
        1
    }
}

impl<AB: AirBuilder> Air<AB> for TransitionAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let x = main.current_slice()[0].clone();
        let n = main.next_slice()[0].clone();
        builder.when_transition().assert_eq(x, n);
    }
}

struct EmptyAir {}

impl<F> BaseAir<F> for EmptyAir {
    fn width(&self) -> usize {
        1
    }
}

impl<AB: AirBuilder> Air<AB> for EmptyAir {
    fn eval(&self, _builder: &mut AB) {}
}

#[test]
fn symbolic_degree_matches_fe_table() {
    let l = local(0);
    let n = next(0);
    let p = public(0);
    let first = SymbolicExpr::Leaf(BaseLeaf::IsFirstRow);
    let last = SymbolicExpr::Leaf(BaseLeaf::IsLastRow);
    let trans = SymbolicExpr::Leaf(BaseLeaf::IsTransition);

    assert_eq!(recorded(con(0)), 0);
    assert_eq!(recorded(con(1)), 0);
    assert_eq!(recorded(con(5)), 0);
    assert!(is_const(&con(0)) && is_const(&con(5)));
    assert_eq!(recorded(l.clone()), 1);
    assert_eq!(recorded(n.clone()), 1);
    assert_eq!(recorded(p.clone()), 0);
    assert!(!is_const(&p));
    assert_eq!(deg(first.clone()), 1);
    assert_eq!(deg(last.clone()), 1);
    assert_eq!(deg(trans.clone()), 0);
    assert!(!is_const(&trans));

    let alpha = SymbolicExpressionExt::<F, EF>::Leaf(ExtLeaf::ExtVariable(
        SymbolicVariableExt::new(ExtEntry::Challenge, 0),
    ));
    assert_eq!(alpha.degree_multiple(), 0);
    assert!(matches!(alpha, SymbolicExpr::Leaf(ExtLeaf::ExtVariable(_))));

    assert_eq!(recorded(l.clone() + con(0)), 1);
    assert_eq!(recorded(con(0) + l.clone()), 1);
    assert_eq!(recorded(l.clone() - con(0)), 1);
    assert_eq!(recorded(con(0) - l.clone()), 1);
    assert_eq!(recorded(-l.clone()), 1);
    assert_eq!(recorded(l.clone() * con(0)), 0);
    assert_eq!(recorded(con(0) * l.clone()), 0);
    assert_eq!(recorded(l.clone() * con(1)), 1);
    assert_eq!(recorded(con(1) * l.clone()), 1);
    assert_eq!(recorded(con(2) * l.clone()), 1);
    assert_eq!(recorded(con(2) + con(3)), 0);
    assert_eq!(recorded((con(2) + con(3)) * l.clone()), 1);
    assert_eq!(recorded((con(1) - con(1)) * l.clone()), 0);
    assert_eq!(recorded((con(1) + con(1) - con(2)) * l.clone()), 0);
    assert_eq!(recorded((con(P - 1) + con(1)) * l.clone()), 0);
    assert_eq!(recorded((con(P - 1) + con(2)) * l.clone()), 1);
    assert_eq!(recorded(l.clone() - l.clone()), 1);
    assert_eq!(recorded((l.clone() - l.clone()) * n.clone()), 2);
    assert_eq!(recorded(l.clone() + l.clone()), 1);
    assert_eq!(recorded(l.clone() + n.clone()), 1);
    assert_eq!(recorded(l.clone() * n.clone()), 2);
    assert_eq!(recorded(l.clone() * l.clone() * l.clone()), 3);
    assert_eq!(recorded((l.clone() * n.clone()) + l.clone()), 2);
    assert_eq!(recorded(p.clone() * l.clone()), 1);
    assert_eq!(recorded(p.clone() - p.clone()), 0);
    assert_eq!(recorded((p.clone() - p.clone()) * l.clone()), 1);
    assert_eq!(recorded(p.clone() * con(0)), 0);
    assert_eq!(recorded(trans.clone() * l.clone()), 1);
    assert_eq!(recorded(trans.clone() * (l.clone() * n.clone())), 2);
    assert_eq!(recorded((trans.clone() - trans.clone()) * l.clone()), 1);
    assert_eq!(recorded(first.clone() * l.clone()), 2);
    assert_eq!(recorded(last.clone() * (l.clone() * n.clone())), 3);
    assert_eq!(recorded(first.clone() * con(0)), 0);
    assert_eq!(recorded(trans.clone() * con(0)), 0);
    assert_eq!(recorded(first.clone() * con(1)), 1);
    assert_eq!(deg(-con(5)), 0);
    assert!(is_const(&(-con(5))));

    // One constraint, degree after the selector. `recorded` is `assert_all`.
    assert_eq!(recorded(l.clone()), 1);
    assert_eq!(recorded(l.clone() * n.clone()), 2);
    assert_eq!(recorded(l.clone() * l.clone() * l.clone()), 3);
    assert_eq!(recorded(l.clone() * con(0)), 0);
    assert_eq!(recorded(p.clone() - p.clone()), 0);
    assert_eq!(recorded(first.clone() * (l.clone() - p.clone())), 2);
    assert_eq!(recorded(last.clone() * (l.clone() - p.clone())), 2);
    assert_eq!(recorded(trans.clone() * (l.clone() - n.clone())), 1);
    assert_eq!(
        recorded(trans.clone() * (l.clone() * n.clone() - n.clone())),
        2
    );
    assert_eq!(recorded(first.clone() * (l.clone() * n.clone())), 3);
    assert_eq!(recorded(first.clone() * (l.clone() - l.clone())), 2);
    assert_eq!(recorded(trans.clone() * con(0)), 0);

    let mut empty_builder = SymbolicAirBuilder::<F>::new(layout(1, 0));
    EmptyAir {}.eval(&mut empty_builder);
    assert!(empty_builder.base_constraints().is_empty());
    assert_eq!(max_degree(&EmptyAir {}), 0);
    assert_eq!(quotient_chunks(&EmptyAir {}), 1);

    let fib = FibonacciAir {};
    assert_eq!(constraint_degrees(&fib), vec![2, 2, 1, 1, 2]);
    assert_eq!(max_degree(&fib), 2);
    assert_eq!(quotient_chunks(&fib), 1);

    let mul = MulAir {};
    assert_eq!(constraint_degrees(&mul), vec![2, 1, 2, 1, 2]);
    assert_eq!(max_degree(&mul), 2);
    assert_eq!(quotient_chunks(&mul), 1);

    let cubic = CubicAir {};
    assert_eq!(constraint_degrees(&cubic), vec![3, 1]);
    assert_eq!(max_degree(&cubic), 3);
    assert_eq!(quotient_chunks(&cubic), 2);

    let golden = GoldenAir {};
    assert_eq!(constraint_degrees(&golden), vec![2, 2, 4, 1, 1, 2]);
    assert_eq!(max_degree(&golden), 4);
    assert_eq!(quotient_chunks(&golden), 4);

    let transition = TransitionAir {};
    assert_eq!(constraint_degrees(&transition), vec![1]);
    assert_eq!(max_degree(&transition), 1);
    assert_eq!(quotient_chunks(&transition), 1);
}
