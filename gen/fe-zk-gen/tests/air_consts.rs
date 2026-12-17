//! An AIR whose width or public count disagrees with `eval`, or whose `eval` calls `degree`,
//! does not compile. A degree-3 AIR does compile: the chunk count is computed, not fixed at 1.
//! `air_max_degree` and `air_quotient_chunks` are private; the contract calls `air_checked`.

use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn compile(name: &str, src: &str) -> (bool, String) {
    let fe = std::env::var("FE").unwrap_or_else(|_| "fe".into());
    let dir = root().join(".emit-air-const-tmp").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    // .emit-air-const-tmp/<name> is two levels below the repo root.
    std::fs::write(
        dir.join("fe.toml"),
        "[ingot]\nname = \"air_bad\"\nversion = \"0.0.0\"\n\n[dependencies]\nfe_zk = { path = \"../..\", allow_unsafe = true }\n",
    )
    .unwrap();
    std::fs::write(dir.join("src/lib.fe"), src).unwrap();
    let out = Command::new(&fe)
        .arg("test")
        .current_dir(&dir)
        .output()
        .expect("run fe");
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    let _ = std::fs::remove_dir_all(&dir);
    (out.status.success(), text)
}

fn run(name: &str, src: &str) -> String {
    let (ok, text) = compile(name, src);
    assert!(!ok, "{name}: compiled\n{text}");
    text
}

const PRELUDE: &str = "\
use fe_zk::field::ext::Expr
use fe_zk::verifier::fri::air::{Air, Columns}
use fe_zk::verifier::fri::air_checked
";

fn air(name: &str, width: &str, width_len: &str, npublic: &str, public_len: &str, body: &str) -> String {
    format!(
        "{PRELUDE}
struct {name} {{}}

const fn eval_body<E: Expr>() -> E uses (ctx: Columns<E>) {{
{body}
}}

impl Air for {name} {{
    const WIDTH: u256 = {width}
    const WIDTH_LEN: usize = {width_len}
    const NUM_PUBLIC: u256 = {npublic}
    const PUBLIC_LEN: usize = {public_len}

    const fn eval<E: Expr>() -> E uses (ctx: Columns<E>) {{
        eval_body()
    }}
}}

static_assert(air_checked<{name}>())
"
    )
}

#[test]
fn inconsistent_air_constants_fail_to_compile() {
    let zero = "    let _unused = ctx.alpha()\n    E::zero()";
    let cases = [
        (
            "width",
            air("Wide", "2", "1", "0", "0", zero),
            "static assertion failed",
        ),
        (
            "public",
            air("Pubs", "1", "1", "3", "1", zero),
            "static assertion failed",
        ),
    ];
    for (name, src, needle) in cases {
        let text = run(name, &src);
        assert!(text.contains(needle), "{name}: {text}");
    }

    let cubic = air(
        "CubicAir",
        "1",
        "1",
        "0",
        "0",
        "    let x = ctx.local(0)\n    let acc = ctx.assert_all(E::zero(), x.mul(x).mul(x))\n    ctx.assert_transition(acc, x.sub(ctx.next(0)))",
    );
    let (ok, text) = compile("cubic", &cubic);
    assert!(ok, "degree 3 must compile\n{text}");

    let degree = "\
use fe_zk::field::ext::Expr
use fe_zk::verifier::fri::air::Columns

const fn sneak<E: Expr>() -> u256 uses (ctx: Columns<E>) {
    ctx.local(0).degree()
}
";
    let text = run("degree", degree);
    assert!(text.contains("degree"), "{text}");
}
