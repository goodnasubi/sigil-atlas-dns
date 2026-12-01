// Sigil 本体の tests/monotonic_injection_779.rs と同じ評価器の注入点を使う。
use sigil::{exec::Options, ir_eval};
use std::path::Path;

fn main() {
    let opts = Options {
        monotonic_clock: Some(Ok(3_600_000_000_000)),
        ..Options::captured()
    };
    let result = ir_eval::run_project_with(
        Path::new("."),
        Path::new("dnstest/endurance.sigil"),
        "run",
        &[],
        &opts,
    )
    .expect("耐久試験の評価器実行");
    assert_eq!(result.value, "0", "耐久試験の失敗番号");
}
