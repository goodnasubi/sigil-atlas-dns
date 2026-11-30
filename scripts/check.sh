#!/usr/bin/env bash
# sigil-atlas-dns の検査を 1 本で行う（ローカルと CI で同じ）。
#   1. SIGIL_COMMIT（Sigil 処理系の固定先）が 40 桁の 16 進数であること。
#   2. 処理系を固定先のコミットで用意する（SIGIL_BIN があればそれを使う。なければ SIGIL_SRC のチェックアウトを検証してビルドする）。
#   3. 整形（sigil fmt --check）・検査（sigil check）。
#   4. 往復試験・拒否試験・ファジング（評価器）。ネイティブ出力が作れる環境では、ネイティブでも同じ結果になること。
#   5. ファジングのダイジェストを、独立した Python の再実装でも照合する。
# 使い方: scripts/check.sh   （環境変数: SIGIL_BIN, SIGIL_SRC, CHECK_NATIVE=0 でネイティブを省く）
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

# 1. 固定先の検査
PIN=$(tr -d '[:space:]' < SIGIL_COMMIT)
[[ "$PIN" =~ ^[0-9a-f]{40}$ ]] || fail "SIGIL_COMMIT が 40 桁の 16 進数ではない: '$PIN'"
ok "SIGIL_COMMIT = $PIN"

# 2. 処理系
if [[ -n "${SIGIL_BIN:-}" ]]; then
  SIGIL="$SIGIL_BIN"
  echo "note: SIGIL_BIN を使う（固定先のコミットでのビルドは検証しない）" >&2
else
  SRC="${SIGIL_SRC:-$ROOT/../sigil}"
  [[ -d "$SRC/.git" || -f "$SRC/.git" ]] || fail "SIGIL_SRC ($SRC) に sigil のチェックアウトがない（git clone してから git checkout $PIN）"
  HEAD=$(git -C "$SRC" rev-parse HEAD)
  [[ "$HEAD" == "$PIN" ]] || fail "SIGIL_SRC の HEAD ($HEAD) が SIGIL_COMMIT ($PIN) と違う"
  [[ -z "$(git -C "$SRC" status --porcelain --untracked-files=no)" ]] || fail "SIGIL_SRC に未コミットの変更がある"
  (cd "$SRC" && cargo build --release --quiet) || fail "sigil のビルドに失敗した"
  SIGIL="$SRC/target/release/sigil"
fi
[[ -x "$SIGIL" ]] || fail "sigil の実行ファイルがない: $SIGIL"
ok "sigil: $SIGIL"

SIGIL_ROOT="$ROOT/sigil"
mapfile -t FILES < <(cd "$SIGIL_ROOT" && find . -name '*.sigil' | sed 's|^\./||' | sort)
[[ ${#FILES[@]} -gt 0 ]] || fail "sigil/ に .sigil がない"

# 3. 整形・検査
(cd "$SIGIL_ROOT" && "$SIGIL" fmt --check "${FILES[@]}" > "$TMP/fmt.log" 2>&1) || { cat "$TMP/fmt.log" >&2; fail "sigil fmt --check"; }
ok "fmt（${#FILES[@]} ファイル）"
(cd "$SIGIL_ROOT" && "$SIGIL" check --root . "${FILES[@]}" > "$TMP/check.log" 2>&1) || { cat "$TMP/check.log" >&2; fail "sigil check"; }
ok "check（${#FILES[@]} ファイル）"

# 4. 試験。評価器で実行し、出力（整数 1 行）を期待値と照合する。
run_eval() { # $1=ファイル $2=関数
  local out
  out=$(cd "$SIGIL_ROOT" && timeout 600 "$SIGIL" run --root . "$1" "$2" 2>&1) || fail "$1 $2（評価器）が異常終了またはタイムアウト: $out"
  echo "$out"
}
expect_eq() { # $1=名前 $2=実際 $3=期待
  [[ "$2" == "$3" ]] || fail "$1: 実際 '$2'、期待 '$3'"
  ok "$1 = $3"
}

EXP128=$(tr -d '[:space:]' < tests/expected/fuzz_digest128.txt)
EXP10000=$(tr -d '[:space:]' < tests/expected/fuzz_digest10000.txt)
EXPRUN=$(tr -d '[:space:]' < tests/expected/fuzz_run.txt)
EXPZDIGEST=$(tr -d '[:space:]' < tests/expected/zonefuzz_digest.txt)
EXPZRUN=$(tr -d '[:space:]' < tests/expected/zonefuzz_run.txt)

# 試験の一覧: 「名前|ファイル|関数|期待値」。0 は全部通ったことを表す。
# ファジングの run の値は「破れた件数 × 100000 + 復号（取り込み）に成功した件数」で、期待値は破れた件数 0 の場合の件数。
TESTS=(
  "往復試験|dnstest/roundtrip.sigil|run|0"
  "拒否試験|dnstest/reject.sigil|run|0"
  "権威応答の表|dnstest/authority.sigil|run|0"
  "ゾーンモデル・ゾーンファイル・上限|dnstest/zonetest.sigil|run|0"
  "サーバーの判定（アドレス・RRL・TC・アイドル）|dnstest/netlogic.sigil|run|0"
  "サーバーの統合試験（UDP・TCP）|dnstest/srvtest.sigil|run|0"
  "サーバーの上限・負荷|dnstest/srvlimits.sigil|run|0"
  "メッセージのファジング 128 件のダイジェスト|dnstest/fuzz.sigil|digest128|$EXP128"
  "メッセージのファジング 10,000 件のダイジェスト|dnstest/fuzz.sigil|digest10000|$EXP10000"
  "メッセージのファジング 10,000 件の実行|dnstest/fuzz.sigil|run|$EXPRUN"
  "ゾーンファイルの変異 128 件のダイジェスト|dnstest/zonefuzz.sigil|digest|$EXPZDIGEST"
  "ゾーンファイルの変異 2,000 件の実行|dnstest/zonefuzz.sigil|run|$EXPZRUN"
)

for t in "${TESTS[@]}"; do
  IFS='|' read -r label file fn want <<< "$t"
  expect_eq "$label（評価器）" "$(run_eval "$file" "$fn")" "$want"
done

# ネイティブ出力（Linux x86-64 で cc がある場合）。評価器と同じ結果になること。
NATIVE=${CHECK_NATIVE:-auto}
if [[ "$NATIVE" == "auto" ]]; then
  if [[ "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" ]] && command -v cc > /dev/null; then NATIVE=1; else NATIVE=0; fi
fi
if [[ "$NATIVE" == "1" ]]; then
  run_native() { # $1=ファイル $2=関数
    local exe="$TMP/native_$(basename "$1" .sigil)_$2" out
    (cd "$SIGIL_ROOT" && "$SIGIL" build --root . "$1" "$2" -o "$exe" > "$TMP/build.log" 2>&1) || { cat "$TMP/build.log" >&2; fail "$1 $2 のネイティブ出力のビルド"; }
    out=$(timeout 600 "$exe" 2>&1) || fail "$1 $2（ネイティブ）が異常終了またはタイムアウト: $out"
    echo "$out"
  }
  for t in "${TESTS[@]}"; do
    IFS='|' read -r label file fn want <<< "$t"
    expect_eq "$label（ネイティブ）" "$(run_native "$file" "$fn")" "$want"
  done
else
  echo "note: ネイティブ出力の試験は省略した（Linux x86-64 と cc が要る）" >&2
fi

# 5. 独立した再実装（Python）によるダイジェストの照合。
if command -v python3 > /dev/null; then
  PY=$(python3 tools/fuzz_digest.py)
  expect_eq "ダイジェスト 128 件（Python の再実装）" "$(echo "$PY" | sed -n 1p)" "$EXP128"
  expect_eq "ダイジェスト 10,000 件（Python の再実装）" "$(echo "$PY" | sed -n 2p)" "$EXP10000"
else
  echo "note: python3 がないので、ダイジェストの独立な照合は省略した" >&2
fi

echo "ALL OK"
