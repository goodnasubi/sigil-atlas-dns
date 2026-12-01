#!/usr/bin/env bash
# sigil-atlas-dns の検査を 1 本で行う（ローカルと CI で同じ）。
#   1. SIGIL_COMMIT（Sigil 処理系の固定先）が 40 桁の 16 進数であること。
#   2. SIGIL_SRC のチェックアウトを検証し、処理系と耐久試験用の評価器を固定先のコミットからビルドする。
#   3. 整形（sigil fmt --check）・検査（sigil check）。
#   4. 往復試験・拒否試験・ファジング（評価器）。ネイティブ出力が作れる環境では、ネイティブでも同じ結果になること。
#   5. ファジングのダイジェストを、独立した Python の再実装でも照合する。
#   連携先の部品（sigil-db・argus-observe・rune-auth・sigix）は、完全なコミット SHA に固定して取得する（ATLAS_DEPS_DIR に取得済みの checkout があればそれを使う。SHA は検証する）。
# 使い方: scripts/check.sh   （環境変数: SIGIL_BIN, SIGIL_SRC, ATLAS_DEPS_DIR, CHECK_NATIVE=0 でネイティブを省く）
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

# ネイティブ必須の環境では、通し試験の前提も最初に確認する。
NATIVE=${CHECK_NATIVE:-auto}
if [[ "$NATIVE" == "auto" ]]; then
  if [[ "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" ]] && command -v cc > /dev/null; then NATIVE=1; else NATIVE=0; fi
fi
if [[ "${CHECK_NATIVE:-auto}" == "1" ]]; then
  command -v cc > /dev/null || fail "CHECK_NATIVE=1 には cc が必要"
  command -v python3 > /dev/null || fail "CHECK_NATIVE=1 には python3 が必要"
fi

# 1. 固定先の検査
PIN=$(tr -d '[:space:]' < SIGIL_COMMIT)
[[ "$PIN" =~ ^[0-9a-f]{40}$ ]] || fail "SIGIL_COMMIT が 40 桁の 16 進数ではない: '$PIN'"
ok "SIGIL_COMMIT = $PIN"

# 2. 処理系。耐久試験のハーネスもこの固定先の評価器ライブラリにリンクする。
SRC=$(realpath "${SIGIL_SRC:-$ROOT/../sigil}")
[[ -d "$SRC/.git" || -f "$SRC/.git" ]] || fail "SIGIL_SRC ($SRC) に sigil のチェックアウトがない（git clone してから git checkout $PIN）"
HEAD=$(git -C "$SRC" rev-parse HEAD)
[[ "$HEAD" == "$PIN" ]] || fail "SIGIL_SRC の HEAD ($HEAD) が SIGIL_COMMIT ($PIN) と違う"
[[ -z "$(git -C "$SRC" status --porcelain --untracked-files=no)" ]] || fail "SIGIL_SRC に未コミットの変更がある"
TARGET=$(realpath -m "${CARGO_TARGET_DIR:-$SRC/target}")
(cd "$SRC" && cargo build --release --locked --quiet --target-dir "$TARGET") || fail "sigil のビルドに失敗した"
SIGIL="${SIGIL_BIN:-$TARGET/release/sigil}"
if [[ -n "${SIGIL_BIN:-}" ]]; then
  echo "note: CLI に SIGIL_BIN を使う。耐久試験の評価器は固定先のビルドを使う" >&2
fi
[[ -x "$SIGIL" ]] || fail "sigil の実行ファイルがない: $SIGIL"
ok "sigil: $SIGIL"

# 連携先の部品を、完全なコミット SHA で固定して用意する（第 4 段）。
SIGIL_DB_SHA=9483e36f08c35bfc62b3beeb008a531887506037
ARGUS_SHA=113aeed4932d841d752d752e77dc767ed6b4c886
RUNE_SHA=1aa36a7b571dd6ef1c211edb9514d6398c7d593d
SIGIX_SHA=430b484b4f8d35f313a857974f7d1d63ad06cad3
pinned_dep() { # $1=リポジトリ名 $2=SHA → チェックアウトのパスを出力
  local repo=$1 sha=$2 dir
  if [[ -n "${ATLAS_DEPS_DIR:-}" && -d "$ATLAS_DEPS_DIR/$repo" ]]; then
    dir="$ATLAS_DEPS_DIR/$repo"
  else
    dir="$TMP/deps/$repo"
    mkdir -p "$dir"
    git init -q "$dir"
    git -C "$dir" fetch -q --no-tags --depth=1 "https://github.com/goodnasubi/$repo.git" "$sha" || fail "$repo の取得に失敗した"
    git -C "$dir" checkout -q --detach FETCH_HEAD
  fi
  [[ "$(git -C "$dir" rev-parse HEAD)" == "$sha" ]] || fail "$repo の HEAD が固定先 ($sha) と違う"
  [[ -z "$(git -C "$dir" status --porcelain --untracked-files=all)" ]] || fail "$repo に未コミットの変更がある"
  echo "$dir"
}
DB_DIR=$(pinned_dep sigil-db "$SIGIL_DB_SHA")
ARGUS_DIR=$(pinned_dep sigil-argus-observe "$ARGUS_SHA")
RUNE_DIR=$(pinned_dep sigil-rune-auth "$RUNE_SHA")
SIGIX_DIR=$(pinned_dep sigix "$SIGIX_SHA")
ok "連携先の固定: sigil-db $SIGIL_DB_SHA / argus-observe $ARGUS_SHA / rune-auth $RUNE_SHA / sigix $SIGIX_SHA"

# 整形はこのリポジトリのファイルだけ。検査・試験は、連携先を並べた作業用のルートで行う。
REPO_SIGIL="$ROOT/sigil"
SIGIL_ROOT="$TMP/root"
mkdir -p "$SIGIL_ROOT"
cp -r "$REPO_SIGIL"/* "$SIGIL_ROOT/"
cp -r "$DB_DIR/db" "$SIGIL_ROOT/"
cp "$ARGUS_DIR/argus_observe.sigil" "$SIGIL_ROOT/"
cp "$RUNE_DIR/sigil/rune_auth.sigil" "$SIGIL_ROOT/"
cp -r "$SIGIX_DIR/sigix" "$SIGIL_ROOT/"
mapfile -t FILES < <(cd "$REPO_SIGIL" && find . -name '*.sigil' | sed 's|^\./||' | sort)
[[ ${#FILES[@]} -gt 0 ]] || fail "sigil/ に .sigil がない"

# 3. 整形・検査
(cd "$REPO_SIGIL" && "$SIGIL" fmt --check "${FILES[@]}" > "$TMP/fmt.log" 2>&1) || { cat "$TMP/fmt.log" >&2; fail "sigil fmt --check"; }
ok "fmt（${#FILES[@]} ファイル）"
(cd "$SIGIL_ROOT" && "$SIGIL" check --root . "${FILES[@]}" > "$TMP/check.log" 2>&1) || { cat "$TMP/check.log" >&2; fail "sigil check"; }
ok "check（${#FILES[@]} ファイル）"

# 4. 試験。評価器で実行し、出力（整数 1 行）を期待値と照合する。
run_eval() { # $1=ファイル $2=関数
  local out
  out=$(cd "$SIGIL_ROOT" && ATLAS_TEST_DB=$(mktemp -d -p "$TMP") timeout 900 "$SIGIL" run --root . "$1" "$2" 2>&1) || fail "$1 $2（評価器）が異常終了またはタイムアウト: $out"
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
  "観測（ログ・メトリクス・問い合わせログの丸め）|dnstest/logtest.sigil|run|0"
  "管理 API（認証・ゾーン・レコード・上限・復元・ログ）|dnstest/admintest.sigil|run|0"
  "管理 API の HTTP の層と別ポート|dnstest/httptest.sigil|run|0"
  "管理 API（非 PUT の 30 秒の期限）|dnstest/httptest.sigil|run_non_put_timeout|0"
  "永続化（まとめ行の境界・削除・混在・破損）|dnstest/persisttest.sigil|run_batch|0"
  "永続化（復元・変更）|dnstest/persisttest.sigil|run_fast|0|eval"
  "永続化（復元・変更・上限 64 ゾーン・10,000 レコード）|dnstest/persisttest.sigil|run|0|native"
  "メッセージのファジング 128 件のダイジェスト|dnstest/fuzz.sigil|digest128|$EXP128"
  "メッセージのファジング 10,000 件のダイジェスト|dnstest/fuzz.sigil|digest10000|$EXP10000"
  "メッセージのファジング 10,000 件の実行|dnstest/fuzz.sigil|run|$EXPRUN"
  "ゾーンファイルの変異 128 件のダイジェスト|dnstest/zonefuzz.sigil|digest|$EXPZDIGEST"
  "ゾーンファイルの変異 2,000 件の実行|dnstest/zonefuzz.sigil|run|$EXPZRUN"
)

for t in "${TESTS[@]}"; do
  IFS='|' read -r label file fn want mode <<< "$t"
  [[ "${mode:-}" == "native" ]] && continue
  expect_eq "$label（評価器）" "$(run_eval "$file" "$fn")" "$want"
done

# 評価器の単調時計を注入する耐久試験。処理系のロックファイルを流用し、ハーネスにも同じ依存を使う。
HARNESS="$TMP/endurance"
mkdir "$HARNESS"
ln -s "$SRC" "$HARNESS/compiler"
cp tests/endurance.rs "$HARNESS/main.rs"
cat > "$HARNESS/Cargo.toml" <<'EOF'
[package]
name = "atlas-dns-endurance"
version = "0.0.0"
edition = "2021"

[[bin]]
name = "atlas-dns-endurance"
path = "main.rs"

[dependencies]
sigil = { path = "compiler" }
EOF
cp "$SRC/Cargo.lock" "$HARNESS/Cargo.lock"
cat >> "$HARNESS/Cargo.lock" <<'EOF'

[[package]]
name = "atlas-dns-endurance"
version = "0.0.0"
dependencies = ["sigil"]
EOF
cargo build --manifest-path "$HARNESS/Cargo.toml" --release --locked --quiet --target-dir "$TARGET" || fail "耐久試験のビルド"
(cd "$SIGIL_ROOT" && timeout 900 "$TARGET/release/atlas-dns-endurance") || fail "単調時計を注入した耐久試験"
ok "耐久試験（評価器、仮想 10 分）"

# ネイティブ出力（Linux x86-64 で cc がある場合）。評価器と同じ結果になること。
if [[ "$NATIVE" == "1" ]]; then
  run_native() { # $1=ファイル $2=関数 $3...=関数の引数
    local exe="$TMP/native_$(basename "$1" .sigil)_$2" out
    (cd "$SIGIL_ROOT" && "$SIGIL" build --root . "$1" "$2" -o "$exe" > "$TMP/build.log" 2>&1) || { cat "$TMP/build.log" >&2; fail "$1 $2 のネイティブ出力のビルド"; }
    out=$(ATLAS_TEST_DB=$(mktemp -d -p "$TMP") timeout 900 "$exe" "${@:3}" 2>&1) || fail "$1 $2（ネイティブ）が異常終了またはタイムアウト: $out"
    echo "$out"
  }
  for t in "${TESTS[@]}"; do
    IFS='|' read -r label file fn want mode <<< "$t"
    [[ "${mode:-}" == "eval" ]] && continue
    expect_eq "$label（ネイティブ）" "$(run_native "$file" "$fn")" "$want"
  done
else
  echo "note: ネイティブ出力の試験は省略した（Linux x86-64 と cc が要る）" >&2
fi

# 4b. 実プロセスでの通し試験。密なゾーンの HTTP PUT と同時の DNS 応答には時間の失敗条件も設ける。
if [[ "$NATIVE" == "1" ]] && command -v python3 > /dev/null; then
  python3 tests/e2e_smoke.py --dense-zone "$TMP/dense.zone"
  DENSE_MS=$(run_native dnstest/admintest.sigil run_dense_import "$TMP/dense.zone")
  [[ "$DENSE_MS" =~ ^[0-9]+$ ]] || fail "密なゾーンの取り込み: $DENSE_MS"
  ok "密なゾーンの取り込み（10,000 レコード、4,194,304 バイト、管理 API のハンドラー）: $DENSE_MS ms"
  (cd "$SIGIL_ROOT" && "$SIGIL" build --root . dns/atlas.sigil main -o "$TMP/atlas-dns" > "$TMP/build.log" 2>&1) || { cat "$TMP/build.log" >&2; fail "atlas-dns のビルド"; }
  python3 tests/e2e_smoke.py "$TMP/atlas-dns" > "$TMP/e2e.log" 2>&1 || { cat "$TMP/e2e.log" >&2; fail "実プロセスの通し試験"; }
  cat "$TMP/e2e.log"
  ok "実プロセスの通し試験（管理 API・DNS・強制終了からの復元・応答サイズ境界・密なゾーンの取り込み）"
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
