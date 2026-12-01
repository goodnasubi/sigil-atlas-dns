#!/usr/bin/env python3
"""旧版（PR #14 ベース 03acfb5c）の atlas-dns で tests/fixtures/legacy-db.zip を再作成する。

使い方（Linux x86-64 と cc が要る。CI では実行しない。生成物 tests/fixtures/legacy-db.zip をコミットしている）:
    python3 tools/gen_legacy_db.py
    python3 tools/gen_legacy_db.py --output /tmp/legacy-db.zip

環境変数:
    SIGIL_BIN        使う sigil 実行ファイル（未指定なら SIGIL_SRC/target/release/sigil）
    SIGIL_SRC        SIGIL_COMMIT に合わせた sigil のチェックアウト（既定: ../sigil）
    ATLAS_DEPS_DIR   取得済みの連携先リポジトリ群の親ディレクトリ（任意）

注意: main.db・wal.log には実行時の時刻が記録されるため、再作成すると zip の sha256 は変わる。
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import e2e_smoke  # noqa: E402

LEGACY_COMMIT = "03acfb5c7e0470162b1e473140fa787bc1d26549"
PINNED_DEPS = {
    "sigil-db": ("9483e36f08c35bfc62b3beeb008a531887506037", "db", "db"),
    "sigil-argus-observe": ("113aeed4932d841d752d752e77dc767ed6b4c886", "argus_observe.sigil", "argus_observe.sigil"),
    "sigil-rune-auth": ("1aa36a7b571dd6ef1c211edb9514d6398c7d593d", "sigil/rune_auth.sigil", "rune_auth.sigil"),
    "sigix": ("430b484b4f8d35f313a857974f7d1d63ad06cad3", "sigix", "sigix"),
}


def run(cmd, cwd=None):
    subprocess.run(cmd, cwd=cwd, check=True)


def resolve_sigil():
    if os.environ.get("SIGIL_BIN"):
        sigil = Path(os.environ["SIGIL_BIN"]).resolve()
    else:
        src = Path(os.environ.get("SIGIL_SRC", ROOT.parent / "sigil")).resolve()
        pin = (ROOT / "SIGIL_COMMIT").read_text().strip()
        head = subprocess.check_output(["git", "-C", str(src), "rev-parse", "HEAD"], text=True).strip()
        if head != pin:
            raise SystemExit(f"SIGIL_SRC ({src}) の HEAD ({head}) が SIGIL_COMMIT ({pin}) と違う")
        sigil = src / "target" / "release" / "sigil"
    if not (sigil.is_file() and os.access(sigil, os.X_OK)):
        raise SystemExit(f"sigil の実行ファイルがない: {sigil}")
    return sigil


def fetch_dep(tmp, repo, sha):
    deps_dir = os.environ.get("ATLAS_DEPS_DIR")
    if deps_dir and (Path(deps_dir) / repo).is_dir():
        dest = Path(deps_dir) / repo
    else:
        dest = tmp / "deps" / repo
        dest.mkdir(parents=True, exist_ok=True)
        run(["git", "init", "-q", str(dest)])
        run(["git", "-C", str(dest), "fetch", "-q", "--no-tags", "--depth=1",
             f"https://github.com/goodnasubi/{repo}.git", sha])
        run(["git", "-C", str(dest), "checkout", "-q", "--detach", "FETCH_HEAD"])
    head = subprocess.check_output(["git", "-C", str(dest), "rev-parse", "HEAD"], text=True).strip()
    if head != sha:
        raise SystemExit(f"{repo} の HEAD ({head}) が固定先 ({sha}) と違う")
    return dest


def generate(output_path):
    sigil = resolve_sigil()
    with tempfile.TemporaryDirectory() as tmp_str:
        tmp = Path(tmp_str)
        sigil_root = tmp / "root"
        sigil_root.mkdir()
        archive = tmp / "legacy.tar"
        run(["git", "-C", str(ROOT), "archive", "--format=tar", "-o", str(archive), LEGACY_COMMIT, "sigil"])
        with tarfile.open(archive) as tar:
            for member in tar.getmembers():
                if member.name == "sigil" or not member.name.startswith("sigil/"):
                    continue
                member.name = member.name[len("sigil/"):]
                tar.extract(member, sigil_root, filter="data")
        for repo, (sha, src_rel, dst_rel) in PINNED_DEPS.items():
            dep_dir = fetch_dep(tmp, repo, sha)
            src = dep_dir / src_rel
            dst = sigil_root / dst_rel
            if src.is_dir():
                shutil.copytree(src, dst)
            else:
                shutil.copy2(src, dst)

        exe = tmp / "atlas-dns-legacy"
        run([str(sigil), "build", "--root", ".", "dns/atlas.sigil", "main", "-o", str(exe)], cwd=sigil_root)

        db_dir = tmp / "db"
        db_dir.mkdir()
        atlas = e2e_smoke.Atlas(str(exe), str(db_dir), e2e_smoke.free_port(), e2e_smoke.free_port())
        op = e2e_smoke.token(e2e_smoke.OP_ID)
        strings = " ".join(f'"{ch * 255}"' for ch in "abcdefghijkl")
        zone = e2e_smoke.SMOKE_ZONE + f"large 900 TXT {strings}\n"
        try:
            atlas.start()
            status, body = e2e_smoke.call(atlas.admin_port, "PUT", "/api/v1/zones/example.org", op, zone)
            if status != 201:
                raise SystemExit(f"ゾーン作成に失敗: HTTP {status} {body}")
            status, body = e2e_smoke.call(atlas.admin_port, "PUT", "/api/v1/zones/example.org/default-ttl", op, '{"ttl":600}')
            if status != 200:
                raise SystemExit(f"既定 TTL 更新に失敗: HTTP {status} {body}")
        finally:
            if atlas.proc is not None:
                atlas.proc.terminate()
                try:
                    atlas.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    atlas.kill()

        output_path.parent.mkdir(parents=True, exist_ok=True)
        with ZipFile(output_path, "w", compression=ZIP_DEFLATED) as zf:
            for name in ("main.db", "wal.log"):
                zf.write(db_dir / name, arcname=name)

    digest = hashlib.sha256(output_path.read_bytes()).hexdigest()
    print(f"generated: {output_path}")
    print(f"commit:    {LEGACY_COMMIT}")
    print(f"sha256:    {digest}")


def main():
    parser = argparse.ArgumentParser(description="旧版 DB フィクスチャー legacy-db.zip を再作成する")
    parser.add_argument("--output", type=Path, default=ROOT / "tests" / "fixtures" / "legacy-db.zip",
                        help="出力先の zip パス（既定: tests/fixtures/legacy-db.zip）")
    args = parser.parse_args()
    generate(args.output)


if __name__ == "__main__":
    main()
