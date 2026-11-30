# sigil-atlas-dns

Sigil 製の DNS 部品（一族の入り口の最前段）。仕様は [sigil の ADR 0073](https://github.com/goodnasubi/sigil/blob/main/docs/decisions/0073-atlas-dns.md)（`docs/decisions/0073-atlas-dns.md`）で、実装は本リポジトリに置く（[ADR 0044](https://github.com/goodnasubi/sigil/blob/main/docs/decisions/0044-p4-scope.md) 決定 4）。製品名は未決定。

## 状態

ADR 0073 決定 7 の実装段のうち、**第 1 段（DNS メッセージの符号化・復号）** を実装している。ゾーンモデル（第 2 段）以降は未着手。

## 構成

| パス | 内容 |
|---|---|
| `sigil/dns/types.sigil` | メッセージ・レコード・EDNS0 の型、失敗の種類（`WireError`） |
| `sigil/dns/name.sigil` | 名前（ワイヤー形式の `Bytes`）の検査と、点区切りからの変換 |
| `sigil/dns/decode.sigil` | 復号 `decode_message`（圧縮の展開、OPT、決定 3 の 9 種と不透明な未知の種別） |
| `sigil/dns/encode.sigil` | 符号化 `encode_message(m, compress)` |
| `sigil/dnstest/` | 試験: 往復（`roundtrip`）・拒否（`reject`）・ファジング（`fuzz`）と、独立実装（dnspython）で作った試験ベクトル（`vectors`、生成は `tools/gen_vectors.py`） |
| `tests/expected/` | ファジングの期待値（ダイジェストと実行結果） |
| `tools/` | ベクトルの生成（`gen_vectors.py`、dnspython が要る）と、ダイジェストの独立な再現（`fuzz_digest.py`、標準ライブラリだけ） |
| `SIGIL_COMMIT` | 使う Sigil 処理系の固定先（完全な 40 桁のコミット SHA） |
| `scripts/check.sh` | 検査を 1 本で行う（ローカルと CI で同じ） |

## 符号化・復号の約束（第 1 段）

- 名前は、圧縮を展開した**ワイヤー形式**の `Bytes`（長さ付きラベルと末尾の 0、全体で 255 バイト以下）で持つ。
- 圧縮ポインタは、同じメッセージ内で**読み取り中の名前より前**にある名前だけを指せる（RFC 1035 §4.1.4）。連鎖は 16 回まで。連鎖の各ポインタは、直前の部分の開始位置より前を指さなければならない。
- 復号はどんな入力でも異常停止せず、失敗は `WireError` で返す。復号の失敗は応答の rcode にすると、すべて形式エラー（1）。
- OPT は追加セクションに 1 つだけ、所有者名はルート。`Message.edns` として別に持つ。
- 符号化の `compress` が真のとき、質問・レコードの所有者名と NS・CNAME・SOA・MX の名前を圧縮する（SRV の目的の名前は圧縮しない。RFC 2782）。ポインタの宛先は先頭から 16,383 バイト以内。
- 決定 3 の 9 種（A・AAAA・NS・CNAME・SOA・MX・TXT・SRV・CAA）以外の種別（`ANY`・`AXFR`・未知の種別を含む）は、RDATA を不透明なバイト列（`RData.Opaque`）として往復する。

## 検査

```bash
# sigil を固定先のコミットでチェックアウトしておく（SIGIL_COMMIT と同じコミット）。
git clone https://github.com/goodnasubi/sigil ../sigil
git -C ../sigil checkout "$(cat SIGIL_COMMIT)"
scripts/check.sh            # SIGIL_SRC=<sigil のチェックアウト> で場所を変えられる
```

`scripts/check.sh` は、`SIGIL_COMMIT` が 40 桁の 16 進数であること・チェックアウトの HEAD が一致することを確かめ、処理系をビルドして、整形・検査・往復試験・拒否試験・ファジングを実行する。評価器とネイティブ出力（Linux x86-64 と `cc` がある場合）の両方で同じ結果になること、ファジングのダイジェストが Python の再実装でも一致することも確かめる。

固定先を更新するときは、`SIGIL_COMMIT` を新しいコミットに替え、`scripts/check.sh` を通す。
