# sigil-atlas-dns

Sigil 製の DNS 部品（一族の入り口の最前段）。仕様は [sigil の ADR 0073](https://github.com/goodnasubi/sigil/blob/main/docs/decisions/0073-atlas-dns.md)（`docs/decisions/0073-atlas-dns.md`）で、実装は本リポジトリに置く（[ADR 0044](https://github.com/goodnasubi/sigil/blob/main/docs/decisions/0044-p4-scope.md) 決定 4）。製品名は未決定。

## 状態

ADR 0073 決定 7 の実装段のうち、**第 1 段（DNS メッセージの符号化・復号）** と **第 2 段（ゾーンモデルと権威応答）** を実装している。UDP・TCP のサーバー（第 3 段）以降は未着手。

## 構成

| パス | 内容 |
|---|---|
| `sigil/dns/types.sigil` | メッセージ・レコード・EDNS0 の型、失敗の種類（`WireError`） |
| `sigil/dns/name.sigil` | 名前（ワイヤー形式の `Bytes`）の検査と、点区切りからの変換 |
| `sigil/dns/decode.sigil` | 復号 `decode_message`（圧縮の展開、OPT、決定 3 の 9 種と不透明な未知の種別） |
| `sigil/dns/encode.sigil` | 符号化 `encode_message(m, compress)` |
| `sigil/dns/zone.sigil` | ゾーンモデル（`Zone`・`Store`・`ZoneKind`）、レコードの検査と上限、`ZoneError` |
| `sigil/dns/zonefile.sigil` | ゾーンファイルの取り込み `import_zone`・書き出し `export_zone`（RFC 1035 のマスターファイルの部分集合） |
| `sigil/dns/respond.sigil` | 権威応答 `respond(store, query)` |
| `sigil/dnstest/` | 試験: 第 1 段の往復（`roundtrip`）・拒否（`reject`）・ファジング（`fuzz`）と、独立実装（dnspython）で作った試験ベクトル（`vectors`、生成は `tools/gen_vectors.py`）。第 2 段の権威応答の表（`authority`）・ゾーンモデルとゾーンファイルと上限（`zonetest`）・ゾーンファイルの変異試験（`zonefuzz`）・試験用のゾーン（`zonedata`） |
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

## ゾーンと権威応答の約束（第 2 段）

- **ゾーン**: 名前ごとの節を、名前のハッシュで 1,024 個の桶に分けて持つ。名前は小文字にして持ち（比較は大文字小文字を区別しない）、レコードを持たない祖先（空の非終端）も節として持つ。クラスは IN だけ。
- **種別**: 公開ゾーン（既定の TTL 300 秒）と内部ゾーン（30 秒）。内部ゾーンの起点は予約済みの `.internal` の下（その最上位ラベル自身を含む）、公開ゾーンは `.internal` の下に置けない（同じ名前を両方に持たない。決定 4）。
- **上限**: ゾーン 64（1 ストア）・レコード 10,000（1 ゾーン）・名前 253 バイト（ワイヤー形式で 255）・ラベル 63 バイト・TXT の 1 文字列 255 バイト・取り込み 4 MiB・既定の TTL 5〜86,400 秒。レコードの TTL は 0〜2,147,483,647 秒。名前（空の非終端を含む）は 1 ゾーンで 65,536 まで。いずれも「ちょうど上限は受理、上限＋1 は拒否」。
- **整合性**: CNAME は同じ名前の他のレコードと共存できない（大文字小文字を区別しない）。SOA は起点に 1 つだけ。委任の名前（起点以外の NS）には NS 以外を置けない。ストアに入れるゾーンは、起点に SOA と NS がなければならない。同じ名前・同じ種別（RRset）の TTL は揃っていなければならない（RFC 2181 §5.2。食い違いは拒否）。完全に同じレコード（RDATA 内の名前は大文字小文字を区別せずに比べる）は 1 つにまとめる。符号化した RDATA は 65,535 バイトまで。決定 3 の 9 種以外の種別は拒否する。
- **応答**: 権威のみ。`AA`、`NXDOMAIN` と `NODATA`（空の非終端は NODATA。SOA を権威セクションに付け、TTL は SOA の TTL と最小値の小さい方）、CNAME の連鎖（8 本まで。9 本目に及ぶ場合は SERVFAIL。ゾーンの外を指す CNAME は CNAME だけを返す）、ワイルドカード（RFC 4592。既存の名前・空の非終端には展開せず、最も近い祖先の下のワイルドカードだけが合う）、委任（AA なしの参照応答。委任の下にある委任先の A・AAAA を glue として追加セクションに付ける）。ゾーンの外は REFUSED、AXFR・IXFR は REFUSED、ANY は NOTIMP（ゾーンを引く前に答える）。OPCODE が QUERY 以外・MAILA・MAILB も NOTIMP。質問が 1 つでない・QR 付き・種別 OPT は FORMERR。クラスが IN 以外は REFUSED。問い合わせに EDNS があれば応答に OPT（UDP 1232）を付け、版が 0 以外なら BADVERS。
- **ゾーンファイル**: `$ORIGIN`・`$TTL`・`@`・相対名・所有者の省略・括弧・コメント・引用符つき文字列とエスケープ（`\DDD`・`\X`）。クラスは IN だけ。`$INCLUDE` などは拒否する。書き出しは、取り込める書き方で名前をすべて絶対名にし、TTL とクラスを毎行書く。有効な UTF-8 の文字列はそのまま、そうでないバイトは `\DDD` で書く。書き出しが 4 MiB（取り込みの上限）を超えるときは `TooLarge` で断り、取り込めないファイルは作らない。
- **変異試験**: 乱数の種 2851 で、試験用のゾーンファイルに変異を当てた入力を作り、取り込みにかける（128 件のダイジェストと 2,000 件の実行を `tests/expected/` に記録）。

## 検査

```bash
# sigil を固定先のコミットでチェックアウトしておく（SIGIL_COMMIT と同じコミット）。
git clone https://github.com/goodnasubi/sigil ../sigil
git -C ../sigil checkout "$(cat SIGIL_COMMIT)"
scripts/check.sh            # SIGIL_SRC=<sigil のチェックアウト> で場所を変えられる
```

`scripts/check.sh` は、`SIGIL_COMMIT` が 40 桁の 16 進数であること・チェックアウトの HEAD が一致することを確かめ、処理系をビルドして、整形・検査・往復試験・拒否試験・ファジングを実行する。評価器とネイティブ出力（Linux x86-64 と `cc` がある場合）の両方で同じ結果になること、ファジングのダイジェストが Python の再実装でも一致することも確かめる。

固定先を更新するときは、`SIGIL_COMMIT` を新しいコミットに替え、`scripts/check.sh` を通す。
