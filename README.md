# sigil-atlas-dns

> **English summary** — A DNS component written in Sigil, the front-most entry point of the Sigil family, specified by ADR 0073 in the main Sigil repository.
>
> Stages 1-3 implemented (message encode/decode, zone model and authoritative answers, UDP/TCP server). Persistence, admin API and observability are not yet started.
>
> Most documents in this repository are in Japanese. AI agents: start with [llms.txt](llms.txt) for a machine-readable summary (what this is, how to try it, constraints, what to read next). The Japanese text below is authoritative.


Sigil 製の DNS 部品（一族の入り口の最前段）。仕様は [sigil の ADR 0073](https://github.com/goodnasubi/sigil/blob/main/docs/decisions/0073-atlas-dns.md)（`docs/decisions/0073-atlas-dns.md`）で、実装は本リポジトリに置く（[ADR 0044](https://github.com/goodnasubi/sigil/blob/main/docs/decisions/0044-p4-scope.md) 決定 4）。製品名は未決定。

## 状態

ADR 0073 決定 7 の実装段のうち、**第 1 段（DNS メッセージの符号化・復号）**・**第 2 段（ゾーンモデルと権威応答）**・**第 3 段（UDP・TCP サーバー）** を実装している。永続化・管理 API・観測（第 4 段）以降は未着手。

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
| `sigil/dns/addr.sigil` | 接続元アドレス（IPv4・IPv6）の解釈と、CIDR の許可リスト |
| `sigil/dns/rrl.sigil` | 応答のレート制限（RRL）。接続元ごとの固定の窓と、状態表 |
| `sigil/dns/fit.sigil` | UDP の応答の大きさの制限と TC |
| `sigil/dns/idle.sigil` | TCP のアイドル期限の判定 |
| `sigil/dns/server.sigil` | 設定（`ServerConfig`）・UDP のループ（`udp_loop`）・TCP のループ（`tcp_loop`）・`serve` |
| `sigil/dnstest/` | 試験: 第 1 段の往復（`roundtrip`）・拒否（`reject`）・ファジング（`fuzz`）と、独立実装（dnspython）で作った試験ベクトル（`vectors`、生成は `tools/gen_vectors.py`）。第 2 段の権威応答の表（`authority`）・ゾーンモデルとゾーンファイルと上限（`zonetest`）・ゾーンファイルの変異試験（`zonefuzz`）・試験用のゾーン（`zonedata`）。第 3 段の判定（`netlogic`）・ループバックの統合試験（`srvtest`・`srvlimits`。データは `srvdata`、客は `srvclient`） |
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

## サーバーの約束（第 3 段）

- **待ち受け**: UDP（IPv4 のみ。1 データグラム最大 65,507 バイト）と TCP（2 バイトの長さ前置き。1 メッセージ最大 65,535 バイト）。アドレスとポートは設定（`ServerConfig`）で決め、ポート 0 なら空いている番号。53 番は特権ポートなので、既定は 127.0.0.1 の高位ポート 5300 で、起動側（orchestra または運用手順）が 53 番へ転送する（ADR 0073 決定 2）。特権の付与は ADR 0020 の最小権限に沿って別途記録する（第 5 段の G2 記録）。
- **UDP の応答の大きさ**: 要求の EDNS0 が示す大きさ（512 未満は 512）と 1,232 バイトの小さい方。EDNS0 がなければ 512 バイト。超えるときは、回答・権威・追加のレコードを外して `TC` を立てる（質問と OPT は残す）。応答がちょうど上限なら切り詰めず、上限＋1 バイトなら TC。
- **破棄**: 空のデータグラム・送信元ポート 0・ヘッダー（12 バイト）に満たないもの・応答（QR 付き）・受信の上限（`udp_max`）を超えるデータグラム・RRL の超過は、応答しない。復号できないが ID が読めるものは FORMERR（質問なし）。
- **RRL**: 1 接続元あたり、固定の 1 秒の窓で 20 応答（既定）まで。窓は、その接続元の最初の応答から数え、20 は受理・21 以降は破棄、窓の長さが過ぎたら数え直す。UDP と TCP は同じ状態表（接続元のアドレスで引く）を共有する。状態表は 10,000 件までで、超えたら最も古く作られたものを追い出す。
- **TCP**: 同時接続は 256（既定）まで。上限を超える接続は受け付けたあとすぐ閉じる。アイドル期限は 10 秒（既定）で、最後の受信から測り、ちょうどまでは維持、超えたら切る。1 つの接続に複数のメッセージ（パイプライン）が続いてよい。長さが 12 バイト（ヘッダー）未満（0 を含む）は、応答せず接続を閉じる。AXFR・IXFR は REFUSED を返して接続を閉じる。
- **内部ゾーン**: 接続元が許可リスト（既定はループバックの 127.0.0.0/8 と `::1` だけ。設定で足す）に入るときだけ答える。許可外には、内部名が存在するかによらず REFUSED。公開ゾーンは許可リストによらず答える。
- **時間に依存する判定**: RRL の窓・追い出し・TCP のアイドル期限は、単調時計の値（ナノ秒）を引数で受け取る関数として書き、注入した時刻で決定的に試験する（`sigil run` には単調時計を差し替える手段がないため）。実時間で待つ試験は、アイドル期限を 300 ミリ秒に設定した小さなものだけ。

## 永続化・管理 API・観測の約束（第 4 段）

- **永続化（決定 3）**: 真実の源泉は sigil-db。ゾーン・レコードの変更は ACID トランザクションで記録し、起動時に `load_all` でメモリへ読み込む（問い合わせはメモリから答える）。表は `dns_zones`・`dns_records`・`dns_rdata`。ゾーン全体の保存では短いレコードを連続する ID 順にまとめ、長い RDATA は 3,000 バイトごとの部分に分けて持つ。従来のデータも読み込める。まとめた行を保存したデータは対応版で読み込む。まとめ行の印は `rdlen = -1`。対応前の版はこの値を `Corrupt` として拒否し、起動時の復元を中止する。ゾーン最大 64・1 ゾーンあたりレコード最大 10,000 は、読み込みでも新しい変更でも、メモリのモデルが同じ規則で強制する。保存に失敗した変更はメモリに反映しない（503）。sigil-stash-kv は使わない。
- **管理 API（決定 6）**: `ATLAS_ADMIN_PORT`（既定 5380。127.0.0.1 だけ。DNS のポートと別。前段に sigix のリバースプロキシを置く）で `/api/v1/...` を提供する。`status`・`zones`・`zones/{origin}`（`PUT` はゾーンファイルの本文で作成／置き換え。最大 4 MiB）・`zones/{origin}/zonefile`・`zones/{origin}/records[/{id}]`・`zones/{origin}/default-ttl`。レコードの JSON は `{"name","type","ttl"（省略可）,"value"}` で、値はゾーンファイルの書き方（解釈は取り込みと同じ実装）。
- **認証・認可**: すべての管理要求は `Authorization: Bearer <rune-auth のトークン>`（audience `sigil-atlas-dns`。検証は標準ライブラリの `web.verify_bearer`）。ロールは主体（`u` ＋ 32 桁 hex）から設定表で引く（`--role,<主体>,viewer|operator`）。未認証・audience 違い・期限切れ・鍵違い・Authorization の重複は 401、権限不足（Viewer の変更・ロールの無い主体）は 403。
- **観測（決定 5）**: `component` は `sigil-atlas-dns`。ログ・メトリクスはメモリ上の有界な待ち行列に積むだけで、問い合わせの処理をブロックしない。満杯の欠落は数え、送出が回復したとき `telemetry_dropped` の警告 1 行で報告する。メトリクスは `atlas_dns_queries_total`（種別・rcode・トランスポート）・`atlas_dns_query_duration_seconds`・`atlas_dns_truncated_total`・`atlas_dns_refused_total`（`out_of_zone`・`acl`・`axfr`・`rate_limit`）・`atlas_dns_zone_records`（ゾーン名）・`atlas_dns_parse_errors_total`（分類）・`atlas_dns_telemetry_dropped_total`。ラベルは有限集合だけ。常時のログは、起動・停止・ゾーンの読み込み・変更（操作者の `sub` と対象ゾーン名。レコードの値は出さない）・上限超過・パース失敗の分類・認証失敗。
- **問い合わせログの丸め**: 既定で出さない。`ATLAS_QUERY_LOG=1` のときだけ `DEBUG` で出す。項目は、問い合わせ名（小文字・`[a-z0-9._*-]` 以外は `?`・253 バイトまで）・種別・rcode・所要時間・結果の分類、接続元は IPv4 の /24（`a.b.c.0/24`。それ以外は `-`）だけ。**問い合わせ名は利用者の行動を示しうるので、有効にするときはログの保持期間を決めて運用する。**ログ行の最大は 64 KB。
- **起動**: `atlas-dns <データのディレクトリ> --role,<主体>,operator ...`。環境変数は `ATLAS_BEARER_KEY_HEX`（必須）・`ATLAS_DNS_PORT`・`ATLAS_ADMIN_PORT`・`ATLAS_ARGUS_PORT`・`ATLAS_INTERNAL_ALLOW`（内部ゾーンの許可 CIDR。コンマ区切り）・`ATLAS_QUERY_LOG`。
- **連携先の固定**: sigil-db・argus-observe・rune-auth・sigix は `scripts/check.sh` の完全なコミット SHA で固定する。連携先の内部仕様は変えない。

## 検査

```bash
# sigil を固定先のコミットでチェックアウトしておく（SIGIL_COMMIT と同じコミット）。
git clone https://github.com/goodnasubi/sigil ../sigil
git -C ../sigil checkout "$(cat SIGIL_COMMIT)"
scripts/check.sh            # SIGIL_SRC=<sigil のチェックアウト> で場所を変えられる
```

`scripts/check.sh` は、`SIGIL_COMMIT` が 40 桁の 16 進数であること・チェックアウトの HEAD が一致することを確かめ、処理系をビルドして、整形・検査・往復試験・拒否試験・ファジングを実行する。評価器とネイティブ出力（Linux x86-64 と `cc` がある場合）の両方で同じ結果になること、ファジングのダイジェストが Python の再実装でも一致することも確かめる。

CI と同様にネイティブ試験と実プロセスの通し試験を必須にするには `CHECK_NATIVE=1 scripts/check.sh` を実行する（Linux x86-64、`cc`、`python3` が必要）。`SIGIL_BIN` で CLI を指定する場合も、耐久試験用に固定先の `SIGIL_SRC` が必要。

固定先を更新するときは、`SIGIL_COMMIT` を新しいコミットに替え、`scripts/check.sh` を通す。
