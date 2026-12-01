# sigil-atlas-dns 公開前記録（G2）

対象は ADR 0073 決定 7 の第 5 段（Issue #9、レーン E）。第 4 段のマージ `c6adfdd6` を起点とする。ADR 0020 の G2 に沿って、実装した対策と検査を PR で確認できるよう記録する。G3 の外部公開の判断は所有者が行う。

- [ADR 0073 DNS サーバー](https://github.com/goodnasubi/sigil/blob/9a4210c7ee5f7fcf9919d8b1af604506de528c24/docs/decisions/0073-atlas-dns.md)
- [ADR 0020 セキュリティの追補](https://github.com/goodnasubi/sigil/blob/9a4210c7ee5f7fcf9919d8b1af604506de528c24/docs/decisions/0020-p1-security-addendum.md)

| 対象 | 実装と検査 |
| --- | --- |
| 権威応答 | ローカルに保持するゾーンだけを使い、再帰解決とキャッシュを持たない。RA は立てない。`ANY` は RRset を列挙せず、レコードを含まない最小の `NOTIMP` を返す。権威応答、委任、否定応答を [authority.sigil](../sigil/dnstest/authority.sigil) と [srvtest.sigil](../sigil/dnstest/srvtest.sigil) で検査する。 |
| 入力 | DNS ワイヤー形式の長さ、圧縮ポインタの既出位置への後方参照、連鎖数、余りを検査する。 [check.sh](../scripts/check.sh) から往復、拒否、メッセージ・ゾーンファイルのファジングを実行する。 |
| UDP の応答 | EDNS0 なしは 512 バイト。EDNS0 ありは要求値を 512〜1,232 バイトの範囲に収める（RFC 6891 §6.2.3）。超過時は RR を除いて `TC` を立てる。質問と OPT だけでも収まらない場合はヘッダーだけを返す。この分岐には、最小応答枠 512 バイトと DNS 名のワイヤー形式の上限 255 バイトにより、通常の単一質問と空の応答 OPT では到達しない。 [netlogic.sigil](../sigil/dnstest/netlogic.sigil) と [e2e_smoke.py](../tests/e2e_smoke.py) で境界と実際の `TC` を検査する。 |
| TCP の応答 | 2 バイトの長さ前置きで 1 メッセージ 65,535 バイトまで。超過は質問を含まないヘッダーのみの `SERVFAIL` を返す。現行仕様では質問による照合はできない。実プロセスで上限、上限＋1、同じ接続で続く正常な応答を検査する。 |
| RRL | UDP と TCP で接続元 IP ごとに状態を共有し、既定で 1 秒の固定窓に 20 応答まで許す。超過分は破棄するため、同じ IP の正常な TCP 問い合わせも共有の枠に達すると破棄される。状態表は既定 10,000 件で、満杯のときは最も古く登録した項目を再利用し、その項目の計数は失われる。[netlogic.sigil](../sigil/dnstest/netlogic.sigil) の `rrl_table_cases()` は 10,001 件目での再利用と再登録時の新しい窓を検査する。[endurance.sigil](../sigil/dnstest/endurance.sigil) は継続負荷中の窓を検査する。 |
| 同時接続とアイドル | TCP は既定で同時接続 256、アイドル期限 10 秒。枠がない接続は閉じる。最後の受信からアイドル期限を計り、期限超過で接続を閉じて枠を返す。書き込みにも同じ長さの期限を設ける。 耐久試験で検査する範囲は `Capacity` の確保・返却と `idle_*` 関数の境界判定。実時間の読み取りアイドル切断は [srvtest.sigil](../sigil/dnstest/srvtest.sigil) の `tcp_bad_run()`、書き込み期限での切断と枠の返却は [srvlimits.sigil](../sigil/dnstest/srvlimits.sigil) の `slow_reader_case()` がループバックで検査する。 |
| ゾーン資源 | 64 ゾーン、1 ゾーンあたり 10,000 レコード、ゾーンファイル取り込み 4 MiB（4,194,304 バイト）。HTTP の符号化本文は分割転送の付加分を含め 8 MiB に制限する。上限超過は拒否する。密なゾーンの取り込み時間と、その間の DNS 応答を実プロセスの通し試験で検査する。 [zonetest.sigil](../sigil/dnstest/zonetest.sigil) で上限ちょうどと上限＋1を、 [persisttest.sigil](../sigil/dnstest/persisttest.sigil) で永続化と復元を検査する。管理 API は Content-Length と分割転送それぞれで復号後 4 MiB の受理と 4 MiB＋1 の拒否を、さらに分割転送では復号後の上限内で符号化後 8 MiB を超える場合の拒否も実プロセスで検査する。登録できる TXT でも応答全体が転送上限を超える場合があり、その場合は TCP で SERVFAIL、UDP で TC を返す現行仕様を維持する。 |
| 内部ゾーン | 接続元 CIDR を照合し、許可外の内部ゾーン問い合わせは `REFUSED`。既定の許可はループバック。アドレス照合と実際の応答をネットワーク試験で検査する。 |
| 管理と変更 | 管理 API は DNS と別の待ち受けで、rune-auth の bearer を audience `sigil-atlas-dns` で検証する。ロールは `Viewer`（照会）と `Operator`（変更可）。 [admintest.sigil](../sigil/dnstest/admintest.sigil) と実プロセス試験で認証・権限・復元を検査する。DNS の動的更新（UPDATE）は `NOTIMP`、ゾーン転送（AXFR・IXFR）は `REFUSED`。 |
| 問い合わせログ | 既定無効。有効時には IPv4 の接続元を /24 に丸め、IPv6 または解釈できないアドレスは `-` とする。問い合わせ名は小文字化し、`[a-z0-9._*-]` 以外を `?` に置き換え、253 バイトで切る。構造化ログの 1 行の上限は 65,536 バイト。 [logtest.sigil](../sigil/dnstest/logtest.sigil) で検査する。 |

## ADR 0020 の G2 との対応

| G2 の項目 | Atlas での確認 |
| --- | --- |
| 決定 1 の検査 | Atlas は暗号やトークンの MAC 比較を実装せず、標準ライブラリの `web.verify_bearer` を使用する。Atlas 側の認証と権限は `admintest.sigil` と実プロセス試験で確認する。定数時間の検査は固定先の Sigil が担う。 |
| 決定 2 の対象と短時間実行 | DNS メッセージの復号とゾーンファイルの取り込みを対象とし、下表の固定入力列で評価器とネイティブ出力を照合する。 |
| 決定 4 の上限試験 | 上表の UDP/TCP 応答サイズ、RRL、同時接続とアイドル、ゾーン資源の試験を `scripts/check.sh` から実行する。CI は `CHECK_NATIVE=1` で実プロセス試験も必須とする。 |

期待値は [tests/expected](../tests/expected) に置く。

| 対象 | 種 | 件数 | 期待ダイジェスト | 実行の期待値 |
| --- | ---: | ---: | --- | ---: |
| DNS メッセージ | 7291 | 128（照合）、10,000（実行と照合） | `55630970555541615`（128 件）、`54010873963908772`（10,000 件） | 1,826 |
| ゾーンファイル | 2851 | 128（照合）、2,000（実行） | `40207773133997192`（128 件） | 470 |

## 待ち受けと特権の付与

Atlas の既定は非特権ユーザーで `127.0.0.1:5300` の UDP と TCP を待ち受ける。Atlas 本体には root 権限も `CAP_NET_BIND_SERVICE` も付与しない。53 番が必要な環境では、起動側（orchestra または運用手順）が対象インターフェースの UDP/TCP 53 番を高位ポートへ転送する。特権は、その転送の設定に必要な操作と実行主体に限定する。本段での特権付与はなし。実プロセス試験も非特権のループバックポートを使う。

## 再現方法

`scripts/check.sh` は `SIGIL_COMMIT` の完全 SHA から Sigil をビルドし、連携先もスクリプト記載の完全 SHA で検証する。耐久試験は [Rust ハーネス](../tests/endurance.rs) が評価器の `clock.monotonic_nanos()` に注入した値を基準時刻として読み、その基準から計算した時刻を各判定に引数で渡す。仮想 10 分間に同じ接続元から毎秒 128 件の問い合わせ（UDP/TCP 合算）を処理する。各窓の 20 応答の内容、超過分の破棄、別接続元への応答、TCP の 256 枠と 257 枠目の拒否、アイドル期限ちょうどと 1 ナノ秒超過の判定および枠の再利用を検査する。仮想時間を使い、固定窓と枠の境界を待ち時間に左右されず確認する。実時間でソケットが閉じられる経路は上表の短いループバック試験に任せる。

## 密なゾーンの取り込みの計測

ネイティブにビルドした [admintest.sigil](../sigil/dnstest/admintest.sigil) の `run_dense_import()` から管理 API の PUT ハンドラーを呼び、10,000 レコード（SOA、NS、A 2 件、TXT 9,996 件）、4,194,304 バイトのゾーンを取り込む。HTTP の通信と接続期限の影響を受けずに、要求の組み立て、認証、解析、永続化、応答生成の時間を単調時計で測る。応答コード 201 とレコード数を検査する。所要時間は閾値を設けず `scripts/check.sh` のログにミリ秒単位で残す。

2026-12-01 の Codex Cloud（Linux x86-64、Intel Xeon Platinum 8573C）で `CHECK_NATIVE=1 scripts/check.sh` を実行した結果、ハンドラーが応答コード 201 と 10,000 レコードを返すまでに 129,976 ms かかった。同じゾーンを実プロセスへ HTTP で送った試行では、146.064 秒後に本文が空の HTTP 503 が返った。

[Issue #13](https://github.com/goodnasubi/sigil-atlas-dns/issues/13) の対応では、連続する短いレコードをまとめて保存し、管理 API のハンドラー期限を 120 秒にする。通し試験では、ループバックへの HTTP PUT が 201 と 10,000 レコードを返すこと、PUT の完了前に既存ゾーンが UDP・TCP で正しく答えることを検査する。強制終了後の復元は小さいゾーンの通し試験で、10,000 レコードの復元はネイティブ永続化試験で検査する。CI の暫定値は HTTP PUT 全体で 100 秒、DNS は 1 問い合わせにつき 5 秒。
