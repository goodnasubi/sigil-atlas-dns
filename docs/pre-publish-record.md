# sigil-atlas-dns 公開前記録（G2）

対象は ADR 0073 決定 7 の第 5 段（Issue #9、レーン E）。第 4 段のマージ `c6adfdd6` を起点とする。ADR 0020 の G2 に沿って、実装した対策と検査を PR で確認できるよう記録する。G3 の外部公開の判断は所有者が行う。

- [ADR 0073 DNS サーバー](https://github.com/goodnasubi/sigil/blob/9a4210c7ee5f7fcf9919d8b1af604506de528c24/docs/decisions/0073-atlas-dns.md)
- [ADR 0020 セキュリティの追補](https://github.com/goodnasubi/sigil/blob/9a4210c7ee5f7fcf9919d8b1af604506de528c24/docs/decisions/0020-p1-security-addendum.md)

| 対象 | 実装と検査 |
| --- | --- |
| 権威応答 | ローカルに保持するゾーンだけを使い、再帰解決とキャッシュを持たない。RA は立てない。`ANY` は RRset を列挙せず、レコードを含まない最小の `NOTIMP` を返す。権威応答、委任、否定応答を [authority.sigil](../sigil/dnstest/authority.sigil) と [srvtest.sigil](../sigil/dnstest/srvtest.sigil) で検査する。 |
| 入力 | DNS ワイヤー形式の長さ、圧縮ポインタの既出位置への後方参照、連鎖数、余りを検査する。 [check.sh](../scripts/check.sh) から往復、拒否、メッセージ・ゾーンファイルのファジングを実行する。 |
| UDP の応答 | EDNS0 なしは 512 バイト。EDNS0 ありは要求値を 512〜1,232 バイトの範囲に収める（RFC 6891 §6.2.3）。超過時は RR を除いて `TC` を立てる。質問と OPT も収まらない場合はヘッダーだけを返す。 [netlogic.sigil](../sigil/dnstest/netlogic.sigil) と [e2e_smoke.py](../tests/e2e_smoke.py) で境界と実際の `TC` を検査する。 |
| TCP の応答 | 2 バイトの長さ前置きで 1 メッセージ 65,535 バイトまで。超過は `SERVFAIL`。実プロセスで上限、上限＋1、同じ接続で続く正常な応答を検査する。 |
| RRL | UDP と TCP で接続元 IP ごとに状態を共有し、既定で 1 秒の固定窓に 20 応答まで許す。超過分は破棄する。状態表は既定 10,000 件で、満杯のときは最も古く登録した項目を再利用する。 [netlogic.sigil](../sigil/dnstest/netlogic.sigil) と [endurance.sigil](../sigil/dnstest/endurance.sigil) で検査する。 |
| 同時接続とアイドル | TCP は既定で同時接続 256、アイドル期限 10 秒。枠がない接続は閉じる。最後の受信からアイドル期限を計り、期限超過で接続を閉じて枠を返す。書き込みにも同じ長さの期限を設ける。 [srvlimits.sigil](../sigil/dnstest/srvlimits.sigil) のループバック試験と耐久試験で検査する。 |
| ゾーン資源 | 64 ゾーン、1 ゾーンあたり 10,000 レコード、ゾーンファイル取り込み 4 MiB（4,194,304 バイト）。HTTP の符号化本文は分割転送の付加分を含め 8 MiB に制限する。上限超過は拒否する。 [zonetest.sigil](../sigil/dnstest/zonetest.sigil) で上限ちょうどと上限＋1を、 [persisttest.sigil](../sigil/dnstest/persisttest.sigil) で永続化と復元を検査する。管理 API への 4 MiB の有効なゾーンの取り込みと 4 MiB＋1 の拒否も実プロセスで確認する。 |
| 内部ゾーン | 接続元 CIDR を照合し、許可外の内部ゾーン問い合わせは `REFUSED`。既定の許可はループバック。アドレス照合と実際の応答をネットワーク試験で検査する。 |
| 管理と変更 | 管理 API は DNS と別の待ち受けで、rune-auth の bearer を audience `sigil-atlas-dns` で検証する。ロールは `Viewer`（照会）と `Operator`（変更可）。 [admintest.sigil](../sigil/dnstest/admintest.sigil) と実プロセス試験で認証・権限・復元を検査する。DNS の動的更新（UPDATE）は `NOTIMP`、ゾーン転送（AXFR・IXFR）は `REFUSED`。 |
| 問い合わせログ | 既定無効。有効時には IPv4 の接続元を /24 に丸め、IPv6 または解釈できないアドレスは `-` とする。問い合わせ名は小文字化し、`[a-z0-9._*-]` 以外を `?` に置き換え、253 バイトで切る。構造化ログの 1 行の上限は 65,536 バイト。 [logtest.sigil](../sigil/dnstest/logtest.sigil) で検査する。 |

## 待ち受けと特権の付与

Atlas の既定は非特権ユーザーで `127.0.0.1:5300` の UDP と TCP を待ち受ける。Atlas 本体には root 権限も `CAP_NET_BIND_SERVICE` も付与しない。53 番が必要な環境では、起動側（orchestra または運用手順）が対象インターフェースの UDP/TCP 53 番を高位ポートへ転送する。特権は、その転送の設定に必要な操作と実行主体に限定する。本段での特権付与はなし。実プロセス試験も非特権のループバックポートを使う。

## 再現方法

`scripts/check.sh` は `SIGIL_COMMIT` の完全 SHA から Sigil をビルドし、連携先もスクリプト記載の完全 SHA で検証する。耐久試験は [Rust ハーネス](../tests/endurance.rs) が評価器の `clock.monotonic_nanos()` に基準時刻を注入し、仮想 10 分間に同じ接続元から毎秒 128 件の問い合わせ（UDP/TCP 合算）を処理する。各窓の 20 応答の内容、超過分の破棄、別接続元への応答、TCP の 256 枠と 257 枠目の拒否、アイドル期限ちょうどと 1 ナノ秒超過の判定および枠の再利用を検査する。耐久試験で実時間による長時間運転は行わない。
