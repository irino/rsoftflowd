# rsoftflowd 統合設計書・実装仕様・課題一覧

English: [DESIGN.en.md](DESIGN.en.md)

作成・統合日: 2026-12-27（基準コミット: `8f301be`）

本書は、以下の 3 文書を **単一ドキュメントに完全統合** し、実装者（LLM エージェントを含む）が迷わず設計・実装・検証できる粒度まで詳細化した設計書兼課題表です。

- 旧 `doc/deprecated/GOFLOWD-INTEGRATION.ja.md`（RFC 6728 / goflowd 統合の課題表）
- 旧 `doc/deprecated/GOFLOWD-CACHE-LAYOUT-DESIGN.ja.md`（段階 4: Cache Layout と FlowKey の自由選択）
- 旧 `doc/deprecated/rfc-compliant.ja.md`（RFC 7011 要件と実装の対比・受信側照合）

---

## 1. プロジェクト目標・到達点・基本方針

### 1.1 目標

`rsoftflowd` の目標は、**RFC 6728（IPFIX/PSAMP Configuration Data Model）を実装すること**です。

- `yang/ietf-ipfix-psamp.yang`（RFC 6728）に、`yang/rsoftflowd.yang`（独自拡張と `deviation`）を組み合わせる。
- 別プロジェクト `pyang-rust`（`https://github.com/irino/pyang-rust`）を用い、`scripts/gen_config.sh` 経由で `src/config/generated.rs` を生成する。
- 出力プロトコル（IPFIX / NetFlow v9 / v5 / v1 / PSAMP）と Information Element (IE) は RFC および IANA レジストリ（`https://www.iana.org/assignments/ipfix/ipfix.xml`、最終更新 **2026-12-01**）を基準とする。
- `goflowd`（`0b3b256`）は機能の参考とし、動作の基準は RFC とする。

### 1.2 基準日（2026-12-27 / `8f301be`）時点の到達点

1. **Cache Layout（段階 4）**: 4a〜**4h**（`--config` なし経路の preset Cache Layout への切り替え、`9a82572`）まで完了。
2. **RFC 7011 準拠**: 送信側必須修正、Template 管理、受信側 `collector` の基本要件、および **`-R` の Template 解釈・セッション/domain 区別・破棄と記録・連番の飛び記録・パディング受付**（`65721ee`, `b5d7816`, `8f301be`）まで完了。ただし `-R` の「理解できない IE を記録する（MUST）」は × のまま残っている。
3. **後回しとする項目（トランスポート拡張）**: SCTP 再接続（10.2.4）、PMTU 調査（10.3.3）、TLS/DTLS（11.1）、PR-SCTP（10.1）、および将来構想の IPFIX over QUIC（`draft-llg-opsawg-ipfix-over-quic`）。

### 1.3 決定事項一覧

| 項目 | 決定内容 |
| --- | --- |
| 設定モデル（YANG ファースト） | 設定データ構造・拡張・非対応除外はまず `yang/rsoftflowd.yang` に書き、`pyang-rust` で `src/config/generated.rs` を生成する |
| `--config` なしの既定値 | `src/cache/layout/preset.rs` のハードコードを段階的に廃止し、`yang/rsoftflowd.yang` の `default` 値＋`pyang-rust` 生成コードから構成する |
| ディレクトリ構成 | RFC 6728 の UML に従ってモジュールを分離する。`src/cache/layout/` に同居する `export.rs` 等は外へ分離する |
| 従来経路の扱い（段階 4i 改） | 削除せず、`src/compat/` ディレクトリへ移動し **`--features softflowd_compat`** でコンパイル・実行できるように残す |
| `ntopng` | 完全独自拡張のため、`yang/rsoftflowd.yang` に `leaf extendedVersion`（`type string`, `default "ntopng"`）を追加する。`ipfixVersion == 0` かつ `extendedVersion == "ntopng"` で ntopng を export する（詳細は 6.4 節） |
| PSAMP | IPFIX の一部として、選択できる IE と Cache（`immediateCache` 等）の組み合わせで実現する |
| CLI と設定の重複（A6） | 警告を出して設定ファイルを優先する。設定にない項目は CLI に従う |
| goflowd 互換オプション | long option で追加し、softflowd の短いオプション互換を維持する（`-c` は control-socket のまま） |
| 未対応設定の扱い | 黙って無視せず、`deviation`（`deviate not-supported`）で生成型から除くか、起動時にエラーにする |
| `maxFlows`（E5） | `timeoutCache` / `naturalCache` は softflowd 互換の能動的期限切れ（`flowEndReason = 5`）。`permanentCache` 満杯時は新フローを破棄し、ログ（満杯時点で出力）と統計に残す |
| IE 定義表（F1） | `scripts/gen_ie_table.py` で IANA XML から事前生成し、`src/ie/table.rs` をコミットする（ビルド時生成はしない） |
| Reduced-size encoding（F3） | `isFlowKey` のフィールドには使わない。キーでない整数および float64→4B では許可する |
| カウンタのオーバーフロー防止 | 内部は `uint64` で保持する。出力フィールド長の上限に対する水準値（YANG `counterWatermark`、既定 99%）を超えたら Cache から Expire する（5.5 節、WP1b2） |
| キー以外のパケット由来 IE | 時刻とカウンタ以外は、最初のパケットの値を出力する（`Bi` では方向ごとの最初のパケット） |
| キーの値がないパケット | 設定の Layout では測らず、統計 `Packets not matching the cacheLayout` に数える（Preset のみ互換のため 0 埋め） |
| Biflow の向き | `cacheLayout/direction`（既定 `bidirectional`）で決める。キャッシュ内は値の大小で正規化して 1 回検索し、`initiator`（最初のパケット側）を保持してエクスポート時に順方向を決める（Preset は従来どおり側 0） |
| goflowd 出力互換 | バイト単位の一致は求めない（機能が移植できていればよい） |
| NetFlow v9 の時刻 IE | softflowd 互換にするため、`--config` でも NetFlow v9 は **IE 21/22 のみに限定** する（`150..=157` は不可、5.6 節） |
| `flow_lookup` | `tree`, `hash-tree`（default）, `hash` を選択肢とする（`hash+tree` エイリアスは不要、5.7 節） |
| 段階 4 と 5 の順序 | FlowKey 自由選択（段階 4）を先に完了し、その後に複数 Cache / ExportingProcess（段階 5）へ進む |
| `unsafe` の禁止 | `src/lib.rs` の `#![forbid(unsafe_code)]` を維持する |
| C 版との差分の記録先 | 意図して残す差分は `README.md` / `README.ja.md` の「C 版との違い」、未解決の差分と残務は本書の進捗表、修正の履歴は git log。`doc/deprecated/` は参照のみで更新しない |
| 設定の範囲 | softflowd が受け付けるオプションは、原則として YANG（標準にないものは `yang/rsoftflowd.yang` の拡張）で設定できるようにする |
| Rust 命名・文書整備 | `src/config/mod.rs` の古い doc comment 更新と、Rust API Guidelines（C-GETTER 等）に沿った既存 `get_*` / `set_*` 命名整理を **高優先度** で実施する（WP0）。命名の優先順位は ① YANG からの生成、② Rust API Guidelines、③ softflowd の名前を可能な限り維持 |

### 1.4 goflowd の実装をそのまま移さないもの（既知不具合）

`goflowd`（`0b3b256`）のコード調査で確認済みの不具合であり、`rsoftflowd` には持ち込みません。

- `SelectionProcess` ごとに名前順で最初の Selector だけを使う（`packetsource.go`, `config.go`）。
- `promiscuous` は値に関係なく、指定があれば有効になる（`config.go`）。
- フローキー比較で `fragmentIdentification` を相手の flow label と比較する（`flowkey.go`）。
- `sampTimeBased` は区間判定が逆で、区間開始時刻と一致するパケットしか選ばない（`selector.go`）。
- キャッシュはハッシュ値を添字にし、衝突すると先行フローを終了させる（`cache.go`）。
- 設定ファイルのオプションが `-config` で、README の `-c` と食い違う（`goflowd.go`）。

### 1.5 `src/config/generated.rs` と `pyang-rust` の `default` 適用方式の解説

現在の `rsoftflowd` では、`scripts/gen_config.sh` が以下のコマンドで `src/config/generated.rs` を生成します。

```sh
python3 -m pyang --lax-quote-checks -p yang -f rust-serde \
  yang/ietf-ipfix-psamp.yang yang/rsoftflowd.yang -o src/config/generated.rs
rustfmt --edition 2024 src/config/generated.rs
```

`pyang-rust` が生成する Rust コードにおける `default` の扱いは以下のとおりです。

1. **フィールドはすべて `Option<T>` として生成される**
   - JSON (RFC 7951) で省略された leaf は `None` になる（`#[serde(default)]` で値を自動で埋める方式ではない）。
   - このおかげで、`apply.rs` は「ユーザーが設定ファイルに明示的に書いた値（`Some(v)`）」と「省略した値（`None`）」を区別でき、CLI 上書き警告（A6）や「設定にない項目は CLI に従う」規則が実装できている。
2. **YANG で `default` が指定された leaf には `<field>_or_default(&self) -> T` メソッドが自動生成される**
   - 実際に `src/config/generated.rs` に生成されている例（17 メソッド）:
     - `IpfixObservationPoint`: `direction_or_default() -> Direction` (`Both`), `promiscuous_or_default() -> bool` (`false`), `snap_length_or_default() -> i32` (`1518`)
     - `IpfixSelectionProcessSelectorFilterMatch`: `ie_enterprise_number_or_default() -> u32` (`0`)
     - `IpfixSelectionProcessSelectorFilterHash`: `hash_function_or_default() -> String` (`"BOB"`), `ip_payload_offset_or_default() -> u64`, `ip_payload_size_or_default() -> u64`, `digest_output_or_default() -> bool`
     - `IpfixCacheTimeoutCacheCacheLayout` / `IpfixCacheNaturalCacheCacheLayout`: `direction_or_default() -> LayoutDirection` (`Bidirectional`), `ipv4_map_ipv6_or_default() -> bool` (`true`), `icmp_type_code_as_destination_transport_port_or_default() -> bool` (`true`)
     - `IpfixCache*CacheLayoutCacheField`: `ie_enterprise_number_or_default() -> u32` (`0`)
     - `IpfixExportingProcess`: `export_mode_or_default() -> String` (`"parallel"`), `split_shared_information_elements_or_default() -> bool` (`true`)
     - `IpfixExportingProcessDestination{Sctp,Udp,Tcp}Exporter`: `ipfix_version_or_default() -> u16` (`10`), `timed_reliability_or_default() -> u32`, `template_refresh_timeout_or_default() -> u32` (`600`), `options_template_refresh_timeout_or_default() -> u32`
3. **`validate()` の制約検査対象外**
   - `pyang-rust` の `validate()` は `range`, `length`, `pattern`, `mandatory`, list keys, `min/max-elements`, 重複キー, `choice`, 絶対パス `leafref`, `identityref` を検査する。
   - `must`, `when`, `if-feature`, `unique`, **`default`**, 相対パス `leafref`, `union` 内部の制約は検査しない。
4. **実装時のルール（重要）**
   - 設定値を「省略時は YANG 既定値で確定する」箇所では、マジックナンバーを直書きせず **必ず `<field>_or_default()` を呼ぶ** こと。
   - CLI と併用する場合（`apply.rs` のように「未指定なら CLI を残す」箇所）のみ `match &x.field { Some(v) => ..., None => ... }` で `Option` を直接見る。
   - **今後の `preset.rs` 置換方針**: `--config` なし時の既定値も、ハードコードされた `PresetOptions::default()` ではなく、空の `Ipfix` 構造から `*_or_default()` を通して取得できる形に揃える。これにより、`yang/rsoftflowd.yang` で default を変えれば `scripts/gen_config.sh` 実行だけで既定値が追従する。

---

## 2. ディレクトリ構成（RFC 6728 UML 準拠）

### 2.1 全体構成図

```mermaid
graph TD
    Config["src/config (YANG / pyang-rust)"]
    IE["src/ie (IANA IE Table)"]
    OP["src/observation_point"]
    SP["src/selector (SelectionProcess)"]
    Cache["src/cache (Cache / Queue / Layout)"]
    EP["src/exporter (ExportingProcess)"]
    CP["src/collector (CollectingProcess)"]
    Compat["src/compat (feature = softflowd_compat)"]

    Config --> OP
    Config --> SP
    Config --> Cache
    Config --> EP
    Config --> CP
    IE --> SP
    IE --> Cache
    IE --> EP
    OP --> SP
    SP --> Cache
    Cache --> EP
    Compat -.-> EP
```

RFC 6728 第 3 章の参照多重度:

```text
ObservationPoint --0..*--> SelectionProcess --0..1--> Cache --0..*--> ExportingProcess
```

### 2.2 現状の混在と移行マッピング

現在、`src/cache/layout/` の中にエクスポート処理（`export.rs`）、実行ループ配線（`run.rs`）、CLI 既定値（`preset.rs`）が同居しています。RFC 6728 の UML に従い、下表のとおり責務を分離します。

| 目標モジュール | 責務（RFC 6728） | 現在のファイル / 移行元 | 変更方針 |
| --- | --- | --- | --- |
| `src/config/` | YANG 生成型・JSON 読込・検証・配線 | `generated.rs`, `mod.rs`, `apply.rs`, `pipeline.rs`, `unsupported.rs` | `mod.rs` の古い doc comment 更新、`default` 値適用を `*_or_default()` に統一 |
| `src/ie/` | IANA IE 定義表と検索 | `ie/mod.rs`, `ie/table.rs` | `2026-12-01` 版 XML で `table.rs` を再生成 |
| `src/observation_point/` | ObservationPoint（pcap / offline 入力） | `capture.rs` の入力・pcap 初期化部 | 段階 6 の複数入力対応に合わせて分離 |
| `src/selector/` | SelectionProcess（Selector 直列・統計） | `selector/mod.rs`, `selector/protocol_names.rs` | 既存維持。D5 統計出力・`filterHash` `digestOutput` を拡張 |
| `src/cache/` | Cache 本体・`ExpiryQueue`・実行制御 | `cache/mod.rs`, `cache/queue.rs`, `cache/layout/run.rs` | `layout/run.rs` のフローテーブル運転・期限管理を `cache/` へ移動 |
| `src/cache/layout/` | CacheLayout のコンパイル・値抽出・対定義・テーブル | `compile.rs`, `extract.rs`, `pairs.rs`, `table.rs` | Layout 固有のデータ構造と集計ロジックのみ残す |
| `src/exporter/` | ExportingProcess（IPFIX / v9 / v5 / v1 / ntopng） | `exporter/*.rs`, `cache/layout/export.rs` | `cache/layout/export.rs` を `exporter/layout.rs`（または同等）へ移動 |
| `src/collector/` | CollectingProcess（`--collector`, `-R`） | `collector.rs`, `collector_cli.rs` | `-R` の Template 解釈は完了済み。YANG `collectingProcess` マッピングを予定 |
| `src/compat/` | softflowd 互換の旧経路 | 旧 `flow.rs`, `expire.rs`, 旧 `exporter/` 固定経路 | **`#[cfg(feature = "softflowd_compat")]`** で隔離（削除しない） |
| `src/cache/layout/preset.rs` | `--config` なし時の既定 Layout 生成 | `cache/layout/preset.rs` | 段階的に `yang/rsoftflowd.yang` の `default` 値生成へ置き換えて縮小・廃止 |

---

## 3. 統合課題表（RFC 6728 コンポーネント別・A〜H）

状態: **済**（実装・接続済み）/ **一部**（一部のみ実装）/ **部品あり**（部品はあるが未接続）/ **未**（未実装）/ **後回し**（トランスポート拡張）/ **対象外**（当面実装せず `deviation` またはエラー）

### A. 設定の読み込み・検査・既定値

| ID | 項目 | 現状と詳細 | 状態 |
| --- | --- | --- | --- |
| A1 | JSON (RFC 7951) 読み込み | `src/config/mod.rs` の `load()` | 済 |
| A2 | 型・必須・leafref 等の検査 | `pyang-rust` の `validate()` | 済 |
| A3 | `validate()` が見ない制約 | `exportInterval` の `when` は検査済み。他は利用項目追加時に追加 | 一部 |
| A4 | 未対応設定の拒否 | `yang/rsoftflowd.yang` の `deviation` + `src/config/unsupported.rs` | 済 |
| A5 | `default` の適用 | 1.5 節参照。`generated.rs` の `*_or_default()` を統一利用する。`preset.rs` のハードコードを `rsoftflowd.yang` の `default` 値へ寄せる | 一部 |
| A6 | CLI との併用規則 | 重複時は警告を出して設定ファイル優先。未指定は CLI に従う（`src/config/apply.rs`） | 一部 |

### B. 接続（N 対 N）

| ID | 項目 | 現状と詳細 | 状態 |
| --- | --- | --- | --- |
| B1 | 参照をたどった経路の組み立て | `src/config/pipeline.rs`。`cache` なしの SelectionProcess は使わず（警告）、`exportingProcess` なしの Cache は計測と統計だけを行う（WP8b） | 済 |
| B2 | 1 ObservationPoint → 複数 SelectionProcess | 並列処理（直列につながない）。WP8b | 済 |
| B3 | 複数 ObservationPoint → 1 SelectionProcess | 観測点ごとに Selector のインスタンス（Selection Sequence）を持つ（WP9） | 済 |
| B4 | 複数 SelectionProcess → 1 Cache | RFC 6728 3.1 節。複数が選んだパケットは、それぞれの分として数える（警告）。WP8b | 済 |
| B5 | 複数 Cache | フローテーブル・期限管理・統計・送信状態を Cache ごとに保持（WP8b） | 済 |
| B6 | 1 Cache → 複数 ExportingProcess | 宛先・版・Template 状態・シーケンス番号・送信元アドレスを ExportingProcess ごとに分離（WP8a、`src/exporter/process.rs`）。`cacheLayout` が必要 | 済 |
| B7 | Observation Domain の分離 | (Cache, `observationDomainId`) ごとにフロー表と送信状態を分ける（MUST、WP9） | 済 |

### C. ObservationPoint

| ID | 項目 | 現状と詳細 | 状態 |
| --- | --- | --- | --- |
| C1 | `ifName`（1 つ） | `-i` を上書き（コロンを含む名前は `0:` を前置） | 済 |
| C2 | `ifName`（複数）、複数 ObservationPoint | 同時にキャプチャ。複数の `offlineFile` は時刻順に読む（WP9） | 済 |
| C3 | `offlineFile`（goflowd 拡張） | `-r` を上書き（`ifName` より優先） | 済 |
| C4 | `promiscuous`（goflowd 拡張） | `-N` を上書き（YANG default `false`） | 済 |
| C5 | `snapLength`（goflowd 拡張） | `-C` を上書き（YANG default `1518`） | 済 |
| C6 | `observationDomainId` | v9 / IPFIX ヘッダへ反映 | 済 |
| C7 | `direction` | `ingress` / `egress` は警告を出して両方向観測 | 未 |
| C8 | `ifIndex` | `deviation` で除外中（`-i idx:if` は出力番号の指定） | 対象外 |
| C9 | `maxObservingPackets`（goflowd 拡張） | goflowd でも未使用 | 対象外 |
| C10 | `pcapgoImplementation`（goflowd 拡張） | `rsoftflowd.yang` から削除済み | 対象外 |
| C11 | `entPhysicalName` / `entPhysicalIndex` | ENTITY-MIB 前提 | 対象外 |

### D. SelectionProcess

| ID | 項目 | 現状と詳細 | 状態 |
| --- | --- | --- | --- |
| D1 | `selectAll`, `sampCountBased`, `sampTimeBased`, `sampRandOutOfN`, `sampUniProb` | `src/selector/mod.rs` | 済 |
| D2 | `filterMatch` | 主要 IE（DSCP, precedence, UDP/TCP 別ポート, `post*` 別名, `fragmentIdentification`, 最外層 `vlanId`, ICMP type/code, `:` / `-` 区切り MAC、`protocolIdentifier` は u8 または `+6` 等のプロトコル名）対応。`ieEnterpriseNumber != 0` は未対応。**目標**: softflowd と goflowd でフローキーにできるフィールドの和集合に対応する | 一部 |
| D3 | `filterHash` | IPv4 フラグ＋オフセットをワイヤ上の 2 バイトで IPSX 入力に使用（RFC 5475 32〜63 ビット）。VLAN タグの有無にかかわらず一致させ、Ethernet の MPLS（`0x8847`）フレームも内側の IP パケットを対象にする。IP ペイロードが短いパケットは、ある分だけ（なければヘッダ項目だけ）を入力にする（RFC 5476 6.5.2.6 節、RFC 6728 `ipPayloadSize`。RFC 5475 7.2 節の「適用できない」より優先）。ペイロードの終わりは IPv4 Total Length / IPv6 Payload Length で決め、リンク層の padding は含めない。`snapLength` で切れたパケットは、全体を取り込む観測点と値が異なりうる。`ipPayloadSize > 116` は設定エラー。`digestOutput` は PSAMP（E1）依存のため未対応 | 一部 |
| D4 | Selector の直列適用（設定順） | `SelectionProcess::select` | 済 |
| D5 | Selector 統計（`packetsObserved`, `packetsDropped`） | Selection Sequence Statistics として出力（10b2-3）。画面の統計には未表示 | 一部 |

### E. Cache

| ID | 項目 | 現状と詳細 | 状態 |
| --- | --- | --- | --- |
| E1 | `immediateCache`（PSAMP 統合） | パケットごとに `cacheLayout` の IE を 1 レコードにする（`observationTime*` 322〜325 を含む。WP10b）。パケットの切り出し（312〜315）、`digestHashValue`、`selectionSequenceId`、Report Interpretation は実装済み。MPLS セクション（316, 317）も実装済み | 済 |
| E2 | `timeoutCache` | TCP FIN/RST で終了しない（`-t tcp.rst=0`, `tcp.fin=0`） | 済 |
| E3 | `naturalCache` | TCP FIN/RST を猶予時間付きで終了 | 済 |
| E4 | `permanentCache`, `exportInterval` | フローを残したまま定期エクスポート。満杯時は新フローを破棄し、満杯時点でログ出力＋破棄数を統計計上（WP10c） | 済 |
| E5 | `maxFlows` | `-m` 上書き。超過時は能動的期限切れ（`flowEndReason = 5`） | 済 |
| E6 | `activeTimeout`, `idleTimeout` | 秒指定（0 は無限）。省略時は CLI / 既定値 | 済 |
| E7 | Cache 状態値（`activeFlows` 等） | E8 と合わせて検討 | 対象外 |
| E8 | 統計・control-socket の Cache ごと表示 | 複数 Cache のときは `Cache "名前":` の見出しで分ける（WP8b） | 済 |

### F. Cache Layout と FlowKey（段階 4 の進捗: 4a〜4h 完了、4i 改未着手）

| ID | 項目 | 現状と詳細 | 状態 |
| --- | --- | --- | --- |
| F1 | IE の定義表 | `src/ie/table.rs` は現在 `2019-07-25` 版（460 件）。**残務**: `https://www.iana.org/assignments/ipfix/ipfix.xml`（最終更新 **2026-12-01**）で `scripts/gen_ie_table.py` を再実行し更新 | 済（要更新） |
| F2 | `ieName` / `ieId` の解決 | `src/cache/layout/compile.rs`。名前/番号不一致・未登録・非対応を区別してエラー | 済 |
| F3 | `ieLength` | Reduced-size encoding（キー以外の整数、float64→4B）。水準値による expire とオーバーフロー前の expire は実装済み（5.5 節） | 一部 |
| F4 | `isFlowKey` による任意の FlowKey | 値がないパケットは測らず `not_matching` に計上（Preset のみ 0 埋め） | 済 |
| F5 | キー以外のフィールド | カウンタ・時刻・TCP フラグ・初回パケット値 | 済 |
| F6 | Template / Data Record 動的生成 | IPFIX・NetFlow v9 対応（v9 の時刻 IE は 21/22 に限定、5.6 節）。現在 `src/cache/layout/export.rs` にあるため `src/exporter/` へ分離予定 | 済（要分離） |
| F7 | 向きの扱い | `cacheLayout/direction`（`unidirectional` / `bidirectional`、既定 `bidirectional`） | 済 |
| F8 | Reverse IE（PEN 29305） | 検査・エクスポート済み。`isFlowKey` 併用不可。`unidirectional` では警告（値 0）。RFC 5103 との照合結果は 5.8 節（不適合は WP6） | 一部 |
| F9 | `ipv4MapIPv6` | `cacheLayout` leaf（既定 `true`）。IPv4 を `::ffff:a.b.c.d` で保持し、`ipVersion` を暗黙の最終 Key として追加（非出力） | 済 |
| F10a | `icmpTypeCodeAsDestinationTransportPort` | `cacheLayout` leaf（既定 `true`）。ICMP/ICMPv6 の `destinationTransportPort` に `type * 256 + code`、`sourceTransportPort` に 0 | 済 |
| F10b | `splitSharedInformationElements` | `exportingProcess` leaf（既定 `true`）。IPv4/IPv6 × ICMP/非 ICMP の 4 Template に分割 | 済 |
| F11 | enterprise-specific IE | 定義方法が必要（Reverse PEN 29305 と独自拡張を除く） | 対象外 |
| 4h | `--config` なしを preset Cache Layout へ切り替え | コミット `9a82572` で完了 | 済 |
| 4i (改) | 旧経路の `src/compat/` 隔離 | `--features softflowd_compat` でコンパイル可能に残す（WP1） | 未 |

### G. ExportingProcess

| ID | 項目 | 現状と詳細 | 状態 |
| --- | --- | --- | --- |
| G1 | `udpExporter` / `tcpExporter` | `-n`, `-P` 上書き。全宛先が同一プロトコル | 済 |
| G2 | `sctpExporter` | `-P sctp` 接続済み。PR-SCTP・複数アドレスは後回し | 一部 |
| G3 | `ipfixVersion` | `-v` 上書き（既定 10）。`0` かつ `extendedVersion == "ntopng"` の扱いを G15 で追加 | 済 |
| G4 | `exportMode`: `parallel` / `loadBalancing` | `-l` 上書き | 済 |
| G5 | `exportMode` `fallback` | `src/exporter/failover.rs`（WP10d）。RFC 6728 との差分は 6.17 節 | 済 |
| G6 | `sourceIPAddress` | `-e` 上書き。全宛先同一値であること | 済 |
| G7 | `ifName` / `ifIndex`（送信） | `-S`（UDP のみ） | 部品あり |
| G8 | `templateRefreshPacket`, `templateRefreshTimeout` | UDP 反映済み。既定 16 パケット / 600 秒。無データ時再送も実装済み | 済 |
| G9 | `sendBufferSize` | 送信ソケットの `SO_SNDBUF`。上限は OS による（WP10d）。`ntopng` では使わない | 済 |
| G10 | `maxPacketSize` | `--max-l4-payload-size` に IP（v4/v6）+ UDP ヘッダ長を加算して換算。Layout 経路の v1/v5 出力で使用 | v1 / v5 対応済み（WP1c1）|
| G11 | `rateLimit` | 宛先ごとのトークンバケット（`src/exporter/pacer.rs`、WP10d）。1 ms ごとに補充し、容量は 10 ms 分と 1 Message の大きいほう。待ち行列は 1 秒分で、超過した Message は破棄して送信失敗として数える（IPFIX の連番は進む）。Template を含む Message は破棄しない。`-r` のファイル入力では破棄せず空きを待つ。終了時は残りをレートどおりに送る。待ち行列に入れた後の送信エラーはログのみ（最初の 1 回） | 済 |
| G12 | `options` / `optionsTemplate*` | `options` の `selectionSequence` / `selectionStatistics` / `accuracy` に対応。他の `optionsType` と `optionsTemplate*` は未 | 一部 |
| G13 | `fileWriter`（RFC 5655） | `deviation` で除外中 | 対象外 |
| G14 | `transportLayerSecurity` | 後回し（4 章 TLS/DTLS、WP11） | 後回し |
| G15 | `ntopng` 拡張定義 | `yang/rsoftflowd.yang` に `extendedVersion` を追加（WP4a 済）。`--config` からの出力へ接続完了（WP4b 済） | 済 |
| G16 | `quicExporter`（将来構想） | `draft-llg-opsawg-ipfix-over-quic`（WP12） | 後回し |

### H. CollectingProcess・その他

| ID | 項目 | 現状と詳細 | 状態 |
| --- | --- | --- | --- |
| H1 | `collectingProcess` | `-R` の `udpCollector`（`localPort`、`receiveBufferSize`）は対応済み（WP10a）。`--collector` などは除外中（WP10） | 一部 |
| H2 | 状態データ（`config false`）公開 | NETCONF 等の管理インタフェースが必要 | 対象外 |
| H3 | SIGHUP 再読み込み | ログ出力のみ | 対象外 |

---

## 4. RFC 7011 準拠状況と受信側照合・将来トランスポート調査

基準: RFC 7011（3〜10.1 節は 2026-12-25 再照合、8〜10 章の受信側は 2026-12-27 更新、11・12 章と 6.1.6・6.1.9 の受信側は 2026-12-28 照合（4.6 節）、10.2 節以降は未再照合）。判定: ○ 適合 / △ 一部 / × 不適合 / ― 対象外 / ? 未確認。

### 4.1 方針と完了済み事項

- `rsoftflowd` (Rust) は `softflowd` (C) のスーパーセットとする。
- RFC が SHOULD とする項目は、既定の動作を変えず、オプションで選択可能にする。
- **`-R` で Template を解釈する（8、9）**: 完了（`65721ee`）。連番飛びの記録（`b5d7816`）、別セッション・別 domain の区別、壊れたメッセージの破棄と記録、パディング受付を ○ に更新（`8f301be`）。ただし、使わない IE を記録しないため「理解できない IE を記録する（MUST）」は **×** のまま。
- **512 オクテット対応（済）**: C 版の最初のメッセージはヘッダ＋Template＋Options で 420B（指定なし）、484B（`-b`）、644B（`-x 10 -b`）と 512B を超え得るため、収まらない Template は複数メッセージに分割する。既定値は 1428 のまま、IPFIX/UDP で 512 超指定時は警告する。
- **後回しとする Rust 専用トランスポート項目**（TLS / DTLS の依存クレートは、なるべく pure Rust とし、OpenSSL 依存を避ける）:
  - SCTP の再接続（10.2.4）
  - PMTU の調査（10.3.3）: 将来的に既存の QUIC 実装の PMTUD の流用を検討する。
  - TLS / DTLS（11.1）: RFC 8996 により TLS 1.0/1.1 と DTLS 1.0 は廃止されているため、将来実装時は TLS 1.2+ / DTLS 1.2+ とする（TLS は `rustls` 見込み、DTLS は OpenSSL 非依存の Rust 実装を要調査）。
  - PR-SCTP（10.1）: `#![forbid(unsafe_code)]` を保ったまま指定する手段を要調査。
  - IPFIX over QUIC（`draft-llg-opsawg-ipfix-over-quic-04`）: 将来構想（6.14 節）。

### 4.2 送信側・メッセージ形式（RFC 7011 第 3〜8 章・10〜12 章）

| 節 | 要件 | 強さ | 判定 | 現状 |
| --- | --- | --- | --- | --- |
| 3.1 | Version=10、Length はメッセージ全体長 | 定義 | ○ | |
| 3.1 | Export Time はヘッダ送信時刻 | 定義 | △ | `-a` は最終パケット時刻（意図した互換動作として変更しない） |
| 3.1 | 連番は Data Record 累計（Options 含み Template 除く） | 定義 | ○ | `-l` は宛先ごと |
| 3.1 | Observation Domain ID 既定値 0 | SHOULD | ○ | |
| 3.2 | Enterprise bit=1 なら PEN を付与 | MUST | ○ | Reverse IE で使用 |
| 3.3.1 | 1 Set に異種レコードを混ぜない | MUST NOT | ○ | |
| 3.3.1 | パディングは 0 かつ最短レコード未満 | MUST | ○ | |
| 3.3.2 | Set ID は 2, 3, 256 以上 | 定義 | ○ | |
| 3.4.1 | Template ID は 256 以上で一意 | 定義 | ○ | 256, 1024, 1025, 2048, 2049, 3072、Layout は 512 から |
| 3.4.2 | Scope Field Count を 0 にしない | MUST NOT | ○ | `meteringProcessId` 1 個 |
| 4.1〜4.4 | 標準 Options Template | MAY | ― | 未実装（独自 Options を出力） |
| 5.1 / 5.2 | Export Time は UNIX 秒 32bit（$2^{32}$ 法） | 定義 / SHOULD | ○ | |
| 6.1.1 / 6.1.2 | 整数・アドレスはネットワークバイトオーダ | MUST | ○ | |
| 6.1.6 | 不正 UTF-8 文字列を送らない | MUST NOT | ○ | 文字境界で切り詰め（`2f80d5a`） |
| 6.1.9 | マイクロ秒 NTP 形式・小数部下位 11bit を 0 | 定義 / SHOULD | ○ | `8aa099e` |
| 6.2 | 時刻型等に短縮符号化を使わない | MUST NOT | ○ | |
| 7 | 可変長 IE | ― | ― | 未使用 |
| 8 | Data より先に Template を送信 | SHOULD | ○ | 同一メッセージ内で先頭 |
| 8 | Options Template と関連 Template を同送 | SHOULD | △ | 512B 分割時は別メッセージになり得る |
| 8.2 | Data の Export Time を Template より前にしない | MUST NOT | ○ | |
| 8.3 | SCTP Template の順序・確実配送 | MUST | ○ | |
| 8.4 | UDP の定期再送（既定 16 msg / 600s、無データ時含む）・設定可・初期複数送信・Withdrawal 非送信 | MUST / SHOULD / MUST NOT | ○ / △ | `--template-refresh-packets`, `--template-refresh-seconds`, `--template-initial-count` |
| 10 | 受信側は 65535 オクテットまで扱う | MUST | ○ | `90010ea` |
| 10.1 | PR-SCTP を使う SCTP | MUST | 後回し | SCTP は利用可だが部分信頼性未指定 |
| 10.1 | 既定ポート 4739 / 変更可能 | 記述 / MUST | ○ | `-n` 省略時は 4739 |
| 10.2.2 | 破棄レコードを連番に反映 | MUST | △ | 失敗分を破棄数に計上（`-l` 除く） |
| 10.2.4 | SCTP 切断後の再接続 | SHOULD | 後回し | 起動時接続のみ |
| 10.3.2 | UDP チェックサム | MUST | ○ | OS 既定（未検証） |
| 10.3.3 | PMTU 調査 / 不明時最大 512 オクテット | MUST / SHOULD | 後回し / △ | 既定 1428。512 まで指定可・分割可 |
| 10.4.1 | TCP で破棄レコードを計上 | MUST | △ | 宛先ごと計上。Collector 非報告、PSAMP 未計上 |
| 11.1 | TLS（TCP）/ DTLS（UDP, SCTP） | MUST | 後回し | 未実装 |
| 11.2〜12 | 認証・攻撃対策・プライバシー・管理 | ― | △ | 4.6 節 |

> 別途修正済み: `-A nano` で IE 156/157 を出力（`ca6edf7`）、受信 Length 検査（`0c2abc4`）。

### 4.3 受信側照合（`--collector` / `rsoftflowd_collector` と `-R`）

`collector` と `-R` のうち「確認」が「実行」の行は、細工したメッセージを 3 言語（C / C++ / Rust）に送り結果が一致することを確認済み。「コード」の行はソース確認のみで未実行（`-R` は 2026-12-27 更新、`8f301be`）。

| 節 | 要件 | 強さ | collector | `-R` | 確認 | 現状・備考 |
| --- | --- | --- | --- | --- | --- | --- |
| 8 | 受けた Template を保持して解釈 | MUST | ○ | ○ | 実行 | `-R` は Template より前の Data を捨てる |
| 8 | 別 Transport Session の Template を使わない | MUST NOT | ○ | ○ | 実行 | IPFIX はアドレス＋送信元ポート、v9 はアドレス＋Source ID |
| 8 | Observation Domain ごとに区別 | MUST | ○ | ○ | 実行 | |
| 8 | Template と Data の同居を仮定しない | MUST NOT | ○ | ○ | 実行 | |
| 8 | 同一 IE 重複 Template の正しい扱い | MUST | △ | △ | コード | 後の値で上書きする |
| 8.4 | UDP の Template Withdrawal 無視 | MUST | ○ | ○ | 実行 | |
| 8.4 | 同一 ID の異なる Template は置換 | MUST | ○ | ○ | コード | |
| 8.4 | Template 有効期限 | MAY | ― | ― | コード | |
| 9 | Exporter 待ち受け | MUST | ○ | ○ | 実行 | UDP のみ |
| 9 | 理解できない IE の記録 | MUST | ○ | ○ | 実行 | `collector` は `x` 列に出し、`-R` は使わない IE を初回だけ警告する（`3703b2c`） |
| 9 | パディング受付 | MUST | ○ | ○ | 実行 | |
| 9 / 10.3.2 | 連番飛び・順序乱れ記録 | SHOULD | △ | ○ | 実行 | collector は `--log-sequence-gaps`（既定無効）。`-R` は常にログに出す（`b5d7816`） |
| 9.1 | 壊れたメッセージの破棄 | MUST | ○ | ○ | 実行 | 長さが矛盾するメッセージは全体を破棄 |
| 9.1 | 壊れたメッセージの記録 | SHOULD | ○ | ○ | 実行 | collector は標準エラー、`-R` はログに出す |
| 9.3 | Template のない Data を受け付ける | SHOULD | ○ | ○ | コード | その Set を捨てる |
| 3.4.2.1 | 指定 scope IE 対応 | SHOULD | △ | ― | コード | `systemInitTimeMilliseconds` のみ利用。`-R` は Options Data を使わない |
| 5.2 | 時刻桁あふれの現在日時補完 | SHOULD | × | × | コード | 値そのまま使用 |
| 10 | 65535 オクテット受信 | MUST | ○ | ○ | コード | |
| 10.1 | PR-SCTP 待ち受け | MUST | × | × | コード | UDP のみ（後回し） |
| 10.1 | 既定ポート 4739 / 変更可能 | 記述 / MUST | ○ / ○ | ― / ○ | 実行 | `-R` はポート指定必須 |

### 4.4 次の候補・残課題・未確認・既知問題（RFC 7011 関連）

- **小さく済む次の候補**:
  1. **`-R` が使わない（未知の）IE をログに出す**（RFC 7011 §9、MUST、`3703b2c` で対応済み）。
  2. **`-R` の受信バッファ（`SO_RCVBUF`）を拡大し、連続受信の取りこぼしを減らす**（`collector` は 4 MiB に設定済み）。
  3. **SCTP の切断後に再接続する**（RFC 7011 §10.2.4、SHOULD、×、Rust と C）。※後回し枠だが小サイズ候補として記録。
- **既知問題（変更前から存在）**:
  - `-R` で上限 1428 オクテットのメッセージを 120 通連続送信すると 90 フローしか取り込めない。間隔を空けると 120 件になるため、受信ソケットのバッファあふれと考えられる（`SO_RCVBUF` 拡大で緩和見込み）。
- **受信側・送信側の未対応**:
  - 受信側: PR-SCTP（MUST、後回し）、同一 IE 重複 Template（MUST, △）、scope IE（SHOULD, △）、時刻桁あふれ（SHOULD, ×）、`-R` 連続受信取りこぼし。
  - 送信側: TLS/DTLS（MUST, ×、後回し）、PR-SCTP（後回し）、PMTU 確認（後回し）、破棄レコード扱い（MUST, △）、SCTP 再接続（SHOULD, ×、後回し）。
- **未確認**:
  - `tools/softflowd_test*.py` の PSAMP 関連および `test_d47_*` の実行確認。

### 4.5 DTLS 候補クレート `rtc-dtls` の評価結果（2026-12-27 調査）

`https://docs.rs/rtc-dtls/latest/rtc_dtls/`（`rtc-dtls` v0.21.5、2026-12-22 リリース、`webrtc-rs/rtc`）の確認結果です。

| 観点 | 調査結果 | 評価・注意点 |
| --- | --- | --- |
| ライセンス | `rtc-dtls` 本体は **`MIT/Apache-2.0`**（`BSD-2-Clause` と適合） | デフォルト `crypto-ring` は `ring`（ISC/OpenSSL 複合ライセンス、C/asm 含む）、`crypto-aws-lc-rs` は `aws-lc-rs`（Apache-2.0/OpenSSL 複合、C/asm + CMake 要）。`Arc<dyn RTCCryptoProvider>` で独自プロバイダ差し替えも可能 |
| `unsafe` の有無 | `rtc-dtls` の `Cargo.toml` / `lib.rs` に `#![forbid(unsafe_code)]` 指定なし | `rsoftflowd` の `#![forbid(unsafe_code)]` はクレート単位のためビルドは通るが、依存先（`ring` / `aws-lc-rs` / `rkyv`）には `unsafe` が含まれる。`rtc-dtls` 本体の `unsafe` 使用有無は導入前に `cargo-geiger` 等で要監査 |
| 機能・設計 | **Sans-I/O**（`endpoint::Endpoint`）、**DTLS 1.2 (RFC 6347) & DTLS 1.3 (RFC 9147)** 両対応 | ソケット・タイマーを持たず既存イベントループと統合しやすい。RFC 8996（DTLS 1.0 廃止）にも適合。WebRTC 由来で DTLS over SCTP の実績もある |
| MSRV | `webrtc-rs/rtc` ワークスペースで **`rust-version = "1.89"`** | 現在の `rsoftflowd/Cargo.toml` は `rust-version = "1.88"`（`rust-toolchain.toml` は `1.91.1`）。採用時は `Cargo.toml` の `rust-version` を `1.89` 以上へ上げるパッチが必要 |

---

### 4.6 RFC 7011 第 11・12 章と受信側の 6.1.6・6.1.9 の照合（2026-12-28）

確認はソースと RFC 本文の照合による（実行した確認はない）。

| 節 | 要件 | 強さ | 判定 | 現状 |
| --- | --- | --- | --- | --- |
| 6.1.6 受信 | 不正な UTF-8 の string 値を検出して無視 | SHOULD | ― | `collector` は string IE を文字列として解釈せず、数値か 16 進で出力する。`-R` は string IE を使わない。文字列として表示する機能を追加する場合は検査が必要 |
| 6.1.9 受信 `-R` | dateTimeMicroseconds の Fraction 下位 11bit を無視 | MUST | ○ | `psamp.rs` は `observationTimeMicroseconds`（324）の下位 11bit を落として換算する（WP6a） |
| 6.1.9 受信 `collector` | 同上 | MUST | ○ | `collector` は IE 154 / 155 などの下位 11bit を落として出す（WP6b） |
| 11.1 | エンドユーザのペイロードを含む IE は盗聴を防ぐ手段で送る | SHOULD | △ | PSAMP はフレームを平文の UDP などで送る。専用ネットワークでの運用が必要 |
| 11.2 / 11.3 | TLS / DTLS、相互認証、証明書の検証 | MUST（使用時） | ― | 未実装（WP11）。実装時は相互認証、DNS-ID、許可した証明書との照合が必須。SSL と TLS 1.1 未満は禁止（RFC 8996 により 1.2 以上とする） |
| 11.4 | Collector の状態量・レート制限 | MAY | ― | Template の保持数に上限はない。制限を設ける場合は設定可能にする（SHOULD） |
| 11.5 | DTLS を使わない UDP は専用ネットワークに分離 | SHOULD | ― | 運用事項 |
| 11.6 | 連番の追跡で挿入・欠落を検出 | MUST | △ | `-R` は常にログに出す。`collector` は `--log-sequence-gaps` 指定時のみ |
| 11.6 | TCP / SCTP の接続リセットを検出して記録 | SHOULD | △ | 送信失敗は破棄数に計上するが、リセットとして記録しない |
| 11.7 | Message / Set の長さの整合性を検査 | 記述 | ○ | 4.3 節の 9.1 |
| 11.8 / 12 | プライバシー・管理 | ― | ― | 実装への規定語の要件はない |

`dateTimeNanoseconds` は Fraction の全 32bit が有効で、下位 11bit を無視する規定は `dateTimeMicroseconds` だけに適用される。

## 5. Cache Layout と FlowKey の詳細設計（段階 4 仕様）

### 5.1 1 つの Cache、複数の Layout

Cache は Layout の列を持つ。パケットはキー値がすべて取れる最初の Layout に入る。

- `--config` あり: `cacheLayout` から Layout を 1 つ生成（キー値欠落時は `NotMatching`）。
- `--config` なし（Preset）: 4 つの Template と同じ Layout（ICMPv4, ICMPv6, IPv4, IPv6）を生成（互換のため欠落キーは `zero_missing_keys = true` で 0 埋め）。

### 5.2 方向の表し方と Biflow の `initiator`

| 場合 | `TableMode` | `RecordMode` | 順方向 |
| --- | --- | --- | --- |
| 設定、`unidirectional`、Reverse なし | `Uni` | `Split`（1 方向なので 1 つ） | 見たまま |
| 設定、`unidirectional`、Reverse あり | `Uni` | `Single`（開始時警告、Reverse=0） | 見たまま |
| 設定、`bidirectional`、Reverse あり | `Bi` | `Single` | 最初のパケット側（`initiator`） |
| 設定、`bidirectional`、Reverse なし | `Bi` | `Split` | 最初のパケット側（`initiator`） |
| Preset、`-b` なし | `Bi` | `Split` | アドレスの小さい側（側 0） |
| Preset、`-b` あり | `Bi` | `Single`（ICMP は `Split`） | アドレスの小さい側（側 0） |

**キャッシュ内正規化（`src/cache/layout/table.rs`）**:

- 方向のある Key Field の対（`src/cache/layout/pairs.rs`）: アドレス対 `(8, 12)` / `(27, 28)` → ポート対 `(7, 11)` / `(180, 181)` / `(182, 183)` → MAC 対 `(56, 57)` の順で最初に異なる対を比較し、小さい側を側 0 にする。
- 全値同一なら送信元を側 0 とし、逆方向値は 0 のまま。
- 検索は正規化キーで 1 回のみ行い、初回パケットの側を `initiator` に保存する。エクスポート時に `initiator == 1` なら対・順逆フィールドを入れ替える（Preset は側 0 固定）。

### 5.3 Reverse IE（PEN 29305）と `compile.rs` の検証規則

- `ieName` / `ieId` 両方指定時は表で一致すること。どちらもなければエラー。
- `ieEnterpriseNumber` は `0` または `29305` のみ。
- 同一 IE（Reverse 区別）の重複はエラー。キー 0 個なら Cache 全体が 1 フロー。
- Reverse IE は `isFlowKey` と併用不可。
- 逆方向にできるのは非キーのカウンタ（1, 2）・`tcpControlBits`（6）・初回パケット値（5 等）。全体値（`WHOLE_FLOW`: 10, 14, 21, 22, 61, 136, 150〜157）および方向対の IE は不可。
- `Bi` で使える非対キーは `SAME_IN_BOTH_DIRECTIONS` = `[4, 58, 60]` のみ。逆方向で値が変わるキー（ICMP type/code, `ipClassOfService`, `flowLabelIPv6`, `fragmentIdentification` 等）は `Bi` でエラー。
- `ipv4MapIPv6 = true` の場合、IPv4 アドレス IE と IPv6 アドレス IE の混在はエラー。`ipVersion`（60）が未指定なら暗黙の最終 Key として追加（非出力）。

### 5.4 対応 IE 一覧と欠落条件（`src/cache/layout/extract.rs`）

- **キー / 非キー両対応**: `4` (protocolIdentifier), `5` (ipClassOfService), `7` (sourceTransportPort), `8` (sourceIPv4Address), `11` (destinationTransportPort), `12` (destinationIPv4Address), `27` (sourceIPv6Address), `28` (destinationIPv6Address), `31` (flowLabelIPv6), `32` (icmpTypeCodeIPv4), `54` (fragmentIdentification), `56` (sourceMacAddress), `57` (postDestinationMacAddress), `58` (vlanId), `60` (ipVersion), `139` (icmpTypeCodeIPv6), `176〜179` (icmpType/Code IPv4/IPv6), `180〜183` (udp/tcp Source/Destination Port), `193` (nextHeaderIPv6), `195` (ipDiffServCodePoint), `196` (ipPrecedence)。
- **非キーのみ（`AGGREGATES`）**: `1` (octetDeltaCount), `2` (packetDeltaCount), `6` (tcpControlBits), `10`/`14` (ingress/egressInterface), `21`/`22` (flowEnd/StartSysUpTime), `61` (flowDirection), `136` (flowEndReason), `150〜157` (flowStart/End Seconds/Milliseconds/Microseconds/Nanoseconds)。MPLS ラベル（`70..=79`）は softflowd 互換で固定 3 オクテット。
- **値取得条件**: IPv4/IPv6 アドレスは該当ファミリのみ。ポート（7, 11）は TCP/UDP/DCCP/SCTP（または `icmpTypeCodeAsDestinationTransportPort=true` 時の ICMP）。180/181 は UDP のみ、182/183 は TCP のみ。`vlanId`（58）は最内層タグ（タグなしは 0）。MAC は非 Ethernet でも 0。`fragmentIdentification`（54）は Fragment ヘッダなしの IPv6 では 0。

### 5.5 カウンタと Reduced-size Encoding（`u64` 保持・水準値で Expire）

- IANA/IPFIX のカウンタ最大幅は `uint64`（8 オクテット）である。`LayoutFlow` の `octets` / `packets` は **`[u64; 2]`** とする。
- カウンタごとの上限 `limit` は、Layout の非キー IE `1` / `2` の最小フィールド長から求める（長さ `n` なら $2^{8n}-1$）。
- 水準値は `floor((limit + 1) × counterWatermark / 100)` とする。起動時に 1 回だけ `u64` の整数演算で計算し（小数点以下は切り捨て、上限 `limit` で丸める）、実行時の比較も `u64` で行う。
- 判定は次の順とする。
  1. 単一パケットが `limit` を超える場合は `Outcome::TooLarge`。
  2. 加算すると `limit` を超える場合は、そのフローを先に Expire し、このパケットから新しいフローを始める（短いフィールド長では 1% の余裕が 1 パケットより小さいので必要）。
  3. 加算後の値が水準値を超えた場合は、このパケットを含めてフローを Expire する（`ExpiryReason::OverBytes`、`flowEndReason` は lack of resources）。
- `counterWatermark: 50` で 4 オクテットのカウンタは「$2^{31}$ 超で Expire」となり、softflowd と同じになる。100 は上限を超えるときだけ Expire する。
- 単体テスト（`table.rs`）は、1〜8 オクテットの各長の境界、`Bi` の 2 番目の側のカウンタ、収まらないパケットが既存フローを変えないことを含む。
- 期限切れのその他規則（`ExpiryQueue<Arc<[u8]>>`、`src/cache/queue.rs`）:
  - `Uni` の FIN は自方向の FIN で `tcp.fin` 待ちに入る（RST はどちらでも有効）。`Bi` は両方向 FIN。
  - `protocolIdentifier` がキーにない場合はプロトコル別タイムアウトを参照せず、Active / General タイムアウトのみ適用する。
  - プロトコル別統計は Layout に `protocolIdentifier` があるときのみ出力する。

### 5.6 NetFlow v9 の時刻 IE（IE 21/22 に限定）

- **決定**: C 版 `softflowd` との互換性を保つため、**`--config` を使う場合でも NetFlow v9 の時刻 IE は相対時刻の `21`（`flowEndSysUpTime`）と `22`（`flowStartSysUpTime`）に限定する**。
- **現状との整合**:
  - `src/cache/layout/preset.rs` および `src/exporter/export_template.rs` は、すでに `version == 9` で IE `21/22` のみを出力している。
  - `src/cache/layout/export.rs` L36〜42 の `NETFLOW9_ALLOWED_ABOVE_LAST` は `[136, 139]` のみであり、絶対時刻 IE `150..=157` は NetFlow v9 で拒否される。**この動作を維持する（`150..=157` は許可しない）**。
- **確認・テスト**: `--config` で `ipfixVersion: 9` の Exporter に接続された Layout が IE `150..=157` を含む場合、明確なエラーメッセージで起動時に拒否されることをテストで確認する。

### 5.7 `flow_lookup` の現状と実装仕様（`tree` / `hash-tree` / `hash`）

- **現状の確認結果**:
  - **従来経路（`src/flow.rs` / `src/capture.rs` / `src/expire.rs`）**: `FlowLookupMode`（`Tree`, `HashTree`, `Hash`）を実装済み。CLI `-F` / `--flow-lookup` の文字列は **`"tree"`, `"hash-tree"`, `"hash"`**（既定は `"hash-tree"`）。`Hash` は `flow_slots: HashMap<u32, FlowKey, FlowBuildHasher>` で衝突時に先行フローを強制 expire する。
  - **Layout 実装（`src/cache/layout/table.rs`）**: `-F` または Cache の `flowLookup` に従う（WP1e2）。表は `HashMap` で、`hash` だけがスロット表を持つ。
- **今後の仕様**:
  - 選択肢は **`tree`**, **`hash-tree`**（default）, **`hash`** のみとする（`hash+tree` のエイリアスは不要）。
  - YANG モデル: `yang/rsoftflowd.yang` に `flowLookup`（`enumeration { enum tree; enum hash-tree; enum hash; }`, `default hash-tree;`）を追加する（WP1e）。
  - `LayoutFlowTable` への実装方針: `src/flow.rs` の実装を流用する。本体の表はどのモードも `HashMap` で、違いはスロット数（`tree` は 1、`hash-tree` は `max_flows` 以上、`hash` は `max_flows` の 2 倍以上の 2 のべき乗、上限 $2^{24}$）と、`hash` だけがスロット衝突で先のフローを Expire（`pending` へ退避）することである。スロット番号はキーのバイト列から `src/flow.rs` と同じハッシャで求める。

### 5.8 RFC 5103 との照合結果（2026-12-28）

| 節 | 要件 | 強さ | 判定 | 現状 |
| --- | --- | --- | --- | --- |
| 4 | source / destination の方向キーで Biflow の向きを定める | 定義 | ○ | `pairs.rs` の 6 対。MAC の対は 56 / 57（softflowd 互換）で、80 / 81 は未対応 |
| 4 | 方向キーを持たないレコードに Reverse IE を含めない | MUST NOT | ○ | `compile.rs` は方向キーのない Reverse IE をエラーにする（WP6a） |
| 4 | そのような不正レコードを受信側で破棄・記録 | SHOULD | ○ | `collector` は source / destination の IE がない Biflow レコードを破棄し、ログに出す（WP6b） |
| 4 | 単方向では Reverse IE を含めない（カウンタのみは可） | SHOULD | △ | `unidirectional` ではカウンタ以外の Reverse IE も警告のみで値 0 になる |
| 5.1 | 開始側を Source とする | SHOULD（必要な場合） | ○ | `bidirectional` は最初のパケットの側。Active timeout 後は次のパケットの側になる |
| 5.2 | 境界（Perimeter）の外側を Source とする | SHOULD（境界配置の場合） | ― | 指定する手段がない |
| 5.3 | 任意の方向は一貫させ、Active timeout 後も維持 | SHOULD | ○ | preset は値の小さい側を順方向にする |
| 6.1 | Reverse IE は Enterprise bit と PEN 29305 | 定義 | ○ | `export.rs`（単体テストあり） |
| 6.1 | 逆方向にできない IE の Reverse を送らない | MUST NOT | ○ | 識別子 IE、`paddingOctets`、`biflowDirection` は非対応 IE としてエラー（実行して確認） |
| 6.2 | enterprise-specific IE の逆方向は PEN 29305 の対象外 | 定義 | ○ | `ieEnterpriseNumber` は 0 と 29305 のみ |
| 6.3 | `biflowDirection`（IE 239） | MAY | ― | 未対応。方向の決め方は設定で帯域外に伝える |

時刻 IE と方向対の IE の Reverse を拒否するのは、RFC より厳しい本実装の制限である。

## 6. 残務一覧（進捗管理表＋詳細仕様）

実装完了ごとに表の `[ ]` を `[x]` にし、`Commit` 列へコミットハッシュを記入してください。

### 6.1 作業パッケージ進捗管理表

表の上から順を推奨実装順序とする。

| 状態 | WP | 内容 | 対象ファイル（主） | Commit |
| --- | --- | --- | --- | --- |
| [x] | 4a〜4h | IE 表・抽出・検査・テーブル・動的出力・preset 統合・切替 | `src/ie/`, `src/cache/layout/` | `9a82572` |
| [x] | R1 | `-R` Template 解釈・未知スキップ・セッション区別・連番飛び記録 | `src/collector.rs`, `src/capture.rs` | `65721ee`..`8f301be` |
| [x] | **WP0** | **高優先**: `src/config/mod.rs` 古い doc comment 更新、既存 `get_*` / `set_*` 命名整理 | `src/config/mod.rs`, `src/exporter/`, `src/capture.rs` | `f76197c` |
| [x] | **WP1a** | 段階 4i 改: 旧経路の `src/compat/` 隔離（`--features softflowd_compat`） | `Cargo.toml`, `src/compat/`, `src/flow.rs`, `src/expire.rs` | `b563d91f3a8a021310201ed7e2d2382b72ae5358` |
| [x] | **WP1b1** | Preset の Cache Layout を固定フローテーブルと同じ挙動にする | `src/cache/layout/` | `4df50251f245ed3797d8bbc46cbe74a7158b0cbb` |
| [x] | **WP1b2** | カウンタの `u64` 化と水準値（`counterWatermark`）による Expire | `src/cache/layout/`, `yang/rsoftflowd.yang` | `85ba1a3be5d99f8c86fd720260f769b975878bef` |
| [x] | **WP1c1** | Layout 経路の NetFlow v1 / v5 出力 | `src/exporter/` | `b4b2b24`, `e8c2dd7` |
| [x] | **WP1c2** | 旧経路との比較テスト（6.5 節 c1〜c8） | `tests/` || `6329c17` |
| [x] | **WP1d** | Layout 経路の ntopng 出力 | `src/exporter/` || `91e182d` |
| [x] | **WP1e1** | NetFlow v9 時刻 IE 拒否テスト | `tests/cli_config.rs` || `a0e522e` |
| [x] | **WP1e2** | `flow_lookup`（`tree`/`hash-tree`/`hash`）実装 | `src/cache/layout/`, `src/config/`, `yang/rsoftflowd.yang` || `f5b9b4d` |
| [x] | **WP1f1** | 本体は常に `LayoutRun` を使う | `src/bin/` || `1e8fe30` |
| [x] | **WP1f2** | 固定フローテーブルの出力と期限切れ処理を `src/compat/` に隔離 | `src/compat/` || `420f74d` |
| [x] | **WP1f3** | `FlowTracker` から `FlowTrackParameters` を分離 | `src/flow.rs`, `src/stats.rs`, `src/capture.rs` || `386f01a` |
| [x] | **WP2** | RFC 6728 UML に沿ったディレクトリ分離（`export.rs`, `run.rs`, `observation_point`） | `src/cache/layout/`, `src/exporter/`, `src/cache/` | |
| [x] | **WP3** | IANA IE レジストリの `2026-12-01` 版への更新 | `src/ie/table.rs`, `scripts/gen_ie_table.py` | `18e005044f10bcef328848f6bdc1b818aa2953be` |
| [x] | **WP4a** | `ntopng` の YANG 拡張定義（`extendedVersion`、`when`、`generated.rs`） | `yang/rsoftflowd.yang`, `src/config/generated.rs` | `a0606bea311e7e85a12dd7600b4e4d40ca790369` |
| [x] | **WP4b1** | `--config` の `ipfixVersion` 1 / 5（`cacheLayout` あり・なし） | `src/config/`, `src/exporter/` || `e8c2dd7` |
| [x] | **WP4b2** | `--config` の `extendedVersion`（ntopng） | `src/config/` || `a39f927`, `66bc23d` |
| [x] | **WP5** | `-R` 小改善（未知 IE のログ出力 MUST、受信 `SO_RCVBUF` 拡大） | `src/exporter/psamp.rs`, `src/capture.rs`, `src/netsock.rs` | `3703b2c` |
| [x] | **WP6a** | RFC 照合で判明した不適合の修正（RFC 5103 の方向キー、PSAMP 受信の 6.1.9 下位ビット） | `src/cache/layout/compile.rs`, `src/exporter/psamp.rs` || `7c55c94`, `c936264` |
| [x] | **WP6b** | `collector` の方向キーなし Biflow の破棄、IE 154 / 155 の下位ビット | `src/collector.rs` || `882b458` |
| [x] | **WP7** | `preset.rs` の YANG `default` 値化（`*_or_default()` 統一） | `yang/rsoftflowd.yang`, `src/cache/layout/preset.rs` || `4d1320c` |
| [x] | **WP8a** | 段階 5: 1 Cache → 複数 ExportingProcess（B6） | `src/config/`, `src/cache/run.rs`, `src/exporter/process.rs` | |
| [x] | **WP8b** | 段階 5: 複数 Cache・複数 SelectionProcess（B1, B2, B4, B5, E8） | `src/config/`, `src/bin/rsoftflowd.rs`, `src/cache/run.rs`, `src/capture.rs` | |
| [x] | **WP9** | 段階 6: 複数 ObservationPoint（B3, B7, C2） | `src/config/`, `src/observation_point/`, `src/bin/rsoftflowd.rs` | |
| [x] | **WP10a** | `-R` の YANG `collectingProcess`（`udpCollector`）と `receiveBufferSize` | `yang/rsoftflowd.yang`, `src/config/`, `src/netsock.rs` || `9abb020` |
| [ ] | **WP10** | 段階 7: `immediateCache`（PSAMP 統合）・`permanentCache`・Options 等 + `--collector` の YANG `collectingProcess` マッピング（H1） | `yang/rsoftflowd.yang`, `src/cache/`, `src/collector/`, `src/exporter/` | |
| [ ] | **WP11** | 後回し: RFC 7011 トランスポート拡張（SCTP 再接続 / PMTU / TLS・DTLS (`rtc-dtls`) / PR-SCTP） | `Cargo.toml`, `src/exporter/`, `src/netsock.rs` | |
| [ ] | **WP12** | 将来構想: IPFIX over QUIC（`draft-llg-opsawg-ipfix-over-quic`）サポート | `yang/rsoftflowd.yang`, `src/exporter/`, `src/collector/` | |
| [ ] | **WP13** | 将来構想: XDP (`aya`) によるパケット処理の高速化 | `src/selector/`, `src/observation_point/` | |

共通ルール:
- ソース先頭に `// SPDX-License-Identifier: BSD-2-Clause` と Copyright 行を付ける。
- `#![forbid(unsafe_code)]` を維持する。
- コード変更後は必ず `cargo fmt`、`cargo clippy --all-targets -- -D warnings`、`cargo test` を実行する。
- 1 件 1 修正の小さな差分にする。

### 6.2 WP0: `src/config/mod.rs` 文書更新 & `get_*` / `set_*` 命名整理（高優先）

- **状態**: `[x]` / **Commit**: `f76197c`
- **作業 1（`src/config/mod.rs` doc comment 更新）**:
  - モジュール先頭（L4〜24）の古い記述（「`goflowd.yang`」「`Of its settings, rsoftflowd uses the Selection Process so far`」「`pyang ... yang/goflowd.yang`」）を、現在の `rsoftflowd.yang`・`scripts/gen_config.sh`・ObservationPoint / SelectionProcess / Cache / ExportingProcess 対応状況に合わせて更新する。
- **作業 2（Rust API Guidelines C-GETTER 等に沿った命名整理）**:
  - 優先順位は ① YANG からの生成、② Rust API Guidelines、③ softflowd の名前を可能な限り維持。C 版と同じ名前の `get_interface_mac` も改名し、元の名前は rustdoc の `Original:` に残す。
  - 対象箇所（`src/` 内 grep 確認済み）:
    - `src/exporter/export_common.rs`: `pub fn get_pkts_until_template()` → `pub fn pkts_until_template()`
    - `src/exporter/mod.rs`: `pub fn get_active_now()` → `pub fn active_now()`
    - `src/capture.rs`: `pub fn get_interface_mac()` → `pub fn interface_mac()`
  - `set_*` 関数（`set_pkts_until_template`, `set_if_index`, `set_source_port`, `set_flow_lookup`, `set_datalink`）については、setter として `set_` 自体は Rust API Guidelines 上許容されるため、引数・責務が不自然なものがないかのみ点検し、getter 側の `get_` 接頭辞をすべて除去する。
- **受け入れ条件**: `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test` が通ること。

### 6.3 WP1a: 段階 4i（改）— 旧経路の `src/compat/` 隔離と `--features softflowd_compat`

- **状態**: `[x]` / **Commit**: `b563d91f3a8a021310201ed7e2d2382b72ae5358`
- **対象**: `Cargo.toml`, `src/lib.rs`, `src/compat/mod.rs`（新規）, `src/flow.rs`, `src/expire.rs`, `src/exporter/export.rs`, `src/exporter/export_common.rs`, `src/exporter/export_fixed.rs`, `src/exporter/export_template.rs`, `src/capture.rs`, `src/bin/rsoftflowd.rs`。
- **手順**:
  1. `Cargo.toml` `[features]` に `softflowd_compat = []` を追加（`default` には含めない）。
  2. `src/compat/mod.rs` を作成し、`#[cfg(feature = "softflowd_compat")]` の下へ旧固定フローテーブル・旧期限切れ・旧テンプレート固定エクスポート経路を移動する。
  3. 既定ビルド（feature なし）で共有されている定数・型（`ExpiryKey`, `ExpiryReason`, `ExpireMode`, `FLOW_END_REASON_*`, `FlowTrackParameters`, `TimeVal`, `NetflowTarget`, `v9_sequence` カウンタ、`ipfix_idle_templates` 等）は `src/common.rs`・`src/cache/queue.rs`・`src/exporter/` の共通モジュールに残す。
  4. `src/bin/rsoftflowd.rs` で feature 無効時に旧経路・旧一致テストを `#[cfg(feature = "softflowd_compat")]` で制御する。
- **受け入れ条件**: `cargo test`（feature なし）と `cargo test --features softflowd_compat` の双方が警告ゼロで通ること。
- **実施内容と残り**: 固定 Template の NetFlow v9 / IPFIX エクスポータを `src/compat/` に移した（バイナリは v9 / IPFIX を Cache Layout で出力するため到達しない）。固定フローテーブルと期限切れ処理は、NetFlow v1 / v5（既定）と ntopng がまだ使うため、既定ビルドに残す。これらを移すには、先に Layout 経路の v1 / v5 / ntopng 対応が必要である。
- **残りの作業**: 固定フローテーブルの隔離は WP1b〜WP1f（6.4〜6.8 節）で行う。

### 6.4 WP1b1: Preset の Cache Layout を固定フローテーブルと同じ挙動にする

- **状態**: `[x]` / **Commit**: `4df50251f245ed3797d8bbc46cbe74a7158b0cbb`

#### WP1b〜WP1f 共通の方針

- フローの追跡は、すべての出力形式で `LayoutFlowTable` と Preset の Cache Layout を使う。違いは Encoder だけにする。
- `LayoutRun` の Encoder を `enum`（`Template`: v9 / IPFIX、`Fixed`: v1 / v5、`Ntopng`）にする。`-M` の `LayoutExportWorker` も同じ `enum` を受け取る。
- v1 / v5 / ntopng は Template を持たないので、`LayoutFlow` から固定の構造体 `FlowRecord`（両側のアドレス、ポート、ToS、TCP フラグ、オクテット、パケット、プロトコル、VLAN、MAC、開始・最終時刻）を取り出す関数を 1 つ作り、両方の Encoder が使う。
- 出力形式は、コマンドラインの `-v` のほか、YANG の `ipfixVersion`（1 / 5 / 9 / 10）と、`ipfixVersion: 0` + `extendedVersion: "ntopng"` で指定できる（WP4b）。`cacheLayout` と組み合わせてもよい。フローのキーと集約は `cacheLayout` に従い、v1 / v5 / ntopng は固定の項目のうち Layout にあるものを出力し、ないものは 0 にする。
- 新しいコードは `src/exporter/fixed.rs`、`src/exporter/record.rs`（`FlowRecord`）に置き、`ntopng.rs` は `FlowRecord` を受け取るように変える。WP2 より先に実施し、WP2 の移動先（`src/exporter/`）に最初から置く。
- softflowd は過去の実装なので、好ましくない挙動までは合わせない。

#### 変更内容

| 項目 | 方針 | 現状と対応 |
| --- | --- | --- |
| MPLS ラベル | ラベルの段数と値をキーにする（固定フローテーブル・C 版と同じ） | Preset はキーにしていない。出力しない内部キーを Preset にだけ追加する。`--config` は Layout のキー指定に従う |
| 大きいフロー | WP1b2 で水準値による Expire にする（5.5 節） | WP1b1 の時点では、上限を超えるときだけ Expire する |
| `dump-flows` | 固定フローテーブルと同じ書式（アドレス、ポート、TCP フラグ、flow label、VLAN、MAC） | Preset はキーを 16 進で表示している。Preset では同じ書式にする |
| `-F hash` | 対応済み（WP1e2） | ― |

#### テスト方法

共通: 単体テストは `ParsedPacket` をコードで作り、時刻を固定して（`param.adjust_time` と `last_packet_time`）実行する。バイナリの確認は、pcap を `-r` で読み、`-d` の統計（`Flows expired`、`flows exported`）を比べる。

| # | 対象 | 入力 | 期待する結果 |
| --- | --- | --- | --- |
| b1 | MPLS の値 | 同じ 5-tuple で、ラベル 100 と 200 の 2 パケット | 2 フロー |
| b2 | MPLS の段数 | ラベルなし、1 段、2 段 | 3 フロー |
| b3 | MPLS の逆方向 | 同じラベルの往復 | 1 フロー、両側に 1 パケット |
| b4 | `--config` への非影響 | MPLS をキーにしない Layout で b1 | 1 フロー |
| b5 | $2^{31}$ 超 | オクテットのカウンタを $2^{31}$ 超にして 1 パケット追加 | 期限切れにならない |
| b6 | $2^{32}-1$ の境界 | ちょうど $2^{32}-1$ になるパケット、次の 1 パケット | 1 件目は同じフロー。2 件目で期限切れになり、新しいフローは 2 件目だけを数える |
| b7 | `dump-flows` の書式 | IPv4 の往復、IPv6（flow label あり）、ICMP、`-T ether` | 固定フローテーブルの `render_dump_flows()` と同じ文字列（`expires_in` の秒数を除く） |

実行: `cargo test`、`cargo test --features softflowd_compat`、`cargo clippy --all-targets -- -D warnings`。

- **受け入れ条件**: b1〜b7 が通る。`--config` の既存テストは変わらない。

#### WP1b2: カウンタの `u64` 化と水準値による Expire

- **状態**: `[x]` / **Commit**: `85ba1a3be5d99f8c86fd720260f769b975878bef`
- WP1c より先に実施する。判定の仕様は 5.5 節。
- `yang/rsoftflowd.yang` の Cache に `leaf counterWatermark`（`uint8`、範囲 1〜100、単位 percent、`default 99`）を追加し、`scripts/gen_config.sh` で再生成する。Preset も `*_or_default()` でこの既定値を使う。
- `README.md` / `README.ja.md` の「C 版との違い」の大きいフローの行を更新する。
- **テスト**: (g1) 4 オクテットで、99% の水準値ちょうどは継続し、超えたパケットを含めて Expire する。(g2) 50 で $2^{31}$ ちょうどは継続し、$2^{31}+1$ で Expire する。(g3) 100 では上限を超えるときだけ Expire する。(g4) 長さ 1 と 8 でオーバーフローしない。(g5) 0 と 101 は起動エラー。b5 と b6 はこの仕様に合わせて直す。
- **受け入れ条件**: g1〜g5 が通る。

### 6.5 WP1c: Layout 経路の NetFlow v1 / v5 出力

- **状態**: WP1c1 `[x]`, WP1c2 `[x]` / **Commit**: `b4b2b24`
- **実装（WP1c1）**: `maxPacketSize` と `--max-l4-payload-size` は `FixedEncoder` に直接渡し、`maxPacketSize` を優先する。0 は未指定と同じ。
- **カウンタ**: v1 / v5 では、オクテット・パケットの上限 `limit` を `u32::MAX` 以下にし、水準値も同じ `limit` から求める（5.5 節）。32bit を超える前に Expire する。
- **項目**: `cacheLayout` にある項目（キー・非キー）を出力し、ないものは 0 にする。
- ヘッダは `export_build_flow_header()` を共用する（v5 の `flow_sequence` は `flows_exported`、sampling は `0x4000 | rate`）。
- IPv6 のフローは出力しない。パケットのある方向ごとに 1 レコードとする。`nextHop`、AS、mask は 0。
- **レコード数の上限**: YANG の `udpExporterParameters` にある `maxPacketSize`（最大 IP パケット長、RFC 6728）を使う。コマンドラインの `--max-l4-payload-size` は L4 ペイロード長で意味が異なるため、既存オプションとの互換性のために IP ヘッダ長（IPv4: 20、IPv6: 40）と UDP ヘッダ長（8）を加算して `maxPacketSize` に読み替える。`maxPacketSize` が未指定または 0 のときの規定値は v1 が 24、v5 が 30（v5 の 30 件は 1464 オクテットで、IPFIX の既定のペイロード長 1428 を超えるが、v1 / v5 の既定には適用しない）。`maxPacketSize` が規定値のサイズを満たさない場合は、`max_l4_payload = maxPacketSize - (IPヘッダ長 + UDPヘッダ長)` として `min(規定値, floor((max_l4_payload - ヘッダ長) / 48))`（最小 1）に内包する Flow Record 数を減らす。NetFlow のヘッダ長は v1 が 16、v5 が 24。
- 旧経路とのバイト単位の一致は求めない。コレクタで受けて、同じフロー情報になればよい。
- `records_sent`、`flows_exported`、`flows_dropped`、`packets_sent` を数える。`-l` の宛先選択は `export_fixed.rs` と同じにする。

#### テスト方法

`--features softflowd_compat` の結合テストで、同じ pcap（コードで生成）を旧経路と新経路に通す。出力したデータグラムを `src/collector.rs` のデコーダで読み、次のように正規化して比べる。

- 比べる項目: アドレス、ポート、プロトコル、ToS、TCP フラグ、オクテット、パケット、開始・終了時刻、入力・出力インターフェース。
- 比べない項目: メッセージの区切り方、レコードの順序、ヘッダの時刻と連番。
- 正規化: レコードを（アドレス、ポート、プロトコル、開始時刻）で並べ替える。

| # | 入力・条件 | 確認すること |
| --- | --- | --- |
| c1 | TCP / UDP の往復と片方向 | レコードの集合が一致する |
| c2 | ICMP | type / code が宛先ポートに入り、一致する |
| c3 | `-T` の各レベル、VLAN、MPLS、`-H` | 一致する（MPLS はレコード数も一致する） |
| c4 | IPv4 と IPv6 の混在 | IPv6 は出力されず、IPv4 は一致する |
| c5 | 70 フロー | 1 データグラムは v1 が 24 件以下、v5 が 30 件以下で、合計が一致する |
| c6 | `--max-l4-payload-size 512`（または相当する `maxPacketSize`） | v1 / v5 とも 10 件以下（(512 - ヘッダ長) / 48）で、合計が一致する |
| c7 | `-s 10`（v5） | ヘッダの sampling が `0x400a` |
| c8 | 2 回に分けた送出 | 2 通目の `flow_sequence` が、それまでの送出フロー数になる |

- **実装（WP1c2）**: `tests/layout_fixed_match.rs`。デコーダで正規化する代わりに、48 オクテットのレコードを並べ替えてそのまま比べる（上の比較項目をすべて含む）。
- **既知の差**: 固定フローテーブルは最初のパケットの ToS だけを持ち、逆方向のレコードは 0 になる。Layout 経路はその方向の ToS を出す。テストで固定する。
| c9 | `-l` で 2 宛先 | 全レコードが欠けも重複もなく届く |

手動確認: `rsoftflowd-collector` を起動し、`rsoftflowd -r sample.pcap -v 1`（および `-v 5`）の出力を表示して、件数と値を確認する。

- **受け入れ条件**: c1〜c9 が通る。

### 6.6 WP1d: Layout 経路の ntopng 出力

- **状態**: `[x]` / **Commit**: `91e182d`
- TLV の項目と順序は現在の `add_tlv_flow()` のままにする。IPv4 / IPv6 の両方を出力する。
- VLAN と MAC は、`-T vlan` / `-T ether` のときだけ出力する。
- **実装**: `LayoutRun::ntopng()` は IPFIX の Preset の項目を持つ Layout を使う。カウンタは 4 オクテットで、5.5 節の水準値で Expire する。比較テストは `tests/layout_ntopng_match.rs`。
- **既知の差**: `-T vlan` / `-T ether` で、固定フローテーブルは方向ごとの VLAN をキーにするため 2 方向が別のフローになる。Layout 経路は 1 フローにまとめ、`DST_VLAN`（59）は 0 になる。

#### テスト方法

- d1: `FlowRecord` と、同じ内容の固定テーブルの `Flow` から TLV ペイロードを作り、バイト単位で比べる（IPv4、IPv6、VLAN、MAC、片方向）。
- d2: ZMQ の受信ソケットをテスト内に作り、pcap を `-v ntopng` で処理して、受信した件数と内容を確認する。
- 実行: `cargo test --features softflowd_compat`。
- **受け入れ条件**: d1、d2 が通る。

### 6.7 WP1e1 / WP1e2: NetFlow v9 時刻 IE 拒否テスト確認＆ `flow_lookup`（`tree`/`hash-tree`/`hash`）実装

- **状態**: `[x]` / **Commit**: `a0e522e`, `f5b9b4d`
- **NetFlow v9 時刻 IE**: `--config` で `ipfixVersion: 9` と IE `150..=157` を組み合わせたときに起動エラーになることをテストで固定する（5.6 節）。
- **`flow_lookup`**:
  - `yang/rsoftflowd.yang` に `flowLookup`（`tree`, `hash-tree` [default], `hash`）を追加し、`scripts/gen_config.sh` で再生成する（`hash+tree` エイリアスは不要）。
  - `tree` と `hash-tree` は Rust の `HashMap` を使う。`HashMap` はハッシュ値の衝突を内部で解決し、別のキーが同じフローになることはないので、衝突による期限切れはない。
  - `hash` は `src/flow.rs` のスロット方式を流用する（5.7 節）。スロット数の計算を両方の表から使える関数にし、Layout の表にもスロット表を持たせる。新しいキーのスロットに別のキーのフローがあれば、そのフローを期限切れにする（理由は Collision、`flowEndReason` は lack of resources）。

#### テスト方法

- e1: `ipfixVersion: 9` と IE 150〜157 の各組み合わせが起動エラー、IE 21 / 22 は成功する。
- e2: スロット数を 1 にできるテスト用の入口を作り、異なる 2 キーを入れる。`hash` は 1 件目が期限切れになり、`tree` / `hash-tree` は 2 フローになる。
- e3: 同じキー（逆方向を含む）の 2 パケットは、`hash` でも期限切れにならない。
- e4: 3 モードが `--config` と `-F` の両方で指定できる。
- **受け入れ条件**: e1〜e4 が通る。
### 6.8 WP1f: 切り替えと固定フローテーブルの隔離

- **状態**: WP1f1 `[x]`, WP1f2 `[x]`, WP1f3 `[x]` / **Commit**: `_______`
- **WP1f1**: `Option<LayoutRun>` をなくした。PSAMP はパケットをそのまま出力するので、表は空のままになる。`FlowTracker` はパラメータと統計のために残っている（WP1f3 で分離する）。
- **WP1f2**: `send_flows()`、固定テーブルの出力・期限切れ・パケット処理・出力スレッドを `src/compat/` に移し、そのテストも `softflowd_compat` のときだけビルドする。元のモジュールパスは `softflowd_compat` で再公開する。`Flow`、`FlowTracker`、固定テーブルの統計表示は WP1f3 で扱う。
- **WP1f3**: 本体は `FlowTrackParameters`（`flow_lookup` を追加）だけを持つ。`FlowTracker` と固定テーブルの統計は `src/compat/` に移した。`Flow` は出力と書式の関数が使うため `common.rs` に残る。
- 前提は WP1b〜WP1e。
- `rsoftflowd` は常に `LayoutRun` を作り、`Option<LayoutRun>` と `None` の分岐をなくす。
- `FlowTracker` から `FlowTrackParameters` を分離し、`FlowTracker`、`expire.rs` の固定テーブル用の処理、`export_fixed.rs`、`send_flows()` を `src/compat/` に移す。
- 旧経路との比較テストは `softflowd_compat` に残す。

#### テスト方法

- f1: `cargo test` と `cargo test --features softflowd_compat` を実行する。
- f2: `-v 1 / 5 / 9 / 10 / psamp / ntopng` の各形式で pcap を処理し、切り替え前後でコレクタが受けるフロー情報を c と同じ正規化で比べる。意図した差（$2^{31}$ の扱い）は記録する。
- f3: 制御ソケット（`statistics`、`dump-flows`、`delete-all`、`shutdown`）と `-M` の動作を確認する。
- f4: 大きい pcap で、処理時間（3 回の中央値）と最大常駐メモリ（`/usr/bin/time -v`）を切り替え前後で比べ、結果を記録する。
- **受け入れ条件**: f1 が警告なしで通り、f2 と f3 に意図しない差がない。

### 6.9 WP2: RFC 6728 UML に従うディレクトリ分離

- **状態**: `[x]` / **Commit**: `_______`
- **手順**:
  1. `src/cache/layout/export.rs` を `src/exporter/layout.rs` へ移動し、`src/exporter/mod.rs` で公開する。
  2. `src/cache/layout/run.rs` を `src/cache/run.rs` へ移動し、`src/cache/layout/` は `compile.rs`, `extract.rs`, `pairs.rs`, `table.rs`（＋縮小中の `preset.rs`）のみにする。
  3. `src/capture.rs` の pcap / offline 入力初期化部を `src/observation_point/` へ切り出す（段階 6 の複数入力への布石）。
- **受け入れ条件**: `src/cache/layout/` から `crate::exporter` への直接依存が消滅し、全テストが通ること。
- **実装**: `preset_encoder()` も `src/exporter/layout.rs` へ移した。入力の初期化は `src/observation_point/mod.rs`（`capture.rs` は `setup_packet_capture()` などを再公開する）。

### 6.10 WP3: IANA IE レジストリ更新（`2026-12-01` 版）

- **状態**: `[x]` / **Commit**: `18e005044f10bcef328848f6bdc1b818aa2953be`
- **手順**:
  1. `https://www.iana.org/assignments/ipfix/ipfix.xml`（最終更新 **2026-12-01**）を取得。
  2. `python3 scripts/gen_ie_table.py ipfix.xml` を実行し、`src/ie/table.rs` を再生成。
  3. 2019-07-25 版からの型・名前・status 変更差分を確認し、`cargo test`（件数・往復・`filterMatch` 39 件検査）を通す。
- **受け入れ条件**: `src/ie/table.rs` 先頭の `updated` 日付が `2026-12-01` になり、全テストが通る。

### 6.11 WP4a: `ntopng` の YANG 拡張定義（`extendedVersion`）

- **状態**: `[x]` / **Commit**: `a0606bea311e7e85a12dd7600b4e4d40ca790369`
- **YANG 1.1 の制約（RFC 7950 §7.17）**: `grouping commonExporterParameters`（`ietf-ipfix-psamp.yang` L1032）自体は直接 `augment` のターゲットにできない。そのため、既存の `layoutExtension` と同じパターンで `grouping commonExporterExtension` を作り、`commonExporterParameters` を `uses` している **`udpExporter`, `tcpExporter`, `sctpExporter` の 3 コンテナ**に `augment` する。
- **排他・併用制約の設計（`extendedVersion` と `ipfixVersion != 0`）**:
  - `ipfixVersion` は `ietf-ipfix-psamp.yang` 側に定義されているため、以下のいずれかを採用する（**案 A を推奨**）:
    - **案 A（推奨・RFC 6728 スキーマ互換維持）**: `leaf extendedVersion`（`type string`, `default "ntopng"`）を上記 3 コンテナへ `augment` し、`ipfixVersion != 0` なのに `extendedVersion` が明示指定（`Some`）された場合を **起動時エラー** とする（あわせて YANG 側にも `when "../ipfix:ipfixVersion = 0"` を記述して標準ツール互換性も確保）。
    - **案 B（YANG `choice` 化）**: `deviation` で標準の `ipfixVersion` を `not-supported` にした上で、独自 `choice versionChoice`（`case standardVersion { leaf ipfixVersion }` / `case extendedVersion { leaf extendedVersion }`）を定義する。ただし標準 `ietf-ipfix-psamp.yang` の JSON パス構造と乖離する点に注意。
- **案 A の YANG 定義（`yang/rsoftflowd.yang`）**:

```yang
  grouping commonExporterExtension {
    description
      "Parameters that rsoftflowd adds to commonExporterParameters
       (udpExporter, tcpExporter, and sctpExporter).";
    leaf extendedVersion {
      when "../ipfix:ipfixVersion = 0";
      type string;
      default "ntopng";
      description
        "Name of the non-standard export format used when ipfixVersion
         is 0.  If ipfixVersion is 0 and extendedVersion is \"ntopng\",
         rsoftflowd exports in the ntopng format.  Must not be set when
         ipfixVersion is non-zero.";
    }
  }

  augment "/ipfix:ipfix/ipfix:exportingProcess/ipfix:destination/"
        + "ipfix:DestinationParameters/ipfix:udpExporter/ipfix:udpExporter" {
    uses commonExporterExtension;
  }
  augment "/ipfix:ipfix/ipfix:exportingProcess/ipfix:destination/"
        + "ipfix:DestinationParameters/ipfix:tcpExporter/ipfix:tcpExporter" {
    uses commonExporterExtension;
  }
  augment "/ipfix:ipfix/ipfix:exportingProcess/ipfix:destination/"
        + "ipfix:DestinationParameters/ipfix:sctpExporter/ipfix:sctpExporter" {
    uses commonExporterExtension;
  }
```

- **実装手順**:
  1. `yang/rsoftflowd.yang` を編集し、`scripts/gen_config.sh` で `src/config/generated.rs` を再生成する。
  2. `src/config/apply.rs` の `apply_exporter()` で:
     - `ipfixVersion == Some(0)` かつ `extended_version_or_default() == "ntopng"` のとき ntopng（`0x7fff0001`）を選択。
     - `ipfixVersion == Some(0)` で `extendedVersion` が `"ntopng"` 以外ならエラー。
     - `ipfixVersion != Some(0)`（省略時 default 10 を含む）で `extendedVersion.is_some()` ならエラー。
     - 複数宛先間で `extendedVersion` が異なる場合はエラー。
- **`must` ではなく `when` を使う理由**: `extendedVersion` は `default` を持つため、`must` は省略時の既定値にも適用され、`ipfixVersion` が 10（省略時を含む）の設定をすべて拒否する。`when` なら条件が偽のとき既定値は有効にならず、明示指定だけがエラーになる。
- **`pyang-rust` の `when` 検査（検討）**: 現状の `validate()` は `when` を検査しないため、上記の `apply.rs` の検査が必要である。`pyang-rust` 側には、XPath 全体ではなく `../兄弟leaf = 定数` の形に限った `when` 検査の追加を検討する（兄弟 leaf の省略時は `default` 値で評価し、未対応の式はこれまでどおり「検査しない」一覧に出す）。
- **受け入れ条件**: `generated.rs` がエラーなく生成される。`ipfixVersion: 0` で `extendedVersion` が省略または `"ntopng"` なら ntopng が選ばれ、`"unknown"` や `ipfixVersion` が 0 以外での明示指定がエラーになる単体テストが通る。
- **WP4a の範囲**: YANG の定義、`when`、`generated.rs` の再生成まで（完了）。上記のうち `apply.rs` の検査と出力への接続は WP4b で行う。

#### WP4b: `--config` で v1 / v5 / ntopng を指定する

- **状態**: WP4b1（1 / 5）`[x]`, WP4b2（ntopng）`[x]` / **Commit**: `e8c2dd7`, `a39f927`, `66bc23d`
- 前提は WP1c、WP1d。
- `ipfixVersion` が 1 / 5 なら NetFlow v1 / v5、0 で `extendedVersion` が `"ntopng"`（省略時を含む）なら ntopng を出力する。9 / 10 は現状どおり。
- `ipfixVersion` が 0 で `extendedVersion` が未知の値、または宛先間で値が異なる場合は起動エラーにする。ntopng 出力は通常ビルドに含まれる（`ntopng` feature は廃止）。送信は pure Rust の `zeromq` crate（`src/exporter/zmq_pub.rs`。専用スレッドで tokio を動かし、切断時は再接続し、終了時は 300 ms 待つ）。テストの受信側は標準ライブラリだけで書いた ZMTP 3.0 の SUB（`tests/common/zmtp.rs`）で、libzmq は使わない。
- `unsupported.rs` の `extendedVersion` の拒否を外す。
- **テスト**: `--config` で 1 / 5 / 0 を指定し、`cacheLayout` あり・なしのそれぞれで、コレクタ（ntopng は ZMQ の受信側）が受ける値を確認する。上の各エラーもテストする。

### 6.12 WP5: `-R` 小改善（未知 IE ログ出力 & `SO_RCVBUF` 拡大）

- **状態**: `[x]` / **Commit**: `3703b2c`
- **作業 1（未知 IE のログ出力: RFC 7011 §9, MUST）**:
  - `-R` で受信した Data Record 内に、PSAMP 展開で使わない／理解できない IE が含まれていた場合、現在は黙ってスキップしているため、ログ（重複抑止または Template 受信単位/初回ログなど過度に出過ぎない配慮を含め）に記録する。
- **作業 2（`SO_RCVBUF` 拡大）**:
  - `-R` 受信ソケットの `SO_RCVBUF` を `collector` と同様に 4 MiB 目安へ引き上げ、上限 1428B・120 通連続送信で 90 件しか取り込めないバースト欠落を緩和・解消し、連続送信テストで検証する。

### 6.13 WP6: RFC 照合で判明した不適合の修正

- **状態**: WP6a（`compile.rs`、`psamp.rs`）`[x]`、WP6b（`collector.rs`）`[x]` / **Commit**: `7c55c94`, `c936264`, `882b458`
- `compile.rs`: Reverse IE があり方向キー（`pairs.rs`）がキーに 1 つもない Layout をエラーにする。
- `psamp.rs`: `observationTimeMicroseconds` の Fraction 下位 11bit を `0x7ff` で落としてから換算する（nanoseconds は変えない）。
- `collector.rs`: 方向キーを持たない Biflow レコードの破棄とログ、IE 154 / 155 の下位ビットを落とす（RFC に従い、C / C++ 版の出力との違いは許容する）。
- **受け入れ条件**: それぞれの単体テストが通り、`unidirectional` / `bidirectional` の既存テストが変わらず通る。

### 6.14 WP7: `preset.rs` の YANG `default` 値化

- **状態**: `[x]` / **Commit**: `4d1320c`
- **手順**: `src/cache/layout/preset.rs` 内のハードコード既定値を `generated.rs` の `*_or_default()` 呼び出しへ置き換える。不足する既定値は `yang/rsoftflowd.yang` に追加して `scripts/gen_config.sh` で生成する。
- **受け入れ条件**: `preset.rs` の既定値が `generated.rs` の `*_or_default()` 経由になり、preset の出力が変更前とバイト単位で一致する。
- **実装**: `Settings` の値は `*_or_default()` から取る。`yang/rsoftflowd.yang` への追加はない。`zero_missing_keys`（固定フローテーブルと同じ動作）とフィールド長は Preset 固有の値で、モデルの leaf ではないためコードに残す。

### 6.15 WP8: 段階 5（複数 Cache・複数 ExportingProcess: B4〜B7, E8）

#### WP8a: 1 Cache → 複数 ExportingProcess（B6）

- **状態**: `[x]` / **Commit**: `_______`
- Cache の `exportingProcess` の参照順に、すべての ExportingProcess へ同じレコードを出力する。版（1 / 5 / 9 / 10 / ntopng）、プロトコル、`sourceIPAddress`、`exportMode`、Template の再送、`maxPacketSize` は ExportingProcess ごとに指定できる。1 つの ExportingProcess 内の宛先は、これまでどおり同じ値であること。
- 2 つ以上にするには `cacheLayout` が必要（`--config` なしの Preset の Layout は版ごとに異なるため）。
- 統計の `Flows exported`、パケット数、レコード数、送信失敗数は全 ExportingProcess の合計。期限切れフロー数は 1 回だけ数える。
- NetFlow v1 / v5 の ExportingProcess が 1 つでもあると、Cache のカウンタは 4 オクテットの水準値で Expire する（他の版の出力にも影響する）。

#### WP8b: 複数 Cache（B1, B2, B4, B5, E8）

- **状態**: `[x]` / **Commit**: `_______`
- ObservationPoint が参照する各 SelectionProcess は、すべてのパケットを独立に受け取る（直列につながない）。
- Cache ごとにフローテーブル、期限、カウンタ、ExportingProcess を持つ。`-s`、`Packets processed`、`Packets not selected` も Cache ごとになる。
- 1 つの Cache に入力する複数の SelectionProcess が同じパケットを選ぶと、その数だけ数える（起動時に警告）。
- 同じ ExportingProcess を複数の Cache が参照する場合、Cache ごとに別の Transport Session（別ソケット、別の連番と Template）になる。
- 2 つ以上の Cache では、すべての Cache に `cacheLayout` が必要（`-M` と `-v psamp` は使えない）。
- コマンドラインのオプションは、設定ファイルが上書きしない限り全 Cache に適用する。1 回に読むパケット数は、最小の `maxFlows` まで。
- `observationDomainId` による分離（B7）は、観測点が 1 つの間は起きないので WP9 で扱う。

### 6.16 WP9: 段階 6（複数 ObservationPoint: B3, B7, C2）

- **状態**: `[x]` / **Commit**: `_______`
- 観測点ごとに SelectionProcess の Selector を別々に作り、状態と統計を分ける（B3）。1 つの観測点の複数 `ifName` は、1 つの Selection Sequence を共有する。
- フロー表は (Cache, `observationDomainId`) ごとに持つ（B7）。`observationDomainId` がなければ 0。同じ Domain の観測点は同じフロー表を使う。
  - Domain ごとに ExportingProcess の Transport Session（ソケット、連番、Template）が分かれる。
  - `maxFlows` は Domain ごとに適用する（Cache 全体の上限ではない）。
  - Domain が 2 つ以上の場合、`-M` と `-v psamp` は使えない。
- 入力が 2 つ以上の場合、すべての観測点に `ifName` か `offlineFile` が必要で、混在はできない。複数の `offlineFile` は通常ファイルに限り、パケットの時刻順に読む（C2）。
- `ingressInterface` / `egressInterface`（どちらも受信インタフェースの番号）は、`cacheLayout` のフローキーにするとインタフェースごとに別のフローになる。非キーなら最初のパケットの値を出力する（Flexible NetFlow の `match` / `collect` と同じ）。`bidirectional` でキーにすると、別のインタフェースで受信した逆方向は別のフローになる。`offlineFile` を 2 つ以上読む場合の番号は 0。
- Options Data のインタフェース番号と名前は、フロー表への入力インタフェースが 1 つでなければ 0 / 空。
- 同じ観測点の `ifName` はデータリンク型が同じであること。`-H` の MAC アドレス自動検出は入力が 1 つの場合のみ。

### 6.17 WP10: 段階 7 & `collectingProcess` マッピング（E1, E4, G5, G9〜G12, H1）

- **状態**: `[ ]` / **Commit**: `_______`
- **WP10a `[x]`** (`9abb020`): `udpCollector` を 1 つ持つ `collectingProcess` を `-R` の入力にする（`localPort`、既定 4739。拡張 leaf `receiveBufferSize`、既定 4 MiB）。`observationPoint` の `ifName` / `offlineFile` とは併用できない。残り（`--collector`、アドレス、Template 管理など）はこの WP10 で扱う。
- **WP10b `[x]`**: `immediateCache`。パケットごとに 1 レコードを作り、次の走査で出力する。`cacheLayout` は必須で、`isFlowKey` と Reverse IE は指定できない。`maxFlows` と `-t` は使わない。統計の `Flows` はパケットのレコード数。
- **WP10b2 `[x]`**: PSAMP Packet Report として残る項目（RFC 5476）: `dataLinkFrameSize` / `dataLinkFrameSection` / `ip*PacketSection`、`filterHash` の `digestOutput`、`selectionSequenceId` と Report Interpretation。`-v psamp` の置換はその後。
- **WP10c `[x]`**: `permanentCache`。`exportInterval`（省略時 60 秒）ごとに、前回以降にパケットがあるフローを出力し、delta カウンタを 0 に戻す。`flowStart*` はフローの開始のまま、`flowEndReason` は 2（active timeout）。`cacheLayout` は必須で、`flowLookup: hash` はスロット衝突による期限切れをしない。カウンタが上限に達したフローは、削除せずにその時点で出力する。終了時と `expire-all` では全フローを出力して削除する。
- **ExportingProcess 残り**: `optionsTemplate*` と他の `optionsType`（G12）、画面の統計への Selector 統計の表示（D5）。`fallback`、`sendBufferSize`、`maxPacketSize`、`rateLimit` は実装済み。
- **`collectingProcess` マッピング（H1）**: `rsoftflowd.yang` の `deviation "/ipfix:ipfix/ipfix:collectingProcess"` を外し、`--collector` および `-R` の受信待受設定（アドレス・ポート・プロトコル・Observation Domain / Template 管理）を YANG 設定 `collectingProcess` に対応させる。

#### `collectingProcess`（WP10、H1）の設計案

`--collector` は受信した内容を表示するモード、`-R` は受信したパケットを計測の入力にする機能。

| 段階 | 内容 | 状態 |
|---|---|---|
| H1-1 | `rsoftflowd --collector --config FILE`（`rsoftflowd_collector` も同じ）で `udpCollector`（複数可）の `localPort`、`localIPAddress`、`receiveBufferSize` を読む。`-R` の `udpCollector` は `localIPAddress` に対応（1 個） | 未 |
| H1-2 | `templateLifeTime`、`optionsTemplateLifeTime`（既定 1800 秒）、`templateLifePacket`、`optionsTemplateLifePacket`。`--collector` と `-R` の両方 | 未 |
| H1-3 | `tcpCollector`（Template は接続ごと、Template Withdrawal を処理する） | 未 |

- `--collector` の設定ファイルは `collectingProcess` だけを読み、`observationPoint` などがあればエラー。`-p` / `-b` は警告を出して設定を優先し、`-t` と `--log-sequence-gaps` はコマンドラインで指定する。
- `localIPAddress` がなければ、すべてのアドレス（IPv4 と IPv6）で待ち受ける。コマンドラインの `--collector` の既定（127.0.0.1）は変えない。
- `--collector` なしの `--config` の `collectingProcess` は、これまでどおり `-R` の入力。
- 対象外: `sctpCollector` と `transportLayerSecurity`（WP11）、`fileReader`、`collectingProcess` の `exportingProcess`（中継）。

#### PSAMP Packet Report の残り（WP10b2）

RFC 5476 の要件と分割。`immediateCache`（WP10b）が前提。

| 段階 | 項目 | RFC 5476 | 状態 |
|---|---|---|---|
| 10b2-1 | パケット内容: `dataLinkFrameSection`（315）、`ipHeaderPacketSection`（313）、`ipPayloadPacketSection`（314）、`dataLinkFrameSize`（312） | 6.4.1 MUST | 済 |
| 10b2-2 | `selectionSequenceId`（301）、`digestHashValue`（326、`filterHash` の `digestOutput`） | 6.4.1 MUST | 済 |
| 10b2-3 | Report Interpretation: Selection Sequence、Selector、Selection Sequence Statistics（定期）、Accuracy | 6.5（前 3 つ MUST、Accuracy は 6.5.4 で SHOULD） | 済 |
| 10b2-4 | `mplsLabelStackSection`（316）、`mplsPayloadPacketSection`（317） | 6.4.1 の選択肢 | 済 |

出力レート制限（6.3 MUST）は `rateLimit`（WP10d）で対応済み。

設計:

- **Section**: `immediateCache` の `cacheLayout` にだけ指定できる。常に可変長（RFC 7011 7 章）で出力し、padding はしない（6.4.1 MUST NOT）。`ieLength` は切り出すオクテット数の上限で、省略時は 64、指定は 1〜9216（ジャンボフレーム）。ペイロード全体を既定では出さない（7 章）。
  - 実キャプチャで `-C` / `snapLength` がなければ、取り込み長を Section に必要な長さ（256 以上）にする。指定が短ければ警告する。
  - Message の上限（既定 1428、`--max-l4-payload-size` / `maxPacketSize`）に入らない分は切り詰める（レコードは破棄しない）。`dataLinkFrameSize` で元の長さが分かる。Ethernet フレーム全体（1518）を出すには上限を 1600 程度にする。UDP で経路の MTU を超えると IP フラグメントになるので（RFC 7011 10.3.3 節は避けるべきとする）、TCP かジャンボフレームを推奨する。
  - `dataLinkFrameSection` はリンク層の先頭から。データリンクがイーサネットでない入力ではエラー。
  - `ipHeaderPacketSection` は IP ヘッダの先頭から、`ipPayloadPacketSection` は IPv4 ヘッダ（オプション含む）/ IPv6 固定ヘッダの直後から。IP でないパケットと、データリンクが PPP / PFLOG の入力では長さ 0。
  - `mplsLabelStackSection` は MPLS ラベルスタックの先頭から（`ieLength` が足りればペイロードも含む。IANA の定義）、`mplsPayloadPacketSection` はボトムラベルの直後から。中が IP なら IP パケットの終わりまで、そうでなければ（pseudowire など）フレームの終わりまで。ラベルがないパケット、イーサネット / Linux cooked 以外の入力では長さ 0。ボトムの前で切れたスタックのペイロードは長さ 0。`sectionOffset` には対応しない（常に 0）。
  - 可変長の項目を持つ `cacheLayout` は、ほかの項目が 3 オクテット以上必要（RFC 7011 3.3.1 節の padding の条件）。NetFlow v1 / v5 / ntopng では出力されない。
  - `dataLinkFrameSize` は受信したフレームの長さ。
- **`selectionSequenceId`**: (観測点, SelectionProcess) ごとに、設定の順に 1 から割り当てる。`cacheLayout` に指定した場合だけ出力する。指定がない Packet Report は PSAMP の要件を満たさないので、起動時に警告する（Template を暗黙に変えないため、自動追加はしない）。
- **`digestHashValue`**: `digestOutput` が true の `filterHash` の値を、Selector の順に `cacheLayout` の `digestHashValue` の順へ入れる。Cache に入力する全 SelectionProcess の digest の数と、`digestHashValue` の数が一致しなければ設定エラー（6.4.1 MUST）。`immediateCache` 以外への入力も設定エラー。
- **Report Interpretation**（10b2-3）: 次の節。
- **`-v psamp`**: C 版互換のため、現状のまま残す（置換しない）。

#### Report Interpretation（10b2-3、RFC 5476 6.5 節）

- **対象**: `selectionSequenceId` を持つ `immediateCache` の、IPFIX の Exporting Process。NetFlow v9 / v5 / v1 / ntopng では出力しない。
- **Options Template ID**: 257 から（256 は既存の softflowd の Options、データは 512 から）。
- **送信**: `options` の設定がなくても自動で送る。`optionsType` は `selectionSequence`、`selectionStatistics`、`accuracy` に対応し、他はエラー。
  - Selection Sequence と Selector の Report は、Template と一緒に送る（最初の Packet Report より前と再送時）。`optionsTimeout`（ミリ秒、既定 0）が 0 でなければ、その間隔でも送る。
  - Statistics は `optionsTimeout` の間隔（既定 30000。RFC 6728 の設定例の値）と終了時に送る。パケットが選ばれなくても送る。定期送信が MUST（6.5.3 節）なので 0 はエラー（RFC 6728 の「変化時に送る」には対応しない）。
- **観測点**: `observationPointId`（138）。`observationPoint` の設定順に 1 から。`ingressInterface` は複数の `offlineFile` がすべて 0 になるので使わない。
- **`selectorId`**: 設定の (selectionProcess, selector) の順に 1 から。観測点が違っても同じ ID で、統計は Selection Sequence ごと。
- **Selector**: `selectorAlgorithm` は count-based 1、time-based 2、n-out-of-N 3、uniform 4、`filterMatch` 5、BOB 6。
  - `selectAll` に当たる値はないので、count-based の `samplingPacketInterval` 1、`samplingPacketSpace` 0 として通知する。
  - `filterMatch` は、設定の IE と値をその IE の型で出力する。
  - `filterHash` の選択範囲は 32 bit に収め、重なりと隣接を併合する（併合後 16 個まで）。`hashInitialiserValue` は送らない（任意項目。6.2 節の安全性）。
- **Statistics**: `selectorIdTotalPktsObserved`（318）と、Selector の順の `selectorIdTotalPktsSelected`（319）。IE 名は errata 3826 / 3827 による。
- **Accuracy**: `accuracy` を設定した場合だけ送る（6.5 節冒頭は MUST、6.5.4 節は SHOULD）。`cacheLayout` の `observationTime*` ごとに `informationElementId` を scope、`absoluteError` をその IE の単位で出力する（秒 1、ミリ秒 1、マイクロ秒 2、ナノ秒 1000）。値は取り込み時刻の分解能（マイクロ秒）と符号化の誤差で、時計の精度は含まない。
- **未対応**: `fallback` で追加した宛先には、次の Template 再送まで Report Interpretation が届かないことがある。

#### `exportMode` `fallback`（G5）と RFC 6728 との差分

RFC 6728 / `ietf-ipfix-psamp.yang` の `fallback` は、各 Data Record を 1 つの宛先にだけ送り、失敗したら secondary、tertiary の順に使う。「失敗」の判定と primary への復帰は定義がない。

- **TCP / SCTP**: 1 宛先の切替（RFC どおり）。送信エラーで次の宛先に移り、primary には戻らない。再接続はしない。起動時に接続できない宛先は除く。
- **UDP（RFC 6728 との差分）**: 失敗した宛先へも送り続け、次の宛先を**追加**する（3 つ目以降も同様）。各レコードが複数の宛先に送られるため、Collector 側で重複することがある。
  - 失敗は `send()` のエラーと、ソケットのエラーキュー（`IP_RECVERR`）で受ける ICMP エラー。黙って破棄される障害は検出できない（RFC 7011 10.3.5 節）。エラーキューは Linux のみ。
  - 固定タイマーは持たない。送信後 window の間エラーがなければ成功とし、2 回連続で復帰して追加した宛先への送信を止める。window は RTT（ICMP の到着時刻 − 送信時刻）と、直近 2 回のエラー間隔の小さい方の、大きいほう（ホストの ICMP レート制限への対応）。
  - 停止後の最初の数回は、window が短く誤って復帰することがある（次のエラーで再び追加する）。
- **Template**: トランスポートによらず、使い始める宛先には先に Template Set を送る。UDP で復帰した宛先にも送る。Options Data Record は送り直さない。
- 宛先ごとに IPFIX の Sequence Number を持つ。NetFlow v9 の Sequence Number は共通。
- `rateLimit`、`ntopng` とは併用できない（設定エラー）。

### 6.18 WP11: 後回し（RFC 7011 トランスポート拡張）

- **状態**: `[ ]` / **Commit**: `_______`
- **内容**:
  1. SCTP の再接続（10.2.4）
  2. PMTU の調査（10.3.3）
  3. TLS 1.2+ / DTLS 1.2+（11.1、RFC 8996 準拠。DTLS は 4.5 節の `rtc-dtls` 評価結果を踏まえ、`unsafe` 監査と `rust-version = "1.89"` 引き上げを含め別パッチで検討）
  4. PR-SCTP（10.1、`#![forbid(unsafe_code)]` 維持手段の調査）

### 6.19 WP12: 将来構想（IPFIX over QUIC: `draft-llg-opsawg-ipfix-over-quic`）

- **状態**: `[ ]` / **Commit**: `_______`
- **参照仕様**: `draft-llg-opsawg-ipfix-over-quic-04`（IPFIXoQUIC、2026-10-26）
- **主要技術要件（導入時の設計指針）**:
  - **役割と ALPN**: Exporter が QUIC client、Collector が QUIC server。TLS 1.3 ハンドシェイク時に ALPN `"IPFIXoQ"`（`0x49 0x50 0x46 0x49 0x58 0x6f 0x51`）をネゴシエーション。
  - **ストリーム種別と拘束**: client-initiated unidirectional QUIC stream（type bits `0x2`）のみを使用。同一 `(Transport Session, Observation Domain ID, Template ID)` に属する Template Record・Data Set・Template Withdrawal は **必ず同一ストリーム** で送信し、セッション途中で別ストリームへ再バインドしない。
  - **シーケンス番号**: `(Transport Session, QUIC Stream ID, Observation Domain ID)` ごとに独立した Sequence Number カウンタを管理する。
  - **認証・セキュリティ**: TLS 1.3（以上）による相互認証（Exporter 側のクライアント証明書必須、post-handshake 認証禁止）。**Early Data（0-RTT）はリプレイ攻撃・重複レコード防止のため厳禁（MUST NOT）**。
  - **接続・運用**: `RESET_STREAM` されたストリームの Template ID 再利用禁止（新規 Template ID を新ストリームで再定義）。再接続はデフォルト 60 秒に 1 回以下に制限。anycast IP への QUIC 接続設定を禁止。
  - **YANG 拡張**: `ietf-ipfix-psamp.yang` には `quicExporter` / `quicCollector` が存在しないため、将来 `yang/rsoftflowd.yang` で `exportingProcess/destination/DestinationParameters`（および `collectingProcess`）を `augment` する。

### 6.20 WP13: 将来構想・高速化: XDP (`aya`) によるパケット処理加速

- **Status**: `[ ]` / **Commit**: `_______`
- **内容**:
  - 将来的な XDP (`aya`) を用いたカーネル内パケット処理加速を見据え、`filterMatch` の IE を BPF 式（libpcap フィルタコンパイル等）に頼らず直接取り出す仕組み（`matches_direct`）の構造を維持・考慮する。
  - 現状の `parse_packet` 依存のままで問題なく、無理に BPF の制約と動作を合わせる必要はない。
- 前提は WP1b、WP1c、WP1d、WP1e。
- `rsoftflowd` は常に `LayoutRun` を作り、`Option<LayoutRun>` と `None` の分岐をなくす。
- `FlowTracker` から `FlowTrackParameters` を分離し、`FlowTracker`、`expire.rs` の固定テーブル用の処理、`export_fixed.rs`、`send_flows()` を `src/compat/` に移す。
- 旧経路との比較テストは `softflowd_compat` に残す。
- **受け入れ条件**: `cargo test` と `cargo test --features softflowd_compat` が警告なしで通る。softflowd リポジトリの `tools/softflowd_test_parity.py` の結果が変わらない。メモリ使用量と処理時間を切り替え前後で比べ、結果を記録する。

## 7. 未確認・着手前に確認すべき事項

- **`tools/softflowd_test*.py` の PSAMP 関連および `test_d47_*` の実行確認**。
- **`rtc-dtls` の `unsafe` 監査**: WP11 着手時に `cargo-geiger` 等で `rtc-dtls` 本体および暗号プロバイダ（`ring` / `aws-lc-rs` 以外の Pure Rust プロバイダ可否）を確認する。
