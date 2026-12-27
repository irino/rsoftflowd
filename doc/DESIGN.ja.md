# rsoftflowd 統合設計書・実装仕様・課題一覧

作成・統合日: 2026-12-27（基準コミット: `8f301be`）

本書は、以下の 3 文書を **単一ドキュメントに完全統合** し、実装者（LLM エージェントを含む）が迷わず設計・実装・検証できる粒度まで詳細化した設計書兼課題表です。

- 旧 `doc/GOFLOWD-INTEGRATION.ja.md`（RFC 6728 / goflowd 統合の課題表）
- 旧 `doc/GOFLOWD-CACHE-LAYOUT-DESIGN.ja.md`（段階 4: Cache Layout と FlowKey の自由選択）
- 旧 `doc/rfc-compliant.ja.md`（RFC 7011 要件と実装の対比・受信側照合）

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
3. **後回しとする項目（トランスポート拡張）**: SCTP 再接続（10.2.4）、PMTU 調査（10.3.3）、TLS/DTLS（11.1）、PR-SCTP（10.1）。

### 1.3 決定事項一覧

| 項目 | 決定内容 |
| --- | --- |
| 設定モデル（YANG ファースト） | 設定データ構造・拡張・非対応除外はまず `yang/rsoftflowd.yang` に書き、`pyang-rust` で `src/config/generated.rs` を生成する |
| `--config` なしの既定値 | `src/cache/layout/preset.rs` のハードコードを段階的に廃止し、`yang/rsoftflowd.yang` の `default` 値＋`pyang-rust` 生成コードから構成する |
| ディレクトリ構成 | RFC 6728 の UML に従ってモジュールを分離する。`src/cache/layout/` に同居する `export.rs` 等は外へ分離する |
| 従来経路の扱い（段階 4i 改） | 削除せず、`src/compat/` ディレクトリへ移動し **`--features softflowd_compat`** でコンパイル・実行できるように残す |
| `ntopng` | 完全独自拡張のため、`yang/rsoftflowd.yang` に `leaf extendedVersion`（`type string`, `default "ntopng"`）を追加する。`ipfixVersion == 0` かつ `extendedVersion == "ntopng"` で ntopng を export する（詳細は 6.3 節） |
| PSAMP | IPFIX の一部として、選択できる IE と Cache（`immediateCache` 等）の組み合わせで実現する |
| CLI と設定の重複（A6） | 警告を出して設定ファイルを優先する。設定にない項目は CLI に従う |
| goflowd 互換オプション | long option で追加し、softflowd の短いオプション互換を維持する（`-c` は control-socket のまま） |
| 未対応設定の扱い | 黙って無視せず、`deviation`（`deviate not-supported`）で生成型から除くか、起動時にエラーにする |
| `maxFlows`（E5） | `timeoutCache` / `naturalCache` は softflowd 互換の能動的期限切れ（`flowEndReason = 5`）。`permanentCache` 満杯時は新フローを破棄し、ログ（満杯時点で出力）と統計に残す |
| IE 定義表（F1） | `scripts/gen_ie_table.py` で IANA XML から事前生成し、`src/ie/table.rs` をコミットする（ビルド時生成はしない） |
| Reduced-size encoding（F3） | `isFlowKey` のフィールドには使わない。キーでない整数および float64→4B では許可する |
| カウンタのオーバーフロー防止 | 最大カウンタは `uint64`。内部保持・比較は `u128` で行い、オーバーフロー直前（`octet_limit` / `packet_limit` 超過前）に Cache から Expire する（softflowd の $2^{31}$ 半分 expire の改善） |
| キー以外のパケット由来 IE | 時刻とカウンタ以外は、最初のパケットの値を出力する（`Bi` では方向ごとの最初のパケット） |
| キーの値がないパケット | 設定の Layout では測らず、統計 `Packets not matching the cacheLayout` に数える（Preset のみ互換のため 0 埋め） |
| Biflow の向き | `cacheLayout/direction`（既定 `bidirectional`）で決める。キャッシュ内は値の大小で正規化して 1 回検索し、`initiator`（最初のパケット側）を保持してエクスポート時に順方向を決める（Preset は従来どおり側 0） |
| goflowd 出力互換 | バイト単位の一致は求めない（機能が移植できていればよい） |
| NetFlow v9 の時刻 IE | softflowd 互換にするため許可する（詳細は 5.6 節） |
| `flow_lookup` | `tree`, `hash-tree`, `hash` を選択肢とし、default を `hash-tree` とする（詳細は 5.7 節） |
| 段階 4 と 5 の順序 | FlowKey 自由選択（段階 4）を先に完了し、その後に複数 Cache / ExportingProcess（段階 5）へ進む |
| `unsafe` の禁止 | `src/lib.rs` の `#![forbid(unsafe_code)]` を維持する |
| Rust 命名規則 | Rust API Guidelines（RFC 430、C-CASE、C-GETTER）に従う。既存の C 由来 `get_*` は別パッチで整理する |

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
   - **今後の `preset.rs` 置換方針**: `--config` なし時の既定値も、ハードコードされた `PresetOptions::default()` ではなく、空の `Ipfix`（またはデフォルト構造）から `*_or_default()` を通して取得できる形に揃える。これにより、`yang/rsoftflowd.yang` で default を変えれば `scripts/gen_config.sh` 実行だけで既定値が追従する。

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
| `src/config/` | YANG 生成型・JSON 読込・検証・配線 | `generated.rs`, `mod.rs`, `apply.rs`, `pipeline.rs`, `unsupported.rs` | `default` 値適用を `*_or_default()` に統一 |
| `src/ie/` | IANA IE 定義表と検索 | `ie/mod.rs`, `ie/table.rs` | `2026-12-01` 版 XML で `table.rs` を再生成 |
| `src/observation_point/` | ObservationPoint（pcap / offline 入力） | `capture.rs` の入力・pcap 初期化部 | 段階 6 の複数入力対応に合わせて分離 |
| `src/selector/` | SelectionProcess（Selector 直列・統計） | `selector/mod.rs`, `selector/protocol_names.rs` | 既存維持。D5 統計出力・`filterHash` `digestOutput` を拡張 |
| `src/cache/` | Cache 本体・`ExpiryQueue`・実行制御 | `cache/mod.rs`, `cache/queue.rs`, `cache/layout/run.rs` | `layout/run.rs` のフローテーブル運転・期限管理を `cache/` へ移動 |
| `src/cache/layout/` | CacheLayout のコンパイル・値抽出・対定義・テーブル | `compile.rs`, `extract.rs`, `pairs.rs`, `table.rs` | Layout 固有のデータ構造と集計ロジックのみ残す |
| `src/exporter/` | ExportingProcess（IPFIX / v9 / v5 / v1 / ntopng） | `exporter/*.rs`, `cache/layout/export.rs` | `cache/layout/export.rs` を `exporter/layout.rs`（または同等）へ移動 |
| `src/collector/` | CollectingProcess（`--collector`, `-R`） | `collector.rs`, `collector_cli.rs` | `-R` の Template 解釈は完了済み |
| `src/compat/` | softflowd 互換の旧経路 | 旧 `flow.rs`, `expire.rs`, 旧 `exporter/` 固定経路 | **`#[cfg(feature = "softflowd_compat")]`** で隔離（削除しない） |
| `src/cache/layout/preset.rs` | `--config` なし時の既定 Layout 生成 | `cache/layout/preset.rs` | 段階的に `yang/rsoftflowd.yang` の `default` 値生成へ置き換えて縮小・廃止 |

---

## 3. 統合課題表（RFC 6728 コンポーネント別・A〜I）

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
| B1 | 参照をたどった経路の組み立て | `src/config/pipeline.rs` で 1 経路のみ。`cache` なしの SelectionProcess と `exportingProcess` なしの Cache（RFC 6728 では有効な破棄構成）は現在エラー | 一部 |
| B2 | 1 ObservationPoint → 複数 SelectionProcess | 並列処理（直列につながない） | 未 |
| B3 | 複数 ObservationPoint → 1 SelectionProcess | 観測点ごとに Selector 状態（Selection Sequence）を分離 | 未 |
| B4 | 複数 SelectionProcess → 1 Cache | RFC 6728 3.1 節で許容。現在は 1 つに制限 | 未 |
| B5 | 複数 Cache | フローテーブル・期限管理・統計を Cache ごとに保持 | 未 |
| B6 | 1 Cache → 複数 ExportingProcess | 宛先・Template 状態・シーケンス番号を分離 | 未 |
| B7 | Observation Domain の分離 | 異なる `observationDomainId` のパケットを同一フローにまとめない（MUST） | 未 |

### C. ObservationPoint

| ID | 項目 | 現状と詳細 | 状態 |
| --- | --- | --- | --- |
| C1 | `ifName`（1 つ） | `-i` を上書き（コロンを含む名前は `0:` を前置） | 済 |
| C2 | `ifName`（複数）、複数 ObservationPoint | 現在は入力 1 つのみ | 未 |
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
| D3 | `filterHash` | IPv4 フラグ＋オフセットをワイヤ上の 2 バイトで IPSX 入力に使用（RFC 5475 32〜63 ビット）。VLAN タグの有無にかかわらず一致させ、Ethernet の MPLS（`0x8847`）フレームも内側の IP パケットを対象にする。IP ペイロードが `ipPayloadOffset` + `ipPayloadSize` に満たないパケットは選ばない。`ipPayloadSize > 116` は設定エラー。`digestOutput` は PSAMP（E1）依存のため未対応 | 一部 |
| D4 | Selector の直列適用（設定順） | `SelectionProcess::select` | 済 |
| D5 | Selector 統計（`packetsObserved`, `packetsDropped`） | 計数済みだが未出力 | 部品あり |

### E. Cache

| ID | 項目 | 現状と詳細 | 状態 |
| --- | --- | --- | --- |
| E1 | `immediateCache`（PSAMP 統合） | パケットごとの Packet Report。**PSAMP は IPFIX の一部として、IE と Cache の組み合わせで実現する**（`-v psamp` の固定形式を置換） | 未 |
| E2 | `timeoutCache` | TCP FIN/RST で終了しない（`-t tcp.rst=0`, `tcp.fin=0`） | 済 |
| E3 | `naturalCache` | TCP FIN/RST を猶予時間付きで終了 | 済 |
| E4 | `permanentCache`, `exportInterval` | フローを残したまま定期エクスポート。満杯時は新フローを破棄し、満杯時点でログ出力＋破棄数を統計計上 | 未 |
| E5 | `maxFlows` | `-m` 上書き。超過時は能動的期限切れ（`flowEndReason = 5`） | 済 |
| E6 | `activeTimeout`, `idleTimeout` | 秒指定（0 は無限）。省略時は CLI / 既定値 | 済 |
| E7 | Cache 状態値（`activeFlows` 等） | E8 と合わせて検討 | 対象外 |
| E8 | 統計・control-socket の Cache ごと表示 | 現在は単一テーブル前提 | 未 |

### F. Cache Layout と FlowKey（段階 4 の進捗: 4a〜4h 完了、4i 改未着手）

| ID | 項目 | 現状と詳細 | 状態 |
| --- | --- | --- | --- |
| F1 | IE の定義表 | `src/ie/table.rs` は現在 `2019-07-25` 版（460 件）。**残務**: `https://www.iana.org/assignments/ipfix/ipfix.xml`（最終更新 **2026-12-01**）で `scripts/gen_ie_table.py` を再実行し更新 | 済（要更新） |
| F2 | `ieName` / `ieId` の解決 | `src/cache/layout/compile.rs`。名前/番号不一致・未登録・非対応を区別してエラー | 済 |
| F3 | `ieLength` | Reduced-size encoding（キー以外の整数、float64→4B）。カウンタは内部 `u128` 比較でオーバーフロー前 expire（5.5 節） | 済（細部確認残） |
| F4 | `isFlowKey` による任意の FlowKey | 値がないパケットは測らず `not_matching` に計上（Preset のみ 0 埋め） | 済 |
| F5 | キー以外のフィールド | カウンタ・時刻・TCP フラグ・初回パケット値 | 済 |
| F6 | Template / Data Record 動的生成 | IPFIX・NetFlow v9 対応。現在 `src/cache/layout/export.rs` にあるため `src/exporter/` へ分離予定 | 済（要分離） |
| F7 | 向きの扱い | `cacheLayout/direction`（`unidirectional` / `bidirectional`、既定 `bidirectional`） | 済 |
| F8 | Reverse IE（PEN 29305） | 検査・エクスポート済み。`isFlowKey` 併用不可。`unidirectional` では警告（値 0）。RFC 5103 本文との詳細照合が残務 | 済（要照合） |
| F9 | `ipv4MapIPv6` | `cacheLayout` leaf（既定 `true`）。IPv4 を `::ffff:a.b.c.d` で保持し、`ipVersion` を暗黙の最終 Key として追加（非出力） | 済 |
| F10a | `icmpTypeCodeAsDestinationTransportPort` | `cacheLayout` leaf（既定 `true`）。ICMP/ICMPv6 の `destinationTransportPort` に `type * 256 + code`、`sourceTransportPort` に 0 | 済 |
| F10b | `splitSharedInformationElements` | `exportingProcess` leaf（既定 `true`）。IPv4/IPv6 × ICMP/非 ICMP の 4 Template に分割 | 済 |
| F11 | enterprise-specific IE | 定義方法が必要（Reverse PEN 29305 と独自拡張を除く） | 対象外 |
| 4h | `--config` なしを preset Cache Layout へ切り替え | コミット `9a82572` で完了 | 済 |
| 4i (改) | 旧経路の `src/compat/` 隔離 | `--features softflowd_compat` でコンパイル可能に残す（6.1 節） | 未 |

### G. ExportingProcess

| ID | 項目 | 現状と詳細 | 状態 |
| --- | --- | --- | --- |
| G1 | `udpExporter` / `tcpExporter` | `-n`, `-P` 上書き。全宛先が同一プロトコル | 済 |
| G2 | `sctpExporter` | `-P sctp` 接続済み。PR-SCTP・複数アドレスは後回し | 一部 |
| G3 | `ipfixVersion` | `-v` 上書き（既定 10）。`0` かつ `extendedVersion == "ntopng"` の扱いを G15 で追加 | 済 |
| G4 | `exportMode`: `parallel` / `loadBalancing` | `-l` 上書き | 済 |
| G5 | `exportMode`: `fallback` | 未実装 | 未 |
| G6 | `sourceIPAddress` | `-e` 上書き。全宛先同一値であること | 済 |
| G7 | `ifName` / `ifIndex`（送信） | `-S`（UDP のみ） | 部品あり |
| G8 | `templateRefreshPacket`, `templateRefreshTimeout` | UDP 反映済み。既定 16 パケット / 600 秒。無データ時再送も実装済み | 済 |
| G9 | `sendBufferSize` | `deviation` で除外中 | 未 |
| G10 | `maxPacketSize` | `--max-l4-payload-size` は L4 ペイロード長なので換算が必要 | 部品あり |
| G11 | `rateLimit` | `deviation` で除外中 | 未 |
| G12 | `options` / `optionsTemplate*` | softflowd 固定の Options のみ | 未 |
| G13 | `fileWriter`（RFC 5655） | `deviation` で除外中 | 対象外 |
| G14 | `transportLayerSecurity` | 後回し（4 章 TLS/DTLS） | 後回し |
| G15 | `ntopng` 拡張定義 | `yang/rsoftflowd.yang` に `extendedVersion` を追加（6.3 節） | 未 |

### H. CollectingProcess・その他

| ID | 項目 | 現状と詳細 | 状態 |
| --- | --- | --- | --- |
| H1 | `collectingProcess` | 現在は `deviation` で除外中。`-R` と `--collector` は独立動作。**その後の計画**: `rsoftflowd` の YANG 設定に `collectingProcess` を対応させる | 対象外（将来対応） |
| H2 | 状態データ（`config false`）公開 | NETCONF 等の管理インタフェースが必要 | 対象外 |
| H3 | SIGHUP 再読み込み | ログ出力のみ | 対象外 |

---

## 4. RFC 7011 準拠状況と受信側照合

基準: RFC 7011（3〜10.1 節は 2026-12-25 再照合、8〜10 章の受信側は 2026-12-26 照合、10.2 節以降と 11 章は未再照合）。判定: ○ 適合 / △ 一部 / × 不適合 / ― 対象外 / ? 未確認。

### 4.1 方針と完了済み事項

- `rsoftflowd` (Rust) は `softflowd` (C) のスーパーセットとする。
- RFC が SHOULD とする項目は、既定の動作を変えず、オプションで選択可能にする。
- **`-R` で Template を解釈する（8、9）**: 完了（`65721ee`）。連番飛びの記録（`b5d7816`）、別セッション・別 domain の区別、壊れたメッセージの破棄と記録、パディング受付を ○ に更新（`8f301be`）。ただし、使わない IE を記録しないため「理解できない IE を記録する（MUST）」は **×** のまま。
- **512 オクテット対応（済）**: C 版の最初のメッセージはヘッダ＋Template＋Options で 420B（指定なし）、484B（`-b`）、644B（`-x 10 -b`）と 512B を超え得るため、収まらない Template は複数メッセージに分割する。既定値は 1428 のまま、IPFIX/UDP で 512 超指定時は警告する。
- **後回しとする Rust 専用トランスポート項目**（TLS / DTLS の依存クレートは、なるべく pure Rust とし、OpenSSL 依存を避ける）:
  - SCTP の再接続（10.2.4）
  - PMTU の調査（10.3.3）
  - TLS / DTLS（11.1）: RFC 8996 により TLS 1.0/1.1 と DTLS 1.0 は廃止されているため、将来実装時は TLS 1.2+ / DTLS 1.2+ とする（TLS は `rustls` 見込み、DTLS は OpenSSL 非依存の Rust 実装を要調査）
  - PR-SCTP（10.1）: `#![forbid(unsafe_code)]` を保ったまま指定する手段を要調査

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
| 11.2〜12 | 認証・攻撃対策・プライバシー・管理 | ― | ? | 本文未確認 |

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
| 9 | 理解できない IE の記録 | MUST | ○ | **×** | 実行 | collector は `x` 列に出し enterprise IE を IANA IE と区別（`-b` 逆方向は `rpkt`, `rbyt` 等）。**`-R` は使わない IE を記録しない** |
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
  1. **`-R` が使わない（未知の）IE をログに出す**（RFC 7011 §9、MUST、×）。
  2. **`-R` の受信バッファ（`SO_RCVBUF`）を拡大し、連続受信の取りこぼしを減らす**（`collector` は 4 MiB に設定済み）。
  3. **SCTP の切断後に再接続する**（RFC 7011 §10.2.4、SHOULD、×、Rust と C）。※後回し枠だが小サイズ候補として記録。
- **既知問題（変更前から存在）**:
  - `-R` で上限 1428 オクテットのメッセージを 120 通連続送信すると 90 フローしか取り込めない。間隔を空けると 120 件になるため、受信ソケットのバッファあふれと考えられる（`SO_RCVBUF` 拡大で緩和見込み）。
- **受信側の未対応**:
  - PR-SCTP を使う SCTP（MUST。collector は UDP のみ、後回し）。
  - 同じ IE が複数ある Template（MUST、△。後勝ち上書き）。
  - 指定された scope IE（SHOULD、△）と時刻桁あふれ（SHOULD、×）。
  - `-R` 連続受信での取りこぼし（受信バッファ拡大が必要）。
- **送信側の未対応**:
  - TLS / DTLS（MUST、×、後回し）。
  - PR-SCTP 指定（後回し）、PMTU 確認（後回し）、破棄レコードの扱い（MUST、△）。
  - SCTP の再接続（SHOULD、×、後回し）。
- **未確認**:
  - RFC 7011 第 11 章の残り（認証など）と第 12 章。
  - 受信側における UTF-8 検査（6.1.6）および時刻下位ビット無視（6.1.9）。
  - `tools/softflowd_test*.py` の PSAMP 関連および `test_d47_*` の実行確認。
- **その後の計画**:
  - `rsoftflowd` の YANG 設定に `collectingProcess` を対応させる（H1）。

---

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

### 5.5 カウンタと Reduced-size Encoding（`u128` 保持・オーバーフロー前 Expire）

- IANA/IPFIX のカウンタ最大幅は `uint64`（8 オクテット）である。
- `LayoutFlow` の `octets: [u128; 2]`、`packets: [u128; 2]` は **`u128` で保持** する（これにより `u64::MAX` への加算でも Rust 整数オーバーフローを起こさない）。
- `Plan::new()` が Layout の非キー IE `1` / `2` の最小フィールド長から `octet_limit` / `packet_limit`（`largest(length) = (1u128 << (8 * length)) - 1`）を算出する。
- パケット加算前の判定（現行 `src/cache/layout/table.rs` L287〜321 で実装済み）:
  1. 単一パケットが `octets > octet_limit` または `packet_limit == 0` なら `Outcome::TooLarge`（`stats.too_large += 1`）。
  2. 既存フローへの加算で `flow.octets[side] + octets > octet_limit || flow.packets[side] + 1 > packet_limit` となる場合は、**そのフローを先に Expire（`ExpiryReason::OverBytes`, `FLOW_END_REASON_LACK_OF_RESOURCE`）して `pending` に積み、新しいパケットで新フローを開始する**。
- これは softflowd の $2^{31}$ オクテット（32bit の半分）で Expire する挙動の改善である。バイト単位の一致テストでは $2^{31}$ 未満のデータを用いる。
- 期限切れのその他規則（`ExpiryQueue<Arc<[u8]>>`、`src/cache/queue.rs`）:
  - `Uni` の FIN は自方向の FIN で `tcp.fin` 待ちに入る（RST はどちらでも有効）。`Bi` は両方向 FIN。
  - `protocolIdentifier` がキーにない場合はプロトコル別タイムアウトを参照せず、Active / General タイムアウトのみ適用する。
  - プロトコル別統計は Layout に `protocolIdentifier` があるときのみ出力する。

### 5.6 NetFlow v9 の時刻 IE（softflowd 互換許可）

- **現状**:
  - `src/exporter/export_template.rs`（従来経路）および `src/cache/layout/preset.rs`（preset 経路）では、`version == 10` のみ絶対時刻 IE `150〜157` を使い、`version == 9` では相対時刻 IE `22` / `21`（`sysUpTime`）にフォールバックしている。
  - `src/cache/layout/export.rs` L36〜42 の `NETFLOW9_ALLOWED_ABOVE_LAST` は `[136, 139]` のみで、`150〜157` は `--config` の NetFlow v9 Layout でエラーになっている。
- **変更仕様（softflowd 互換のため許可）**:
  - `src/cache/layout/export.rs` の `NETFLOW9_ALLOWED_ABOVE_LAST` に `150, 151, 152, 153, 154, 155, 156, 157` を追加し、NetFlow v9 でも時刻 IE を許可する。
  - Template の時刻 IE フィールド長・符号化は IE 定義（`150/151`: 4B UNIX 秒、`152/153`: 8B ms、`154/155`: 8B NTP us、`156/157`: 8B NTP ns）をそのまま使う。
  - `--config` なしの `-v 9` + `-A` の扱い（`preset.rs` が従来互換の `21/22` 固定を維持するか、`150〜157` を許可するか）は、C 版 `softflowd` とのバイト単位比較テスト結果と整合させて決める。

### 5.7 `flow_lookup` の現状と実装仕様（`tree` / `hash-tree` / `hash`）

- **現状の確認結果**:
  - **従来経路（`src/flow.rs` / `src/capture.rs` / `src/expire.rs`）**: `FlowLookupMode`（`Tree`, `HashTree`, `Hash`）を実装済み。CLI `-F` / `--flow-lookup` の文字列は **`"tree"`, `"hash-tree"`, `"hash"`**（既定は `"hash-tree"`）。`Hash` は `flow_slots: HashMap<u32, FlowKey, FlowBuildHasher>` で衝突時に先行フローを強制 expire する。
  - **今の Layout 実装（`src/cache/layout/table.rs`）**: `flows: HashMap<Arc<[u8]>, LayoutFlow>` **のみ** で実装されており、`FlowLookupMode` は未対応。`src/config/apply.rs` の `check_layout()`（L148〜153）で `--flow-lookup` は警告を出して無視されている。
- **今後の仕様**:
  - 選択肢: `tree`, `hash-tree`（default）, `hash`（既存の CLI `-F` 名に合わせる。`hash+tree` を許容するかは実装時に CLI 互換を優先して `hash-tree` を正規名とする）。
  - YANG モデル: 必要であれば `yang/rsoftflowd.yang` の `layoutExtension`（または Cache 共通 grouping）に `leaf flowLookup`（`enumeration { enum tree; enum hash-tree; enum hash; }`, `default hash-tree;`）を追加する。
  - `LayoutFlowTable` への実装方針:
    - `HashTree`（既定）: 現在の `HashMap<Arc<[u8]>, LayoutFlow>` を使用（Rust では衝突時も安全に全フロー保持）。
    - `Tree`: `BTreeMap<Arc<[u8]>, LayoutFlow>`（キー辞書順の決定論的格納）を使用、または共通トレイト/enum で切替。
    - `Hash`: `nbuckets`（`max_flows * 2` を 2 のべき乗に切り上げ、上限 `1 << 24`）の固定スロット `HashMap<u32, Arc<[u8]>>` を併用し、スロット衝突時に常駐フローを Expire（`pending` へ退避）する。
  - 受け入れ条件: 3 モードそれぞれで `--config` / preset の両方から動作し、衝突時の Expire テストが通ること。

---

## 6. 残務の詳細実装仕様（エージェント向け作業指示書）

実装時は常に以下を守ること。

- ソース先頭に `// SPDX-License-Identifier: BSD-2-Clause` と Copyright 行を付ける。
- `#![forbid(unsafe_code)]` を維持する。
- コード変更後は必ず `cargo fmt`、`cargo clippy --all-targets -- -D warnings`、`cargo test` を実行して通す。
- 1 件 1 修正の小さな差分にする。

### 6.1 WP1: 段階 4i（改）— 旧経路の `src/compat/` 隔離と `--features softflowd_compat`

- **目的**: 従来の固定 `Flow` / `FlowKey` 経路を削除せず、feature フラグ付きでコンパイル可能に残す。
- **対象ファイル**: `Cargo.toml`, `src/lib.rs`, `src/compat/mod.rs`（新規）, `src/flow.rs`, `src/expire.rs`, `src/exporter/export.rs`, `src/exporter/export_common.rs`, `src/exporter/export_fixed.rs`, `src/exporter/export_template.rs`, `src/capture.rs`, `src/bin/rsoftflowd.rs`。
- **手順**:
  1. `Cargo.toml` の `[features]` に `softflowd_compat = []` を追加する（`default = []` には含めない）。
  2. `src/compat/mod.rs` を作成し、`#[cfg(feature = "softflowd_compat")]` の下へ旧固定フローテーブル・旧期限切れ・旧テンプレート固定エクスポート経路を移動する。
  3. 既定ビルド（feature なし）で共有されている定数・型（`ExpiryKey`, `ExpiryReason`, `ExpireMode`, `FLOW_END_REASON_*`, `FlowTrackParameters`, `TimeVal`, `NetflowTarget`, `v9_sequence` カウンタ、`ipfix_idle_templates` 等）は `src/common.rs`・`src/cache/queue.rs`・`src/exporter/` の共通モジュールに残し、`compat` に依存させない。
  4. `src/bin/rsoftflowd.rs` で `--features softflowd_compat` がない場合は旧経路の分岐・テストをコンパイル対象外にする。
- **受け入れ条件**:
  - `cargo test`（feature なし）が警告ゼロで通る。
  - `cargo test --features softflowd_compat` が警告ゼロで通り、旧経路の互換・一致テストも維持される。

### 6.2 WP2: RFC 6728 UML に従うディレクトリ分離

- **目的**: `src/cache/layout/` の責務過多（Export / Run / Preset の混在）を解消する。
- **手順（段階的に 1 移動 1 パッチ）**:
  1. `src/cache/layout/export.rs` を `src/exporter/layout.rs` へ移動し、`src/exporter/mod.rs` で公開する。`LayoutEncoder`, `LayoutClock`, `TemplateIds`, `RecordMode`, `Orientation`, `send_layout_flows` の参照を更新する。
  2. `src/cache/layout/run.rs` の Cache 実行管理（`LayoutRun`）を `src/cache/run.rs`（または `src/cache/mod.rs`）へ移動し、`cache/layout/` は `compile.rs`, `extract.rs`, `pairs.rs`, `table.rs` のみとする。
  3. 段階 6 の前段として、`src/capture.rs` の pcap / offline 入力初期化部を `src/observation_point/` へ切り出す。
- **受け入れ条件**:
  - `src/cache/layout/` から `crate::exporter` への直接依存（送信・エンコード）がなくなる。
  - 全テスト・clippy が通る。

### 6.3 WP3: `ntopng` の YANG 定義追加（`yang/rsoftflowd.yang`）

- **重要な YANG 1.1 の制約（RFC 7950 §7.17）**:
  - `yang/ietf-ipfix-psamp.yang` の `grouping commonExporterParameters`（L1032）自体は **直接 `augment` のターゲットにできない**。
  - 代わりに、既存の `layoutExtension` と同じパターンで **`grouping commonExporterExtension` を定義** し、`commonExporterParameters` を `uses` している **3 つのコンテナ**（`udpExporter`, `tcpExporter`, `sctpExporter`）すべてに `augment` して `uses` する（`fileWriter` は `commonExporterParameters` を `uses` しておらず `deviation` で除外済み）。
- **追加する YANG 定義（`yang/rsoftflowd.yang`）**:

```yang
  grouping commonExporterExtension {
    description
      "Parameters that rsoftflowd adds to commonExporterParameters
       (udpExporter, tcpExporter, and sctpExporter).";
    leaf extendedVersion {
      type string;
      default "ntopng";
      description
        "Name of the non-standard export format used when ipfixVersion
         is 0.  If ipfixVersion is 0 and extendedVersion is \"ntopng\",
         rsoftflowd exports in the ntopng format.";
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

- **実行ロジック（`src/config/apply.rs` 等）**:
  1. `scripts/gen_config.sh` を実行し、`src/config/generated.rs` を再生成する（`extended_version: Option<String>` と `extended_version_or_default() -> String` が生成される）。
  2. `apply_exporter()` で `first.version == Some(0)` のとき、`extended_version_or_default() == "ntopng"` であれば ntopng 出力（`version = 0x7fff0001`、または内部 enum）を選択する。
  3. `ipfixVersion == 0` かつ `extendedVersion` が `"ntopng"` 以外の文字列ならエラーにする。
  4. `--features ntopng` が無効なビルドで選択された場合はエラーにする。
  5. `ntopng` 以外の `ipfixVersion`（1, 5, 9, 10）で `extendedVersion` が明示指定された場合は警告またはエラーにする（要確認）。
  6. 複数宛先間で `extendedVersion` が異なる場合は既存 `ipfixVersion` と同じくエラーにする。
- **受け入れ条件**:
  - `pyang` / `pyang-rust` で `generated.rs` がエラーなく生成される。
  - `ipfixVersion: 0`（`extendedVersion` 省略）および `ipfixVersion: 0, extendedVersion: "ntopng"` で ntopng モードが選ばれ、`extendedVersion: "unknown"` がエラーになるユニットテストが通る。

### 6.4 WP4: IANA IE レジストリの更新（`2026-12-01` 版）

- **手順**:
  1. `https://www.iana.org/assignments/ipfix/ipfix.xml`（最終更新 **2026-12-01**）を取得する。
  2. `python3 scripts/gen_ie_table.py ipfix.xml` を実行し、`src/ie/table.rs` を再生成する。
  3. `2019-07-25` 版からの差分（既存 IE の名前・型・status の変更や、新規 IE の追加）を確認する。
  4. `src/ie/mod.rs` のテスト（件数、名前/番号の往復、`filterMatch` 39 件の存在確認）と `cargo test` を実行する。
- **受け入れ条件**: `src/ie/table.rs` 先頭の `updated` 日付が `2026-12-01` になり、全テストが通る。

### 6.5 WP5: `preset.rs` の YANG `default` 値化

- **目的**: `--config` なし時の既定構成（`direction`, `ipv4MapIPv6`, `icmpTypeCodeAsDestinationTransportPort`, `splitSharedInformationElements`, `templateRefreshTimeout`, `ipfixVersion` 等）をハードコードせず、`yang/rsoftflowd.yang` の `default` 値（`*_or_default()`）から取得する。
- **手順**:
  1. `preset.rs` 内の各マジックナンバーを洗い出し、対応する `generated.rs` の `*_or_default()` に置き換える。
  2. `rsoftflowd.yang` に不足している既定値（例: `flowLookup`、Preset 用オプション既定値など、RFC 6728 のモデルに載せるべきもの）があれば追加し、`scripts/gen_config.sh` で再生成する。
  3. CLI 明示指定がない場合に `default` 値を使い、CLI 指定がある場合は上書きする流れに統一する。
- **受け入れ条件**: `preset.rs` の既定値定数が `generated.rs` の `*_or_default()` 経由になり、既存 preset 出力がバイト単位で一致する。

### 6.6 WP6: NetFlow v9 時刻 IE 許可 & `flow_lookup` 実装

- **NetFlow v9 時刻 IE（5.6 節）**:
  - `src/cache/layout/export.rs`（WP2 後は `src/exporter/layout.rs`）の `NETFLOW9_ALLOWED_ABOVE_LAST` に `150..=157` を追加し、テストを追加する。
- **`flow_lookup`（5.7 節）**:
  - `src/cache/layout/table.rs` の `LayoutFlowTable` に `Tree` / `HashTree`（既定）/ `Hash` モードを実装する。
  - `src/config/apply.rs` の `check_layout()` での `--flow-lookup` 無視警告を削除し、モードをテーブルへ伝播する。
  - 3 モードすべての動作テスト（特に `Hash` のスロット衝突時 Expire）を追加する。

### 6.7 WP7: 段階 5（複数 Cache・複数 ExportingProcess: B4〜B7, E8）

- `src/config/pipeline.rs` の `only()` 制限を段階的に外し、パイプライングラフ（`Vec<ObservationPoint>` → `Vec<SelectionProcess>` → `Vec<Cache>` → `Vec<ExportingProcess>`）を構築する。
- Cache ごとに `LayoutFlowTable`・`ExpiryQueue`・統計・control-socket 表示を保持する。
- ExportingProcess ごとに宛先ソケット・Template 時刻/回数・シーケンス番号を保持する。
- 異なる `observationDomainId` のパケットを同一フローにまとめない（B7、MUST）。
- `cache` なしの SelectionProcess、`exportingProcess` なしの Cache をエラーではなく有効な破棄構成として許容する（B1 残）。

### 6.8 WP8: 段階 6（複数 ObservationPoint: B2, B3, C2）

- 1 ObservationPoint → 複数 SelectionProcess の並列分配（B2）。
- 複数 ObservationPoint → 1 SelectionProcess での Selector 状態（Selection Sequence）の観測点別分離（B3）。
- 複数 `ifName` / 複数 ObservationPoint の同時キャプチャ（C2）。

### 6.9 WP9: 段階 7（`immediateCache` による PSAMP 統合・`permanentCache`・Options・その他）

- `immediateCache`（E1）: `rsoftflowd.yang` の `deviation` を外し、選択された IE と Cache の組み合わせで Packet Report（PSAMP）を実現する。`filterHash` の `digestOutput`（D3）も同時に接続する。
- `permanentCache` / `exportInterval`（E4）: `deviation` を外し、フローを消さずに定期エクスポートする。満杯時は新フロー破棄＋初回ログ＋破棄数統計。
- ExportingProcess 拡張: `fallback`（G5）、`sendBufferSize`（G9）、`maxPacketSize` の L4 ペイロード換算（G10）、`rateLimit`（G11）、`options` / `optionsTemplate*`（G12）。
- Selector 統計出力（D5）。

### 6.10 WP10: `-R` 小改善および後回し（RFC 7011 トランスポート拡張）

- **先行可能な小改善候補**:
  1. `-R` が使わない（未知の）IE をログに出す（RFC 7011 §9、MUST、×）。
  2. `-R` 受信ソケットの `SO_RCVBUF` を拡大する（`collector` と同様に 4 MiB 目安。連続受信 120 通→90 件の取りこぼし緩和）。
- **後回しとする項目（着手時は別設計パッチを起こす）**:
  1. SCTP の再接続（10.2.4）
  2. PMTU の調査（10.3.3）
  3. TLS 1.2+ / DTLS 1.2+（11.1、RFC 8996 準拠）
  4. PR-SCTP（10.1、`#![forbid(unsafe_code)]` 維持手段の調査）
- **将来計画**:
  - `rsoftflowd` の YANG 設定に `collectingProcess` を対応させる（H1）。
  - IPFIX over QUIC（`draft-llg-opsawg-ipfix-over-quic-04`、Rust 版のみ）。
  - PMTU の調査では、既存の QUIC 実装の PMTUD の流用を検討する。
  - XDP（`aya`）による高速化。そのために `filterMatch` の IE を BPF 式なしで直接取り出す仕組み（`matches_direct`）を維持する。現状は `parse_packet` に依存してよく、BPF と動作を無理に合わせない。

---

## 7. 推奨実装順序

1. **WP10 小改善**（`-R` 未知 IE ログ出力、`-R` の `SO_RCVBUF` 拡大）＆ **WP4**（IANA `2026-12-01` 更新）＆ **WP6 の NetFlow v9 時刻 IE**（影響小・独立）
2. **WP1**（段階 4i 改: `src/compat/` 隔離と `--features softflowd_compat`）
3. **WP2**（RFC 6728 UML に沿った `export.rs` / `run.rs` の分離）
4. **WP3**（`yang/rsoftflowd.yang` への `extendedVersion` 追加と `ntopng` 接続）
5. **WP5**（`preset.rs` の YANG `default` 値化）＆ **WP6 の `flow_lookup`**（`tree` / `hash-tree` / `hash`）
6. **WP7**（段階 5: 複数 Cache / ExportingProcess）
7. **WP8**（段階 6: 複数 ObservationPoint）
8. **WP9**（段階 7: `immediateCache` による PSAMP 統合・`permanentCache`・Options 等）
9. **WP10**（後回し: SCTP 再接続 / PMTU / TLS・DTLS / PR-SCTP）

---

## 8. 未確認・着手前に確認すべき事項

- **RFC 5103 本文との詳細照合**: 5 章（方向割り当て）と 6 章（Reverse 許可 IE と `Bi` キー対の網羅性）を `src/cache/layout/compile.rs` / `pairs.rs` と突き合わせる。
- **`extendedVersion` と `ipfixVersion != 0` の併用**: `ipfixVersion` が 1/5/9/10 のときに `extendedVersion` が明示指定された場合をエラーにするか警告に留めるか。
- **`flow_lookup` の CLI / YANG 表記**: 既存 CLI `-F` は `hash-tree`（ハイフン）。`hash+tree` をエイリアスとして許容するか。
- **NetFlow v9 の `-A` オプション互換**: `preset.rs` は現状 `-v 9` で常に IE 21/22 を出す（C 版 `softflowd` 準拠）。`--config` の v9 Layout のみ `150〜157` を許可するか、preset 側も変更するか。
- **`src/config/mod.rs` の古い doc comment**: モジュールコメントに `goflowd.yang` や「Selection Process だけ使用」と古い記述が残っているため、コード整備時に合わせて更新する。
- **既存の `get_*` / `set_*` 命名**: `get_pkts_until_template` 等は Rust API Guidelines (C-GETTER) に沿って別パッチで整理する。
