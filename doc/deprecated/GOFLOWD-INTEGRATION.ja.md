# goflowd の機能を rsoftflowd に取り込むための実装項目一覧

English: [GOFLOWD-INTEGRATION.en.md](GOFLOWD-INTEGRATION.en.md)

## 1. この文書について

rsoftflowd に goflowd の機能を取り込むときの全体像です。項目ごとに、現状と残りの作業を示します。

調査日は 2026-12-17 で、次のソースを読んで作成しました。

- rsoftflowd: `c76390c` にパッチ 0021〜0023 を適用した状態
- goflowd: `0b3b256` (<https://github.com/irino/goflowd>)
- データモデル: `yang/ietf-ipfix-psamp.yang`、`yang/rsoftflowd.yang` (`goflowd.yang` から)。`scripts/gen_config.sh` が `src/config/generated.rs` を作る
- RFC 6728 (主に 3 章と 4 章)

状態の表記は次のとおりです。

| 状態 | 意味 |
|---|---|
| 済 | 設定ファイルから使える |
| 部品あり | rsoftflowd に使える機能があるが、設定ファイルとつながっていない |
| 未 | 実装が必要 |
| 対象外案 | 当面は実装せず、指定されたらエラーにする (当面の決定) |

## 2. 方針

決定していること:

- goflowd の機能は long option で足し、softflowd の短いオプションとの互換性を保つ (`-c` は control-socket のまま)。
- 重点は、設定による FlowKey の自由選択、ObservationPoint → SelectionProcess → Cache → ExportingProcess の N 対 N 接続、RFC 6728 への準拠。
- 差分は小さくし、1件1修正のパッチにする。

提案 (未決定):

- 実装していない設定は黙って無視せず、起動時にエラーにする。
- `--config` を使わないときの動作は変えない。
- 既存の経路と Cache Layout の経路は 1 つに統合する。`--config` がないときだけ、softflowd 相当の固定の Cache (Preset) を使う (決定。[設計案](GOFLOWD-CACHE-LAYOUT-DESIGN.ja.md))。

## 3. 現状の要約

- `--config` はファイルを読み、YANG の制約を検査する。
- 使われる設定は Selection Process だけで、対応は1つだけ。`observationPoint` からの参照は見ていない。
- 入力、キャッシュ、エクスポートは、コマンドラインのオプションで決まる。
- フローキーは固定の構造体 (`src/flow.rs` の `FlowKey`) で、テンプレートも固定。
- フローテーブルと宛先の組は、プログラム全体で1つ。

## 4. 実装項目

### A. 設定の読み込みと検査

| ID | 項目 | 現状と残り | 状態 |
|---|---|---|---|
| A1 | JSON (RFC 7951) の読み込み | `src/config` | 済 |
| A2 | 型、必須、leafref などの検査 | pyang-rust の `validate()` | 済 |
| A3 | `validate()` が見ない制約 | `exportInterval` の `when` は検査する。`default` は A5。ほかは使う項目を増やすときに検査を足す | 済 (一部) |
| A4 | 未対応の設定の拒否 | 実行できない設定はエラー (`src/config/unsupported.rs`)。rsoftflowd のオプションでできて未接続の設定は、段階 2 以降でつなぐ (今は使わない) | 済 |
| A5 | `default` の適用 | `destinationPort` 4739、`ipfixVersion` 10、`templateRefreshTimeout` 600 は適用する。ほかは使う項目を増やすときに追加する | 済 (一部) |
| A6 | コマンドラインとの併用規則 | 重なるときは警告を出し、設定ファイルを優先する (決定)。設定に書かれていない項目はコマンドラインに従う | 済 (一部) |

### B. 接続 (N 対 N)

RFC 6728 の参照は次の向きです。

```
ObservationPoint --0..*--> SelectionProcess --0..1--> Cache --0..*--> ExportingProcess
```

| ID | 項目 | 内容 | 状態 |
|---|---|---|---|
| B1 | 参照をたどった経路の組み立て | 1経路をたどり、経路にないものは使わずに警告する。`cache` のない SelectionProcess と `exportingProcess` のない Cache (RFC 6728 では出力を捨てる有効な設定) は、今はエラー | 済 (一部) |
| B2 | 1つの観測点から複数の SelectionProcess | 並列に処理する。直列につながない | 未 |
| B3 | 複数の観測点から1つの SelectionProcess | 観測点ごとに Selector の状態を分ける (Selection Sequence) | 未 |
| B4 | 複数の SelectionProcess から1つの Cache | RFC 6728 3.1 節で認められる。今の制限 (1つだけ) はここで外す | 未 |
| B5 | 複数の Cache | フローテーブル、期限管理、統計を Cache ごとに持つ | 未 |
| B6 | 1つの Cache から複数の ExportingProcess | 宛先、テンプレートの状態、シーケンス番号を分ける | 未 |
| B7 | Observation Domain の分離 | 異なる `observationDomainId` のパケットを同じフローにまとめない (MUST) | 未 |

### C. ObservationPoint

| ID | 設定 | rsoftflowd の現状 | 状態 |
|---|---|---|---|
| C1 | `ifName` (1つ) | `-i` を上書きする | 済 |
| C2 | `ifName` (複数)、複数の観測点 | 入力は1つだけ | 未 |
| C3 | `offlineFile` (goflowd 拡張) | `-r` を上書きする。`ifName` より優先する | 済 |
| C4 | `promiscuous` (goflowd 拡張) | `-N` を上書きする | 済 |
| C5 | `snapLength` (goflowd 拡張) | `-C` を上書きする | 済 |
| C6 | `observationDomainId` | v9 と IPFIX のヘッダに入る | 済 |
| C7 | `direction` | `ingress`、`egress` は警告を出して両方向を観測する | 未 |
| C8 | `ifIndex` | `-i idx:interface` は番号の指定で、番号から選ぶ機能ではない | 未 |
| C9 | `maxObservingPackets` (goflowd 拡張) | goflowd でも使われていないように見える (`config.go` に参照がない) | 対象外案 |
| C10 | `pcapgoImplementation` (goflowd 拡張) | Go のライブラリの切り替え | `rsoftflowd.yang` から除いた (ファイルを読むときにエラー) |
| C11 | `entPhysicalName`、`entPhysicalIndex` | ENTITY-MIB が前提 | 対象外案 |

### D. SelectionProcess

| ID | 項目 | 現状と残り | 状態 |
|---|---|---|---|
| D1 | `selectAll`、`sampCountBased`、`sampTimeBased`、`sampRandOutOfN`、`sampUniProb` | `src/selector` | 済 |
| D2 | `filterMatch` | 主要 IE に対応 (DSCP、precedence、UDP/TCP 別ポート、`post*` などの別名、`fragmentIdentification`、最外層の `vlanId`、ICMP type/code、`:` または `-` 区切りの MAC アドレス)。`ieName` と `ieId` の両方がある場合は一致すれば許容。`protocolIdentifier` は u8 またはプロトコル名 (`+6`) を許容し空白はトリムしない。`ieEnterpriseNumber` が 0 でないものは未対応 | 済 (一部) |
| D3 | `filterHash` | IPv4 フラグとフラグメントオフセットをワイヤ上の 2 バイトのままハッシュ入力に使用 (RFC 5475 IPSX 32〜63ビット)、`ipPayloadSize` より短いパケットは不採用、VLAN の有無にかかわらず一致させ MPLS フレームも選択対象に含める。`digestOutput` は未対応 (PSAMP の Packet Report が必要、E1) | 済 (一部) |
| D4 | Selector の直列適用 (設定順) | `SelectionProcess::select` | 済 |
| D5 | Selector の統計 (`packetsObserved`、`packetsDropped`) | 数えているが、出力していない | 部品あり |

### E. Cache

| ID | 項目 | 現状と残り | 状態 |
|---|---|---|---|
| E1 | `immediateCache` | パケットごとの Packet Report。`-v psamp` は固定の形式 | 未 |
| E2 | `timeoutCache` | TCP の FIN と RST では終了させない (`-t tcp.rst=0`、`tcp.fin=0` にする) | 済 |
| E3 | `naturalCache` | TCP の終了は `-t tcp.rst`、`tcp.fin` の猶予時間つきで扱う | 済 |
| E4 | `permanentCache`、`exportInterval` | フローを消さずに定期送信する機能がない。満杯のときは新しいフローを捨てて、ログに残す (決定)。ログはパケットごとに出さず、満杯になった時点で出して、捨てた数を統計に出す (案) | 未 |
| E5 | `maxFlows` | `-m` を上書きする。softflowd と同じく、超えるとフローを期限切れにしてエクスポートし、空きを作る (決定)。`--config` では (`report_lack_of_resources` を設定する。既存の `force_expire()` と同じ条件) flowEndReason を 5 (lack of resources) にする。RFC 6728 4.3.2 節とは異なる | 済 |
| E6 | `activeTimeout`、`idleTimeout` (秒、0 は無限) | `activeTimeout` は `maxlife`、`idleTimeout` は `tcp`、`udp`、`icmp`、`general` になる。省略時はコマンドラインか softflowd の既定値 | 済 |
| E7 | Cache の状態値 (`activeFlows` など) | E8 の統計と合わせて扱う | 対象外案 |
| E8 | 統計と control-socket の Cache ごとの表示 | 今は1つのテーブルが前提 | 未 |

### F. Cache Layout と FlowKey

| ID | 項目 | 内容 | 状態 |
|---|---|---|---|
| F1 | IE の定義表 | `src/ie` (IANA のレジストリから `scripts/gen_ie_table.py` で生成。2019-07-25 版)。最新のレジストリで作り直すこと | 済 |
| F2 | `ieName` / `ieId` の解決 | `src/cache/layout/compile.rs` が表で解決し、名前と番号の不一致、表にない IE、対応していない IE をエラーにする。`--config` で Layout を動かす (4f)。`--config` なしの Preset は 4g | 済 |
| F3 | `ieLength` | 表の長さは既定値で、実際の長さはフィールドごとに指定できる (決定)。Reduced-size encoding (RFC 7011 6.2 節: 整数と、float64 を 4 オクテットにする場合) と、可変長 (65535)。許されない長さはエラー | 部品あり |
| F4 | `isFlowKey` による任意のフローキー | キーの値がないパケットは、その Cache では測らず、統計に数える (決定。統計の `Packets not matching the cacheLayout`) | 済 (`--config`) |
| F5 | キーでないフィールド | カウンタ、時刻、TCP フラグ、最初のパケットの値 | 済 (`--config`) |
| F6 | テンプレートと Data Record の動的な生成 | 今は固定のテンプレート。Layout の Template は開始時に作る (IPFIX と NetFlow v9。v1、v5、ntopng、PSAMP、`-M` はエラー) | 済 (`--config`) |
| F7 | 向きの扱い | `cacheLayout` の leaf `direction` (`unidirectional` か `bidirectional`。既定は `bidirectional`) で、Layout ごとに単方向 (`Uni`) と双方向 (`Bi`) を決める。Preset は今のとおり双方向 | 済 (`--config`) |
| F8 | 逆方向の IE (enterprise number 29305) | RFC 6728 が定める Reverse IE。`isFlowKey` は指定できない。単方向の Layout に Reverse IE を書くと警告する (値は 0)。検査は `compile.rs`、エクスポートは 4e | 済 (`--config`) |
| F9 | IPv6 のアドレスの IE の Layout での IPv4 パケット | leaf `ipv4MapIPv6` (既定 `true`): IPv4 パケットは `sourceIPv6Address` と `destinationIPv6Address` に IPv4-mapped のアドレスを持ち、アドレスのファミリは Key の一部になる。IPFIX の情報モデルでは定義されていない。IETF の IE に分けてエクスポートするのは `splitSharedInformationElements` | 済 (`--config`)。エクスポートの分割は F10 |
| F10 | エクスポートの分割 | `exportingProcess` の leaf `splitSharedInformationElements` (既定 `true`): Cache がまとめて持つもの (IPv6 のアドレスの IE の中の IPv4、`destinationTransportPort` の中の ICMP の type と code) を、コマンドラインのエクスポートと同じ 4 つの Template (IPv4、ICMP、IPv6、ICMPv6。ID は 512 から。`TemplateIds`) に分けて出す。ICMP の Template は `destinationTransportPort` の代わりに `icmpTypeCodeIPv4` (32) か `icmpTypeCodeIPv6` (139) を持ち、`sourceTransportPort` と `tcpControlBits` を持たない。ICMP の分割には `protocolIdentifier` が Key であること、ファミリの分割には `ipv4MapIPv6` が要る。NetFlow v9 は 127 を超える IE のうち 139 だけを許す | 済 (`--config`) |
| F10 | ICMP の type と code を `destinationTransportPort` として扱う | leaf `icmpTypeCodeAsDestinationTransportPort` (既定 `true`): ICMP と ICMPv6 のパケットで `destinationTransportPort` (11) を `type * 256 + code`、`sourceTransportPort` (7) を 0 にする (softflowd の `packet.c` と同じ)。IPFIX の情報モデルでは定義されていない。IETF の IE に分けてエクスポートするのは `splitSharedInformationElements` | 済 (`--config`)。分割は未 |
| F11 | enterprise-specific IE | IE の定義の与え方が必要 | 対象外案 |

goflowd の README にある IE の一覧を、F の最初の目標にすることを提案します。キーは 4, 5, 7, 8, 11, 12, 27, 28, 31, 32, 54, 56, 57, 58, 60, 139, 176〜183, 193, 195, 196、キー以外は 1, 2, 6, 21, 22, 150〜153 です。

### G. ExportingProcess

| ID | 設定 | rsoftflowd の現状 | 状態 |
|---|---|---|---|
| G1 | `udpExporter` / `tcpExporter` の宛先とポート | `-n`、`-P` を上書きする。全宛先が同じプロトコルであること | 済 |
| G2 | `sctpExporter` | `-P sctp` につながる。PR-SCTP と複数アドレスはない | 済 (一部) |
| G3 | `ipfixVersion` | `-v` を上書きする。どちらもなければ 10。全宛先が同じ値であること | 済 |
| G4 | `exportMode`: `parallel`、`loadBalancing` | `-l` を上書きする | 済 |
| G5 | `exportMode`: `fallback` | なし | 未 |
| G6 | `sourceIPAddress` | `-e` を上書きする。全宛先が同じ値であること | 済 |
| G7 | `ifName` / `ifIndex` (送信) | `-S` (UDP のみ) | 部品あり (一部) |
| G8 | `templateRefreshPacket`、`templateRefreshTimeout` | UDP で反映する。省略時は 16 パケットと 600 秒。テンプレートはフローのレコードと一緒にだけ送るので、レコードがない間は再送しない | 済 (一部) |
| G9 | `sendBufferSize` | なし | 未 |
| G10 | `maxPacketSize` | `--max-l4-payload-size` は L4 ペイロード長なので換算が必要 | 部品あり |
| G11 | `rateLimit` | なし | 未 |
| G12 | `options` (統計、Selection Sequence など) と `optionsTemplate*` | softflowd の固定の Options だけ | 未 |
| G13 | `fileWriter` (RFC 5655) | なし | 対象外案 |
| G14 | `transportLayerSecurity` | なし | 対象外案 |

### H. その他

| ID | 項目 | 内容 | 状態 |
|---|---|---|---|
| H1 | `collectingProcess` | `-R` は PSAMP の受信だけ。goflowd にもない | 対象外案 |
| H2 | 状態データ (`config false`) の公開 | NETCONF などの管理インタフェースが必要 | 対象外案 |
| H3 | SIGHUP での再読み込み | 今はログを出すだけ | 対象外案 |

## 5. goflowd の実装をそのまま移さないもの

goflowd は機能の参考にし、動作の基準は RFC にします。次はコードを読んで確認した点です (実行はしていません)。

- SelectionProcess ごとに、名前順で最初の Selector だけを使う (`packetsource.go`、`config.go`)。
- `promiscuous` は値に関係なく、指定があれば有効になる (`config.go`)。
- フローキーの比較で、`fragmentIdentification` を相手の flow label と比べる (`flowkey.go`)。
- `sampTimeBased` は区間の大小判定が逆で、区間の開始時刻と一致するパケットしか選ばない (`selector.go`)。
- キャッシュはハッシュ値を添字にし、衝突すると先のフローを終了させる (`cache.go`)。
- 設定ファイルのオプションは `-config` で、README の `-c` と違う (`goflowd.go`)。

## 6. 進め方の案

| 段階 | 内容 | 項目 | 前提 |
|---|---|---|---|
| 1 | 経路の解決と検査。使えるのは1経路だけで、ほかはエラー | A3〜A5、B1 | なし |
| 2 | 1経路の設定を既存の機能につなぐ | A6、C1、C3〜C6、G1、G3、G4、G6、G8 | 1 |
| 3 | `timeoutCache` と `naturalCache` のパラメータ | E2、E3、E5、E6 | 2 |
| 4 | IE の定義表、任意の Cache Layout と FlowKey、双方向、既存の経路の統合 ([設計案](GOFLOWD-CACHE-LAYOUT-DESIGN.ja.md)) | F1〜F8 | 3 |
| 5 | 複数の Cache と ExportingProcess | B4〜B7、E8 | 2 |
| 6 | 複数の観測点 | B2、B3、C2 | 5 |
| 7 | `immediateCache`、`permanentCache`、Options、その他 | E1、E4、F8、G5、G9〜G12 | 4、5 |

段階 4 と 5 はどちらを先にすることもできますが、重点の FlowKey を先にします (決定)。

## 7. 決定事項

| 項目 | 決定 |
|---|---|
| コマンドラインと設定の重なり (A6) | 警告を出して設定ファイルを優先する |
| `maxFlows` の動作 (E5) | softflowd に合わせる。満杯で新しいフローを黙って取りこぼすのではなく、能動的にエクスポートして空ける |
| IE の定義表 (F1、F3) | ビルド前に生成する。長さは Reduced-size encoding で変えられる |
| 「対象外案」の項目 | 当面はこのまま対象外とする |
| 段階 4 と 5 の順序 | 6 章の順のまま |
| `permanentCache` が満杯のとき | 新しいフローを捨てて、ログに残す。E5 の決定は適用しない |
