# Cache Layout と FlowKey の自由選択 設計案 (段階 4)

English: [GOFLOWD-CACHE-LAYOUT-DESIGN.en.md](GOFLOWD-CACHE-LAYOUT-DESIGN.en.md)

[GOFLOWD-INTEGRATION.ja.md](GOFLOWD-INTEGRATION.ja.md) の F1〜F8 (段階 4) の設計案です。

状態の表記: 【確認】はソースや RFC で確認した事実、【決定】は利用者の決定、【案】は提案です。

コード上の名前 (決定): RFC 6728 では Cache Layout は Cache の下にあるので、これを扱うコードは `src/cache/layout/` に置き、型・関数・変数の名前は Layout で付ける (`Layout`、`LayoutFlowTable`、`LayoutFlow`、`LayoutStats`、`LayoutEncoder`、`LayoutClock`)。`src/cache/queue.rs` (期限の queue) は Cache のものなので `src/cache/` に残す。`cacheLayout` は YANG モデルの名前。

## 1. 範囲

含む: IE の定義表 (F1)、`ieName` / `ieId` の解決 (F2)、`ieLength` (F3)、`isFlowKey` (F4)、キー以外のフィールド (F5)、テンプレートと Data Record の動的な生成 (F6)、単方向と双方向のフロー (F7)、Reverse IE (F8)、既存の経路の統合。

含まない: enterprise-specific IE (F9。Reverse PEN だけは F8 で扱う)、複数の Cache (段階 5)、`immediateCache` と `permanentCache` (段階 7)。

## 2. 決定事項

| 項目 | 決定 |
|---|---|
| 経路 | 既存の経路と Layout の経路を別にせず、1 つにする。`--config` がないときだけ、softflowd 相当の固定の Cache (Preset) を使う |
| goflowd との互換 | 出力を同一にはしない。機能が移植できればよい |
| キーの値がないパケット | その Cache では測らず、統計に数える |
| Reduced-size encoding | `isFlowKey` のあるフィールドには使わない。キーでないフィールドには使える |
| キー以外のパケット由来の IE | 時間とカウンタ以外は、最初のパケットの値を出す |
| IE の表 | ビルド前に生成し、更新は手動 |
| 双方向 | Preset は双方向で扱う。RFC 6728 は `ieEnterpriseNumber` が 29305 のフィールドを Reverse IE と定め、Cache は RFC 5103 に従うこと (MUST) としている。これで双方向を表現する |
| Biflow の向き | キャッシュの中では、値の大小で向きを決める (検索は 1 回)。Initiator (最初のパケットの側) はフローに持ち、エクスポートのときに順方向を決める |
| 今の経路の切り替えと削除 | 4g の一致テストの結果を見てから決める |

## 3. 現状 【確認】

- フローキーは固定の `FlowKey` で、アドレスを正規化して両方向を 1 つにまとめる。順方向は、先に着いた方ではなく、アドレスの小さい方 (同じなら小さいポート) の側。カウンタは方向ごとに持つ (`src/flow.rs`)。
- `-b` なしでは、1 つのフローから方向ごとに最大 2 つのレコードを出す (パケットのない方向は出さない)。`-b` では 1 つの Biflow レコードで、IE 1、2、5、6 の Reverse (PEN 29305) を足す。ICMP は Biflow にしない (応答の type と code が違うため) (`src/exporter/export_common.rs`、`export_template.rs`)。
- テンプレートは IPv4、ICMPv4、IPv6、ICMPv6 の 4 つで固定。フローごとに、`af` と ICMP かどうかで選ぶ。各フィールドは `FieldSpecEncoder { ie, length, encoder }` で、`encoder` は `Flow` を読む。
- `ParsedPacket` は、5 タプル、MAC、VLAN、MPLS、TCP フラグ、TOS、フローラベル、断片 ID、IPv6 の Next Header、ICMP の type/code を持つ。段階 4 の主なキーは、すべてここから取れる (`src/packet_parser.rs`)。
- 既存の経路には、Layout にない機能がある: `-T` のキーの段階、フローテーブルの検索のモード (`flow_lookup`)、期限切れの順序 (`ExpiryKey` の `BTreeMap`)、NetFlow v1 と v5 の固定形式、ntopng、Options Template、MPLS ラベルのフィールド、`-A` の時刻の形式。
- IE の表は `filterMatch` 用の 39 件だけ (`FILTER_MATCH_IES`)。`cacheLayout` は読み込んで検査するだけで、使っていない。
- goflowd の `ipfix.xml` は IANA のレジストリで、日付は 2019-07-25。型のある IE が 460 件 (現行 445、廃止 15)、番号は 1〜491。型のないもの (Reserved と、割り当てのない範囲) が 7 件あり、表には入れない。
- goflowd は、パケットに値がないキーをゼロにして同じフローにまとめる (`flow.go`)。
- RFC 5103 は、Biflow の方向の割り当てを 3 つ挙げている (Initiator、Perimeter、Arbitrary)。方向のある Key Field (Directional Key Field) は、Biflow のもう一方の方向では逆の値になる。目次と用語は確認したが、本文の細部は未確認 (6 章)。

## 4. 設計 【案】

### 4.1 1 つの Cache、複数の Layout

Cache は、Layout の列を持つ。パケットは、キーの値がすべて取れる最初の Layout に入る。どれにも合わないパケットは、その Cache では測らず、統計に数える。

- `--config` あり: `cacheLayout` から Layout を 1 つ作る (RFC 6728 の Cache は Layout が 1 つ)。
- `--config` なし (Preset): `-T`、`-b`、`-A` などのオプションから、今の 4 つのテンプレートと同じ Layout (ICMPv4、ICMPv6、IPv4、IPv6) を作る。

Layout のフィールドには、値が取れないときの扱いを付ける。設定の Layout は「測らない」、Preset は「0 にする」(今のとおり、ポートのないプロトコルのポートは 0)。

```
cacheLayout / オプション --> Layout の列
packet --extract--> 値 --> key --> フローテーブル --> 期限切れ --> Data Record
```

### 4.2 方向の表し方

Layout に 2 つの属性を持たせる。

| 属性 | 値 | 意味 |
|---|---|---|
| テーブル | `Uni` | キーを見たままの向きで、1 方向を 1 つのフローにする |
| | `Bi` | 方向のあるキーを正規化して、両方向を 1 つのフローにする。カウンタなどは方向ごとに持つ |
| レコード | `Split` | 1 つのフローから、方向ごとのレコードを出す (パケットのない方向は出さない) |
| | `Single` | 1 つのレコードに、順方向の IE と Reverse の IE を並べる (RFC 5103) |

| 場合 | テーブル | レコード | 順方向 |
|---|---|---|---|
| 設定の Layout、`direction` が unidirectional、Reverse IE なし | `Uni` | `Split` (1 方向なので 1 つ) | 見たままの向き |
| 設定の Layout、`direction` が unidirectional、Reverse IE あり | `Uni` | `Single` | 見たままの向き。Reverse の値は 0 で、開始時に警告する |
| 設定の Layout、`direction` が bidirectional、Reverse IE あり | `Bi` | `Single` | 最初のパケットの側 (RFC 5103 の Initiator)。4.2.1 |
| 設定の Layout、`direction` が bidirectional、Reverse IE なし | `Bi` | `Split` | 最初のパケットの側 (softflowd の `-b` なしと同じ。Preset は下位のアドレスの側) |
| Preset、`-b` なし | `Bi` | `Split` | アドレスの小さい側 (今のとおり) |
| Preset、`-b` | `Bi` | `Single` (ICMP は `Split`) | アドレスの小さい側 (今のとおり) |

Preset の順方向を今のままにするのは、出力を変えないため。

#### 4.2.1 キャッシュの中の向きと Initiator 【決定】

`Bi` のフローは、キャッシュの中では値の大小で向きを決める。逆向きのキーで検索し直すことはしない。

- 方向のある Key Field は対で比べる。IP アドレスの対、トランスポートポートの対、MAC アドレスの対の順で、最初に値が違う対が決める。小さい値の側を側 0 にする。すべて同じなら、パケットの送信元を側 0 にする。今の `FlowKey::canonical` と同じ規則。
- フローは、カウンタや最初のパケットの値を側 0 と側 1 で持つ (今のとおり)。これに加えて、最初のパケットがどちらの側だったか (`initiator`) を持つ。
- 検索は、パケットのキーを正規化して 1 回だけ行う。
- エクスポートのときに、Initiator の側を順方向にする。`initiator` が側 1 なら、キーの対と、順方向と Reverse の値を入れ替えて符号化する。
- Preset は、今のとおり側 0 (小さい側) を順方向にして、`initiator` は使わない。
- すべて同じ値で側が決まらないフロー (同じアドレスとポートの間) は、すべてのパケットを側 0 として扱う。逆方向の値は 0 のまま。

### 4.3 Reverse IE (F8)

RFC 6728 の YANG は、`ieEnterpriseNumber` が 29305 のフィールドを Reverse IE とし、`isFlowKey` を使えないとしている 【確認】。

`cacheField` に、`ieEnterpriseNumber` = 29305 と、順方向の IE と同じ `ieId` (または `ieName` に順方向の名前) を指定すると、逆方向の IE になる (RFC 5103)。

- 逆方向にできるのは、キーでない IE: カウンタ (1、2)、tcpControlBits (6)、最初のパケットの値を出す IE (5 など)。時間の IE と flowEndReason (136) は、Biflow 全体で 1 つなので、逆方向を作れない。方向のある Key Field の対 (下記) の IE も、キーと重なるので作れない。
- `isFlowKey` と併用するとエラー。
- 表が `Uni` か `Bi` かは `cacheLayout` の leaf `direction` で決まる (`rsoftflowd.yang` の既定は `bidirectional`)。Reverse IE では決めない。Reverse IE が 1 つでもあると、レコードは `Single` になる。unidirectional の Layout に Reverse IE を書いた場合は、エラーではなく警告にする。
- `Bi` のキーは、方向のある Key Field を対にして指定する: (8, 12)、(27, 28)、(7, 11)、(180, 181)、(182, 183)、(56, 57)。片側だけはエラー。逆方向のパケットでも同じ値になるキー (4、58、60) は、そのまま使える。逆方向で値が変わるキー (ICMP の type と code、ipClassOfService、flowLabelIPv6、fragmentIdentification など) は、`Bi` ではエラー。この一覧は `src/cache/layout/compile.rs` にあり、RFC 5103 の本文との照合はまだである (6 章)。
- テンプレートでは、Enterprise ビットと 29305 を付ける。今の `-b` の符号化 (`REVERSE_PEN`) と同じ。
- 将来、`biflowDirection` (RFC 5103 の 6.3 節) を非キーとして出せるようにする。今回は含めない。

### 4.4 IE の定義表 (F1)

- `scripts/gen_ie_table.py` (Python の標準ライブラリだけ) が、IANA の XML から `src/ie/table.rs` を作る。ビルド時には生成せず、生成物をコミットする。実行時に XML は読まない。更新は手動。
- 表の項目は、番号、名前、型、意味 (deltaCounter など)、状態 (current / deprecated)。生成物の先頭に、レジストリの `updated` の日付を書く。
- 最初の生成は、手元の 2019-07-25 版 (goflowd の `ipfix.xml`) で行う。最新の IANA のファイルで作り直してください。
- `filterMatch` の表 (F2) は、後のパッチでこの表に寄せる。

### 4.5 対応する IE

表にある IE のうち、rsoftflowd が値を作れるものだけを Layout に使える。それ以外は、「表にない」と「表にあるが対応していない」を区別して、起動時にエラーにする。

| 区分 | IE (番号) |
|---|---|
| キーにも、キー以外にもできる (パケットの値) | protocolIdentifier (4)、ipClassOfService (5)、sourceTransportPort (7)、sourceIPv4Address (8)、destinationTransportPort (11)、destinationIPv4Address (12)、sourceIPv6Address (27)、destinationIPv6Address (28)、flowLabelIPv6 (31)、icmpTypeCodeIPv4 (32)、fragmentIdentification (54)、sourceMacAddress (56)、postDestinationMacAddress (57)、vlanId (58)、ipVersion (60)、icmpTypeCodeIPv6 (139)、icmpTypeIPv4 (176)、icmpCodeIPv4 (177)、icmpTypeIPv6 (178)、icmpCodeIPv6 (179)、udpSourcePort (180)、udpDestinationPort (181)、tcpSourcePort (182)、tcpDestinationPort (183)、nextHeaderIPv6 (193)、ipDiffServCodePoint (195)、ipPrecedence (196) |
| キー以外だけ (集計) | octetDeltaCount (1)、packetDeltaCount (2)、tcpControlBits (6)、flowEndSysUpTime (21)、flowStartSysUpTime (22)、flowStartSeconds (150)、flowEndSeconds (151)、flowStartMilliseconds (152)、flowEndMilliseconds (153)、flowEndReason (136) |

goflowd の README の IE は、すべて含まれる。

値が取れない条件 (`src/cache/layout/extract.rs`。値が取れないパケットは、キーのフィールドなら測らない):

- アドレスは、IPv4 のもの (8、12) は IPv4 のパケットだけ、IPv6 のもの (27、28、31、193) は IPv6 のパケットだけ。
- ポート (7、11) は、TCP、UDP、DCCP、SCTP のヘッダを読んだパケットだけ。180、181 は UDP、182、183 は TCP だけ。ヘッダのない断片や、ヘッダが途中で切れたパケットにはない。
- ICMP の type と code (32、139、176〜179) は、ICMP か ICMPv6 のヘッダを読んだパケットだけ。
- fragmentIdentification (54) は、IPv4 の Identification か、IPv6 の Fragment ヘッダの Identification。Fragment ヘッダのない IPv6 は 0 (`ParsedPacket::frag_id` のとおり)。
- MAC アドレス (56、57) は常にあるが、リンク層が Ethernet でないときは 0。`ParsedPacket` では区別できない。
- vlanId (58) は、一番内側のタグの VLAN ID。タグのないフレームは 0 (今のオプションのフローと同じ)。
- tcpControlBits (6) は、TCP パケットのフラグ。フローの OR は Cache が作る。

方向のある Key Field の対 (8 と 12、27 と 28、7 と 11、180 と 181、182 と 183、56 と 57) は `src/cache/layout/pairs.rs` にある。

### 4.6 Layout の検査 (F2、F3、F4)

- `ieName` と `ieId` の両方があるときは、表で一致すること。どちらもなければエラー。
- `ieEnterpriseNumber` は 0 か 29305 だけ。ほかはエラー (F9)。
- 同じ IE (Reverse を区別する) を 2 回使うとエラー。`isFlowKey` のあるフィールドがなければ、Cache 全体が 1 つのフローになる。
- 長さは、`ieLength` がなければ表の標準の長さ。キーでない符号なし整数と符号つき整数は、標準より短くできる (Reduced-size encoding、RFC 7011 6.2 節)。float64 は 4 にできる。`isFlowKey` のあるフィールドは、標準の長さだけ。それ以外の型で標準と違う長さを指定するとエラー。可変長の型 (string、octetArray) は対応しない。
- NetFlow v9 (`-v 9`) では、番号が 127 を超える IE があるとエラー。`-v 5` と `-v 1` は、設定の Layout と併用できない。
- `-T`、`-b` は、設定の Layout があるときは無視して、警告を出す (A6)。

### 4.7 フローテーブルと集計 (F4、F5)

- キーは、キーのフィールドの値を、Layout の順に並べたバイト列。`Bi` では、4.2.1 の大小比較で正規化したキーを使う。
- フローの値は、カウンタ、最初と最後の時刻、TCP フラグの OR、最初のパケットの値。`Bi` では、カウンタなどを方向ごとに持つ。
- 集計: deltaCounter は足す。tcpControlBits は OR (フラグの累積)。時刻は最小と最大。そのほかのパケット由来の IE は、最初のパケットの値 (`Bi` では方向ごとの最初のパケット)。
- Reduced-size のカウンタは、あふれる前にフローを期限切れにする。
- 期限切れは、段階 3 の設定 (`activeTimeout`、`idleTimeout`、`maxFlows`、`timeoutCache` / `naturalCache`) と同じ規則で行う。共有の範囲と、既存と変える点は 4.7.1。TCP フラグはフィールドになくても持つので、`naturalCache` の FIN と RST は働く。

### 4.7.1 期限切れの共有範囲

今の期限切れの仕組み (`src/expire.rs`、`src/capture.rs`、`src/stats.rs`) を読んで、型に依存する部分を調べた。

【確認】

| 部分 | 内容 | `Flow` / `FlowKey` への依存 |
|---|---|---|
| 順序の構造 | `BTreeMap<ExpiryKey, Arc<FlowKey>>`。`ExpiryKey` は期限の秒と `flow_seq`。`expires_at` が 0 なら、すぐに期限切れ | キーの型だけ |
| 次の期限 (`next_expire`) | `expiry_interval` で丸め、`poll()` の待ち時間にする | なし (キューだけ) |
| 走査 (`scan_expiries`) | 先頭から期限切れを取り出す。モード (Normal、All、Forced)、`-a` のときの現在時刻、`-I` の起動時刻の再設定 | 取り出したあとの処理が依存する: `flows` から削除、`update_statistics`、`send_flows(&[&Flow])`、`-M` のスレッドへの `Vec<Flow>` |
| 強制 (`force_expire`、`expire_over_limit`) | 先頭から N 件の `expires_at` を 0 にして、走査し直す。`maxFlows` を超えたときに使う | `flows` の `Flow` に `expiry_key`、`expiry_reason` を書く。`flow_end_reason` (5) は `report_lack_of_resources` のときだけ書く (`--config` が設定する) |
| 期限の計算 (`update_flow_expiry`) | `maximum_lifetime`、`octets > 2^31`、TCP の RST (どちらかの方向) と FIN (両方向)、UDP、ICMP、一般のタイムアウト | `octets[2]`、`tcp_flags[2]`、`key.protocol`、時刻 |
| 統計 (`update_statistics`) | 期限切れの理由別の数と、プロトコル別の統計 | `key.protocol`、`octets[2]`、`packets[2]` |
| タイムアウトの設定 | `FlowTrackParameters` の `tcp_timeout`、`maximum_lifetime`、`max_flows` など | なし (数値だけ) |

`tracker.expiries` を直接触るのは、`capture.rs` が 3 か所、`stats.rs` が 1 か所、`bin/rsoftflowd.rs` が 1 か所 (`clear`)。

【案】キューだけを共有する。

- 共有する: `ExpiryKey`、`ExpiryReason`、`ExpireMode`、`FlowTrackParameters` のタイムアウトと `max_flows`、flowEndReason の定数。
- Layout のために新しく作る: 型に依存しない `ExpiryQueue<K>` (順序の構造、走査、強制、次の期限。`expire.rs` と同じ規則で書く)。Layout のフローの期限の計算、統計、エクスポート。
- 既存の経路は変えない。4h で `ExpiryQueue` に移すか、4i で消す。
- 理由: 既存の関数を型について総称化すると、測定して調整した `flow_cb` の経路 (`move_expiry` を `inline(never)` にしているなど) と、4g の一致の対象になる動作に手を入れることになる。同じ規則で書いた新しいキューに、既存の `BTreeMap` と同じ操作列を与えて、取り出す順序と理由が一致することを差分テストで確かめるほうが、危険が小さい。

Layout で既存と変える点 【案】:

1. **FIN**: `Bi` は両方向を維持する。`Uni` については、IPFIX およびバイフローの RFC（RFC 7011、RFC 5103 など）にフローの期限切れや TCP FIN トリガーの定義は存在しないため、自身の向きの FIN を起点として `tcp.fin` の待ちに入る。RST はどちらの向きでも有効とする。
2. **大きすぎるカウンタ**: 本来、カウンタはオーバーフロー（桁あふれ）の直前まで蓄積されるべきである。加算によって桁あふれが生じる直前の状態で期限切れ（Expire）とすべきである。Octets 等のカウンタは `uint64` が最大サイズとなるため、内部的には `uint128` で比較を行い、Reduced Encoding Size のカウンタの上限を超える場合にのみ Expire とすべきである。この動作は `softflowd` の従来の挙動とは異なるため互換性は維持されない。試験においては、Byte 単位の厳密な一致を求める場合は $2^{31}$ の範囲内でテストを行い、それを超える値においては Byte 単位の比較一致は期待しないものとする。
3. **プロトコル別のタイムアウト**: `softflowd` が元々 NetFlow v1/v5 時代に作成されたことに起因する、RFC 未定義の独自実装として各プロトコルごとのタイムアウトが存在する。仮に `protocolIdentifier` がキーに含まれない場合はプロトコルを特定・考慮すべきではないため、全体の Active Timeout のみが適用されるべきであり、プロトコルごとのタイムアウトは参照されるべきではない。
4. **統計**: プロトコル別の統計は、Layout に `protocolIdentifier` フィールドが存在する場合のみ出力される。理由別の集計数等は従来どおりである。
5. **`-M` のスレッド**: `Vec<Flow>` のみを受け取る仕様である。Layout のフロー送信対応は 4g で行い、4f では `--config` と `-M` の併用をエラーとする。
6. **`flow_lookup=hash`** (衝突により先行するフローを期限切れにする C の動作): `FlowKey` のハッシュ値に依存する機能である。段階 4g において Preset のキー値から同一のハッシュを生成できるかを確認し、生成できない場合はこのモードのみ段階 4h の対象外とする。

### 4.8 エクスポート (F6)

- Layout ごとに Template を 1 つ作る (Template ID は 512 から。RFC 7011 は 256 未満を Set のために予約している。Options Template は 256 から始め、1 つの Layout は最大 4 つの Template を持つ。`--config` なしの Preset は softflowd の ID を保つ: 1024 (IPv4)、1025 (ICMPv4)、2048 (IPv6)、2049 (ICMPv6)、Options Template は 256)。Data Record は Layout の順に符号化する。`Split` では、方向ごとに 1 レコード。
- ヘッダ、Observation Domain ID、送信は、既存のものを使う。Template の再送は段階 2 の `templateRefresh*` に従うが、Template は Layout ごとにあるので、数え方と時刻も Layout ごとに持つ。
- 時刻の IE は、IE の型で形式が決まる (設定の Layout では `-A` を使わない)。
- NetFlow v1 と v5、ntopng は、Preset のフローから IE の値を取り出して出す。Layout は要らない。

### 4.9 統合の進め方と危険

統合の最大の危険は、Preset の出力が今と 1 バイトも変わらないことを保つ点。C 版との比較 (softflowd-tools のバイト単位の比較) と既存のテストが、その確認の手段になる。

- 先に、設定の Layout の経路を作る (4a〜4f)。この間、`--config` なしは今の経路のまま。
- 次に、Preset の Layout を作り、同じ入力で今の経路と出力が一致することを、テストで確認する (4g)。
- 一致が確認できてから、`--config` なしを新しい経路に切り替え (4h)、今の経路を消す (4i)。`flow_lookup` のモードや期限切れの順序など、今の経路にだけある動作で一致しないものがあれば、4g の結果を見て、扱いを決める。

## 5. パッチの分け方 【案】

| 番号 | 内容 | テスト |
|---|---|---|
| 4a | 生成スクリプトと `src/ie` (表と検索) | 件数、名前と番号の往復、`filterMatch` の 39 件が表にあること |
| 4b | 値の取り出しと、方向のある Key Field の対 | 項目ごとに、パケットの値と期待値 |
| 4c | `cacheLayout` の検査 (Reverse IE と `Bi` の規則を含む) | 4.3 と 4.6 の規則ごとのエラー |
| 4d | フローテーブルと集計 (`Uni`、`Bi`)、`ExpiryQueue`、期限切れ | 集計の規則、`maxFlows`、タイムアウト、`ExpiryQueue` と既存の `BTreeMap` の差分テスト |
| 4e | Template と Data Record (`Split`、`Single`、Reverse PEN) | バイト列 |
| 4f | `--config` の接続、警告、統計 | pcap を読んで出力を確認 |
| 4g | Preset の Layout と、今の経路との一致テスト | 同じ pcap で出力が一致 |
| 4h | `--config` なしを新しい経路に切り替え | 既存のテストすべて、C 版との比較 |
| 4i | 今の経路の削除 | 同上 |

## 6. 未確認の点

- RFC 5103 の本文の細部: 5 章の方向の割り当て、6 章のどの IE に Reverse があり、どの IE にないか。4c で実装した一覧 (Reverse にできる IE、`Bi` のキー) と照合して、4.3 を直す。
- 新しい IANA のレジストリで、型や名前が 2019 年版から変わった IE があるかどうか。生成スクリプトで確認する。
- Reduced-size のカウンタをあふれる前に期限切れにする規則の細部 (RFC 7011 6.2 節)。
- 時刻の IE の NetFlow v9 での符号化。v9 の時刻は、相対の 21 と 22 に限る案だが、確認していない。
- 4g で、今の経路と一致しない動作がどれだけあるか。

## 7. 決めること

1. 期限切れは、キューだけを共有する案 (4.7.1) でよいか。既存の関数を総称化する案は、4h で既存の経路を `ExpiryQueue` に移すときに再検討できる。
2. `Uni` の FIN は、自分の向きの FIN で `tcp.fin` の待ちに入る案 (4.7.1 の 1) でよいか。

4g の一致テストの結果を見て、4h と 4i の扱いを決めます。

## 8. 2026-12-20 の変更

「決定」は利用者の決定、「確認」は試した事実 (コミットはしていない)、「案」は提案。

1. **名前 (決定、済)。** 1 章の前の注を参照。
2. **すべて YANG から始める (決定)。** 設定のデータ構造は pyang-rust が YANG のモデルから作る。拡張もまず YANG で書く。今は `compile.rs` が Reverse IE の有無から決めている Layout の向き (`Uni` / `Bi`) と、4〜7 のオプションは、モデルの leaf にし、`compile.rs` は生成された型を読む。
3. **`yang/rsoftflowd.yang` (決定。ファイルと leaf は済、`deviation` は未)。** `goflowd.yang` を `rsoftflowd.yang` に改名し、使わない leaf を除き、Layout の性質は `cacheLayout` への `augment` で書き、実装できないものは `deviation` (`deviate not-supported`) で書く。
   - pyang 2.7.1 と pyang-rust 0.2.0 で確認: `cacheLayout` への `augment` でフィールドが生成され (`enumeration` は Rust の `enum` になる)、`augment` と同じモジュールに書いた `deviate not-supported` で、そのノードが生成コードから消える。パスには choice と case を入れる: `/ipfix:ipfix/ipfix:cache/ipfix:CacheType/ipfix:timeoutCache/ipfix:timeoutCache/ipfix:cacheLayout` (case とコンテナが同じ名前)。
   - pyang-rust は `default` を検査しない (文書にある。生成コードでは試していない)。検査するまでは、ファイルにない leaf は `None` で、読む側が既定値を当てる。案: pyang-rust を先に直す (下の既定値が要点)。
4. **IPv4 を IPv6 のアドレスに入れる (決定、済)。** `cacheLayout` の leaf `ipv4MapIPv6` (boolean、既定 `true`) で、IPv6 のアドレスの IE (`sourceIPv6Address`、`destinationIPv6Address`) を持つ Layout が IPv4 パケットも測る。アドレスは IPv4-mapped の `::ffff:a.b.c.d` で持つ (`Ipv4Addr::to_ipv6_mapped()`)。Layout には IPv4 のアドレスの IE を書かない。IPv4 と IPv6 のアドレスの IE を両方 Key にすると、どのパケットにも一致しない (ソースで確認: `extract()` は別のファミリの値を返さず、Key の値がないパケットは `process()` が一致しないものとして数える) ので、leaf が `true` のときはエラーにする。
   - 実装は `extract_with()` (`ExtractOptions`) と、表の `Plan::new()`。Layout が `ipVersion` を書いていないときは、`ipVersion` を最後の Key として足す (エクスポートはしない)。
   - アドレスのファミリは、Layout が `ipVersion` を書いていなくても Key に含める。IPv6 の `::ffff:10.0.0.1` と IPv4 の `10.0.0.1` は別のフローになる。softflowd も同じで、`flow_compare()` はアドレスより先に `af` を比べる。
   - **IPv6 だけを測りたいときは、`ipv4MapIPv6` を `false` にする。** 既定は IPv4 も測る (softflowd 互換で効率がよい) ので、IPv6 の IE をそのまま読んだ Layout とは違う。IPv4 のアドレスの IE だけを書いた Layout では、この leaf に意味はなく、無視する (IPv6 パケットは今までどおり測らない)。
   - RFC との関係: IE `sourceIPv6Address` は IP パケットヘッダの IPv6 送信元アドレスと定義されている。IPv4 パケットには IPv6 ヘッダがないので、その IE に mapped アドレスを入れることは IPFIX の情報モデルでは定義されていない (IANA のレジストリにも RFC 6728 の YANG モジュールにも、許す文も禁じる文も見つけていない。RFC の本文は全文を読んでいない)。見えるのは、分けずにエクスポートする場合 (6) だけ。
5. **ICMP の type と code を宛先ポートとして扱う (決定、済)。** `cacheLayout` の leaf `icmpTypeCodeAsDestinationTransportPort` (boolean、既定 `true`) で、`destinationTransportPort` を持つ Layout が ICMP と ICMPv6 のパケットも測る。値は `type * 256 + code` を宛先ポートとして使う (NetFlow v1 と v5 のやり方で、Layout を小さくできる。今のパーサも `dst_port` に入れている)。Layout には `icmpTypeCodeIPv4` / `icmpTypeCodeIPv6` を書かない。`false` のときは、ICMP パケットは `destinationTransportPort` の値を持たないので、そのような Layout では測らない。
   - 実装は `extract_with()` (`ExtractOptions`)。ヘッダを読めた ICMP / ICMPv6 パケットでは、`destinationTransportPort` (11) を `type * 256 + code`、`sourceTransportPort` (7) を 0 にする (softflowd の `packet.c` が `flow->port[ndx] = 0`、`flow->port[ndx ^ 1] = htons((type << 8) | code)` としているのと同じ)。
   - RFC との関係: IANA のレジストリは `destinationTransportPort` を転送プロトコルのヘッダ (UDP、TCP、SCTP、DCCP) のポートと定義し、ICMP の type と code には専用の IE (`icmpTypeCodeIPv4`、`icmpTypeCodeIPv6`) がある。したがって IPFIX の情報モデルでは定義されていない。NetFlow v5 の慣習である。
6. **エクスポートの分割 (決定、済。置き場所は Exporting Process)。** 4 と 5 で Cache がまとめて持つものは、そのまま (IPv6 の IE に mapped アドレス、`destinationTransportPort` に ICMP の type と code) エクスポートするか、IETF の IE に従って IPv4 / IPv6 x ICMP / ICMP 以外の 4 つの Template に分けるか選べる。分けるとコレクタに正しく伝わる (softflowd と同じ)。分割は Data Record を作るときに行う (Cache は持っているものを渡す) ので、leaf は `cacheLayout` ではなく `exportingProcess` の下に置く。boolean、既定 `true`。名前は未定 (仮に `splitSharedInformationElements`)。Exporting Process が受け取るすべての Cache に適用する。
7. **向き (決定)。** `cacheLayout` の leaf `direction` (`unidirectional` か `bidirectional`) で、会話の両方向を 1 つのフローにするかどうかを決める。Reverse IE では決めない。
   - `unidirectional` で Reverse IE のフィールドを書いた場合はエラーにせず、ログに警告を出す (開始時に 1 回)。Reverse のフィールドは Template に残り、何も格納されないので値は 0 になる。(RFC 6728 は、Reverse IE を持つ Cache は RFC 5103 に従って Data Record を作る MUST としている。この場合はそれに従わない。)
   - `bidirectional` で Reverse IE のフィールドがある: 1 つのフローを 1 レコードで出す (今のとおり)。
   - `bidirectional` で Reverse IE のフィールドがない: 両方向のフローを方向ごとに 1 レコードで出す (softflowd の `-b` なし)。今は書けないが、Preset に必要。
   - 双方向のフローの Key の検査 (Key ごとに対になるものがある、逆方向で値が変わる Key はエラー) は、Reverse IE ではなく `direction` に従う。
8. **Preset (案)。** 今の経路の動作は、4〜7 の性質がすべて既定値 (`direction` は `bidirectional`) で、softflowd の IE を持つ Layout にあたる。4g の一致テストは、今の経路とこの Layout を比べる。
9. **順序 (案)。** 4g の前に、(a) pyang-rust で先に必要なこと (3 の `default`。アクセサ `<leaf>_or_default()` で対応済み)、(b) `rsoftflowd.yang` と生成された型、`compile.rs` がそれを読むこと、(c) 4〜7 の Layout への実装、のあとに 4g。
10. **Rust の名前 (決定)。** RFC 430 と、そのあとのルール (Rust API Guidelines。たとえば C-CASE: 略語は 1 語として扱う、C-GETTER: `get_` を付けない) に従う。確認したのは `generated.rs` のパターン検索だけ: 大文字が続く、またはアンダースコアを含む型や variant はなく、小文字の定数もない。pyang-rust の略語の扱いは未確認。C から移した名前 (`get_pkts_until_template`、`set_pkts_until_template` など) は C-GETTER に合わない。直すのは別のパッチ (案)。
