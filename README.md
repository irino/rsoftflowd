# rsoftflowd

[日本語 (Japanese)](README.ja.md)

A Rust rewrite of [irino/softflowd](https://github.com/irino/softflowd), a
flow-based network monitor. The executables are `rsoftflowd` and
`rsoftflowctl`.

## Introduction

`rsoftflowd` listens promiscuously on a network interface and semi-statefully
tracks network flows. The flows are exported as NetFlow version 1, 5, 9 or 10
(IPFIX) datagrams, or as PSAMP. It tracks IPv6 flows and exports to IPv6
hosts.

The C version ([irino/softflowd](https://github.com/irino/softflowd)) is the reference: the Rust version
follows it (command line, exported datagrams, control socket). The few
differences that remain are in
[Differences from the C version](#differences-from-the-c-version). The version
number (`1.0.0`) is independent of the C and the C++ versions.

## Companion Project: NetFlow Collector

If you need a NetFlow collector, see the companion project "flowd"
(http://www.mindrot.org/projects/flowd/). Any NetFlow-compatible collector
works with rsoftflowd.

## Build

The version of Rust is pinned in `rust-toolchain.toml`; rustup installs it at
the first `cargo` run in this directory. The minimum is Rust 1.89. libpcap
(`libpcap-dev`) is needed.

```sh
cd rust
cargo build --release      # target/release/rsoftflowd and rsoftflowctl
```

## Executables

- `rsoftflowd`: the daemon. It takes the options of the C version `softflowd`,
  short and long (`rsoftflowd -h`).
- `rsoftflowctl`: sends a command to the control socket of a running daemon:
  `rsoftflowctl [-c|--control-socket PATH] <command>`, for example `statistics`,
  `dump-flows`, `expire-all` or `shutdown`. The default socket is
  `/var/run/softflowd.ctl`.
- `rsoftflowd_collector`: a flow collector. It prints the NetFlow v1, v5, v9 and IPFIX flows
  that arrive on a UDP port as CSV with the column names of `nfdump`, or with `-t` as the text
  lines of the old `collector.pl`: `rsoftflowd_collector [-p PORT] [-b ADDRESS] [-4|-6] [-t]`.
  It does the same as `tools/softflowd_collector.py` and needs no Python or Perl.
- `cargo build` writes the manual pages `man/rsoftflowd.8` and
  `man/rsoftflowctl.8` (`build.rs`).

## Check and test

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`cargo test` runs the unit tests and the integration tests in `tests/`.
CI (the job `rust` of `.github/workflows/build.yml`) runs these three commands.

To run them before every commit that changes the Rust source, enable the hook
once per clone (from the top of the repository):

```sh
git config core.hooksPath .githooks
```

`git commit --no-verify` skips it for one commit; CI still runs.

## Differences from the C version

With the same command line the Rust version exports the same datagrams as the
C version (compared byte for byte with `tools/softflowd_test_parity.py`), and
it follows the log lines, the statistics and the control socket. What differs is
listed here. An ID in parentheses is that of a row in
[doc/deprecated/DIFFERENCES-FROM-C.en.md](doc/deprecated/DIFFERENCES-FROM-C.en.md), a record that
is no longer updated, where the way the difference was found and checked is written.

| Item | C version | Rust version |
|---|---|---|
| `-n` with more than 16 destinations (D52) | The first 16 are used, the others are ignored without an error. | All are used. |
| A space around the comma of `-n`, as in `127.0.0.1:9, 127.0.0.1:10` (D53) | Refused. | The spaces are removed. |
| An option that is given twice with a wrong first value: `-m 0 -m 5`, `-x 99 -x 2`, `-L 300 -L 5`, `-H zz -H aa:bb:cc:dd:ee:ff` (D54) | The wrong value is refused at once. | Only the last value of these four options is checked (clap). |
| `-M`, the threads (D57) | A packet thread, and a thread for every export; the order of the datagrams is not kept. | One export thread for all the exports; the datagrams are the same, and in the same order, as without `-M`. The `statistics` of the control socket do not count the batches that are still queued. The packets are always read in a thread of their own, with or without `-M`. PSAMP is sent from the packet path, as in C. |
| SIGSEGV in a daemon (D59) | Logs `Exiting immediately on unexpected signal 11` and exits with status 0. | No handler: it cannot be written without `unsafe`, which the crates forbid (`#![forbid(unsafe_code)]`). |
| A daemon of root (D48) | The user, the groups and the root directory are the same in both. `statistics` writes `Unknown (N)` for the protocols, because the name service cannot be loaded in the root directory. A program that is not root tries the `chroot` and exits with 1 (`Unable to chroot`). `--with-chrootdir` sets the directory. | The same user, groups and root directory. `statistics` writes the names of the protocols. A program that is not root changes nothing. The user (`nobody`) and the directory (`/var/empty`) are fixed. |
| `-v ntopng-json` (D60) | `./configure --enable-ntopng-json` (with `--enable-ntopng`): the old JSON export for ntopng 5.x or earlier, which stays only in C. | None: the version is refused. `-v ntopng` is built with `cargo build --features ntopng`. |
| `--config FILE` (D61) | No such option. | Reads and checks a goflowd configuration file; packets are selected by its Selection Process (one path from an observation point to a cache is supported; a cache with a `cacheLayout` can have several exporting processes, each of which gets every record and has its own templates and sequence numbers), the settings of the observation point, the cache and the destinations override the options, a `collectingProcess` with one `udpCollector` (`localPort`, `receiveBufferSize`) is the input of `-R`, and the rest is not used yet. `--c`, `--co` and `--con` (short forms of `--control-socket` in C) are ambiguous with it and are refused; `--cont` and longer forms work. |
| `--mpls-octets include\|exclude` (D65) | No such option: the octet counts include the MPLS label stack (4 bytes for each label). | `include` (default) is the same as C; `exclude` counts the IP packet only. `--mpls` is ambiguous (`--mpls-labels`, `--mpls-octets`) and is refused; `--mpls-l` and longer forms work. |
| Large flows with NetFlow v9 / IPFIX | Expired when one direction exceeds 2^31 octets | Expired when a counter goes above `counterWatermark` percent of its field (99 by default; 50 is 2^31 for 4 octets), or before a packet would overflow it |

More documents in `doc/`: the record, no longer updated, of the differences that were found, fixed
or kept ([DIFFERENCES-FROM-C.en.md](doc/deprecated/DIFFERENCES-FROM-C.en.md)); the
function of the Rust source that does the work of each function of the C source
([c-rust-correspondence.en.md](doc/deprecated/c-rust-correspondence.en.md)); and the wrong
command lines that both versions refuse
([CLI-PARITY-CASES.md](doc/deprecated/CLI-PARITY-CASES.md)).

## Comparison with the C version

The tools are the Python programs of
[softflowd-tools](https://github.com/irino/softflowd-tools) (standard library
only; see its README.md). They expect the layout of the
[softflowd](https://github.com/irino/softflowd) repository, which has this repository as the submodule
`rust/` and the tools as `tools/`:

```
git clone --recurse-submodules https://github.com/irino/softflowd.git
cd softflowd
autoreconf -if; ./configure; make     # the C version
(cd rust && cargo build --release)    # the Rust version, as above
```

Run the tools from the top directory of softflowd; the commands below work
there as they are.

**The gate** runs `cargo fmt --check`, `cargo clippy` and `cargo test` and the
comparison of the two builds (`softflowd_test.py --strict`), and sorts every
reported difference with `tools/gate_expected.json`. The last line is
`GATE: PASS` or `GATE: FAIL`:

```sh
tools/softflowd_test_suite.py gate --rust-dir rust -- --a ./softflowd \
    --b rust/target/release/rsoftflowd --ctl-a ./softflowctl \
    --ctl-b rust/target/release/rsoftflowctl --skip-build --skip-cpp --skip-rust \
    --skip-static --skip-direct --skip-psamp --collector python --no-benchmark --no-gauge-clock
```

**The garbage corpus** reads mutated pcaps with both builds; the exported flows,
the statistics and the exit status must agree and the Rust version must not
crash. Quick by default, `--full` for the whole corpus:

```sh
tools/softflowd_test_suite.py fuzz --a ./softflowd --b rust/target/release/rsoftflowd
```

**Golden datagrams** save what the Rust version exports for every case of the
byte for byte step, and compare a later build with it, without the C version.
A patch that is not about the format must not change a byte. The directory is
large (one file per case), so keep it outside the repository:

```sh
tools/softflowd_test_suite.py --b rust/target/release/rsoftflowd --save-golden DIR
tools/softflowd_test_suite.py --b rust/target/release/rsoftflowd --check-golden DIR
```

The checks of a live capture (signals, shutdown, start order) need root: they
are SKIPPED otherwise.

## Development

See [AGENTS.md](AGENTS.md) for the conventions (comments, commit messages,
patches).

## License

rsoftflowd is licensed under the two-clause BSD license (SPDX: `BSD-2-Clause`), as the C version
([softflowd](https://github.com/irino/softflowd)) is. See [LICENSE](LICENSE); the copyright of
each source file is in its header (`SPDX-License-Identifier` and `Copyright`).
The IETF YANG modules in `yang/` keep their own notices, which `LICENSE` lists.
