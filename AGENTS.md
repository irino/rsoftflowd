## Project Overview
- `rsoftflowd` and `rsoftflowctl`: the Rust version of softflowd (https://github.com/irino/softflowd).
  It exports NetFlow v1/v5/v9, IPFIX (https://datatracker.ietf.org/doc/html/rfc7011) and PSAMP.
- The project aims to maintain maximum compatibility with `softflowd` while integrating features from `goflowd` (see `doc/DESIGN.en.md`).
- The project ultimately plans to accelerate via XDP using `aya`.
- Data structures are generated from YANG similarly to `goflowd`. However, YANG-to-Rust conversion is handled by the separate project `pyang-rust` (https://github.com/irino/pyang-rust); this repository does not handle the YANG-to-Rust conversion program itself.
- The C version (https://github.com/irino/softflowd) is the reference, and softflowd-cpp (https://github.com/irino/softflowd-cpp) is the C++ version.
  The Rust version follows the C version: command line, exported datagrams, control socket.
  A bug of the C version is fixed in the Rust version, not reproduced (the C++ version does the same).
- `goflowd` (https://github.com/irino/goflowd) features are to be integrated into the Rust version over time.
- The output binaries are `rsoftflowd` and `rsoftflowctl`.
  The `softflowd` and `softflowctl` aliases in Cargo.toml are to be removed.
- The version number is independent of the C and the C++ versions.

## Protocol Standards & Design Policy
- **Protocol Standards**:
  - IPFIX: Strictly follow IPFIX Standard RFCs (https://datatracker.ietf.org/wg/ipfix/documents/). For obsolete items, refer to the latest RFCs.
  - Information Elements (IE): https://www.iana.org/assignments/ipfix is absolute.
  - NetFlow v9: Refer to https://datatracker.ietf.org/doc/rfc3954/.
  - NetFlow versions below v9: Refer to https://www.cisco.com/c/en/us/td/docs/net_mgmt/netflow_collection_engine/3-6/user/guide/format.html.
- **Design & Conflict Policy**:
  - When maintaining `softflowd` compatibility or integrating `goflowd` features, if any feature might conflict with RFCs or is not covered by RFCs, **always consult with the human maintainer first**, and reflect the design in the design documentation before starting implementation.

## Commands
- Build (debug): `cargo build`
- Build (release): `cargo build --release`
- Format: `cargo fmt`
- Lint: `cargo clippy --all-targets -- -D warnings`
- Test: `cargo test`
- A change to the export code is also linted and tested with `--features softflowd_compat`
  (`src/compat/`).
- **Quality & Validation**: After making code changes, always run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, and `cargo test`, and verify that there are no errors or warnings before completing the task (exception: validation checks can be skipped if changes are limited to Markdown files only).
- Toolchain: the version pinned in `rust-toolchain.toml` (rustup installs it) and `libpcap-dev`.
  The minimum is Rust 1.88 (`rust-version`; the code uses let chains).
  Raise the pinned version in a patch of its own, with the fixes that the newer clippy asks for.
- CI (`.github/workflows/build.yml`, job `rust`) runs `cargo fmt --check`, clippy with `-D warnings` and `cargo test`.
  Run the same three commands before a patch.
- Pre-commit check: `git config core.hooksPath .githooks` once per clone.
  `.githooks/pre-commit` runs the three commands above for a commit that changes the source.
  Skip it for one commit with `git commit --no-verify` (CI still runs).
- Comparison with the C version: `python3 tools/softflowd_test.py --skip-cpp`, run in the top directory of softflowd
  (see "Comparison with the C version" in `README.md`).
- Information Elements table: `src/ie/table.rs` is generated and is not edited by hand.
  Update it by hand when IANA changes the registry:
  `python3 scripts/gen_ie_table.py ipfix-information-elements.xml`, and commit the result.

## Code Style Guidelines
- Rust Style Guideline: https://doc.rust-lang.org/style-guide/
- Source code comments are in English.
- Every source file starts with the SPDX line `// SPDX-License-Identifier: BSD-2-Clause` and its
  `// Copyright` lines (see `LICENSE`). A file ported from a C file carries the copyright lines of that C file.
- Documentation comments are rustdoc (`//!` for a module, `///` for an item), not Doxygen.
- Naming follows this order of priority:
  1. Names of items generated from YANG follow the YANG models and the conversion rules of `pyang-rust`.
  2. Hand-written code follows the Rust API Guidelines (for example, C-GETTER: no `get_` prefix on getters).
  3. Within those two, keep the names of `softflowd` (C) as far as possible.
- The file structure follows the C and C++ versions where practical.
  Types follow Rust style (`struct FLOW` becomes `Flow`).
  The name of the C/C++ original is to be kept in the rustdoc comment (an `Original:` section).
- `unsafe` is prohibited. As a general rule, the use of `unsafe` code is prohibited. If it must be used due to a lack of alternatives, it should be localized (e.g., in a file named `unsafe.rs`).
- Dead code: Remove unimplemented items instead of leaving them.

## Git & Commit Conventions
- Commit message: Follow Conventional Commits format in English (`<type>: rsoftflowd: <subject>`). Use the body only when providing useful information, separated by a blank line.
- Always output a proposed Commit Message at the end of your response.
- Small, targeted diffs. One fix per patch.
- When proposing changes via patches, use numbered patches (`git format-patch`, one fix per patch) with a header equivalent to a Commit Message. The patch author should be `Hitoshi Irino <irino@sfc.wide.ad.jp>` (not strictly required when calling via API).
- Patches are numbered by `git format-patch`. A series that follows an earlier one continues its
  numbers (`--start-number`).
- Where differences from the C version are recorded:
  - A difference that is kept on purpose goes in the table of the section "Differences from the C
    version" of `README.md` and `README.ja.md`, in the same patch.
  - A difference that is still to be fixed, and other remaining work, goes in the progress table of
    `doc/DESIGN.en.md` and `doc/DESIGN.ja.md`.
  - The history of fixes is the git log.
- `doc/deprecated/` is kept for reference only. Do not update it.

## Configuration

- As a rule, every option that softflowd accepts can be set in YANG too. Add a leaf to
  `yang/rsoftflowd.yang` where the standard models have none.

## Boundaries
### Always do
- Run tests and type checks (`cargo fmt`, `cargo clippy`, `cargo test`) before completing code changes (except for Markdown-only edits).
- Verify existing codebase patterns and C reference behavior before making modifications.
- Keep source code comments in English and maintain proper SPDX license headers.
- When suspending work for multi-agent collaboration, always state the next steps to perform.
- When resuming work after an interruption, always run `git pull` to retrieve the latest code changes as the codebase may have been updated.

### Ask first
- Adding new package dependencies in `Cargo.toml`.
- Modifying core protocol export logic or data layout structures outside the requested scope.
- Making architectural changes that deviate from the C reference design.
- Modifying production configuration files or sensitive configuration.

### Never do
- **Do not run `git commit` or `git push`** (leave all commits and pushes to humans).
- Do not run `git push --force` or perform direct operations on production DBs.
- Do not modify, commit, or log `.env*` or authentication credentials/secrets.
- Do not include confidential or customer information in external outputs or prompts.
- Do not use `unsafe` code unless strictly necessary and localized.
- Do not skip validation checks (`cargo fmt`, `cargo clippy`, `cargo test`) when code changes are present (Markdown-only changes are exempt).
- Do not fix unrelated bugs or refactor unrelated code outside the requested scope.
- Do not fabricate test results or claim validation passed without actually running it.

## Directory
|Directory|Description                                                              |
|---------|-------------------------------------------------------------------------|
|src      |Library source (`src/exporter` export code, `src/config` config parsing, `src/ie` IE table, `src/cache/layout` cache layout compilation and flow table, `src/cache/queue.rs` expiry queue, `src/selector` packet selectors)|
|src/bin  |rsoftflowd, rsoftflowctl and rsoftflowd_collector                        |
|tests    |Test code                                                                |
|doc      |Documents (differences from C, goflowd integration, cache layout design) |
|man      |Man pages and extra roff text used by build.rs                           |
|scripts  |Helper scripts (e.g. `gen_ie_table.py`)                                  |
|yang     |YANG data models (`ietf-ipfix-psamp.yang`, `rsoftflowd.yang`); `src/config/generated.rs` is made from them by `scripts/gen_config.sh` (needs pyang-rust)|
|.github  |CI workflows and templates                                               |
|.githooks|Git pre-commit hooks                                                     |
