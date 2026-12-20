#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>
#
# Make src/config/generated.rs from yang/ with pyang-rust.
#
# Usage: scripts/gen_config.sh
#
# pyang and pyang-rust are needed (https://github.com/irino/pyang-rust), for example:
#   python3 -m venv .venv && . .venv/bin/activate
#   pip install pyang ./path/to/pyang-rust/generator
# The output is committed and is not made in the build.  Do not edit it by hand: change
# yang/rsoftflowd.yang and run this script.  The pyang-rust-runtime of Cargo.toml has to be
# the one of the pyang-rust that made the output.
set -eu
cd "$(dirname "$0")/.."
python3 -m pyang --lax-quote-checks -p yang -f rust-serde \
  yang/ietf-ipfix-psamp.yang yang/rsoftflowd.yang -o src/config/generated.rs
if command -v rustfmt >/dev/null 2>&1; then
  rustfmt --edition 2024 src/config/generated.rs
fi
