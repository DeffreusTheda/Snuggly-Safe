#!/bin/sh
cargo rustc --release -- \
  -C debuginfo=2 \
  -C strip=none \
  -C opt-level=0 \
  -C panic=abort \
  -C force-frame-pointers=yes \
  -C symbol-mangling-version=v0 \
  --emit=asm,llvm-ir,mir
