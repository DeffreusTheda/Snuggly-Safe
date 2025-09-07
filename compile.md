`rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-pc-windows-gnu i686-pc-windows-gnu x86_64-apple-darwin aarch64-apple-darwin armv7-unknown-linux-gnueabihf aarch64-unknown-linux-musl`

## Linux x86_64

`cargo rustc --release --target x86_64-unknown-linux-gnu -- -C debuginfo=2 -C strip=never -C opt-level=0 -C panic=abort -C force-frame-pointers=yes`

## Linux ARM64

`cargo rustc --release --target aarch64-unknown-linux-gnu -- -C debuginfo=2 -C strip=never -C opt-level=0 -C panic=abort -C force-frame-pointers=yes`

## Windows x86_64

`cargo rustc --release --target x86_64-pc-windows-gnu -- -C debuginfo=2 -C strip=never -C opt-level=0 -C panic=abort -C force-frame-pointers=yes`

## Windows x86

`cargo rustc --release --target i686-pc-windows-gnu -- -C debuginfo=2 -C strip=never -C opt-level=0 -C panic=abort -C force-frame-pointers=yes`

## macOS Intel

`cargo rustc --release --target x86_64-apple-darwin -- -C debuginfo=2 -C strip=never -C opt-level=0 -C panic=abort -C force-frame-pointers=yes`

## macOS Apple Silicon

`cargo rustc --release --target aarch64-apple-darwin -- -C debuginfo=2 -C strip=never -C opt-level=0 -C panic=abort -C force-frame-pointers=yes`

## ARM Linux

`cargo rustc --release --target armv7-unknown-linux-gnueabihf -- -C debuginfo=2 -C strip=never -C opt-level=0 -C panic=abort -C force-frame-pointers=yes`

## Static Linux

`cargo rustc --release --target x86_64-unknown-linux-musl -- -C debuginfo=2 -C strip=never -C opt-level=0 -C panic=abort -C force-frame-pointers=yes`
