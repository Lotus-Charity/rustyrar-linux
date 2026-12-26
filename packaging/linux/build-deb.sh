#!/usr/bin/env bash
# Builds out/rustyrar_<version>_amd64.deb for Linux Mint 21+ / Ubuntu 22.04+.
# Needs: rust, dpkg-deb, pkg-config, and `pip install ziglang cargo-zigbuild`
# (zig links against glibc 2.35, so the package also runs on older releases).
set -euo pipefail
cd "$(dirname "$0")/../.."
T=x86_64-unknown-linux-gnu; L=packaging/linux; OUT=out; P=$(mktemp -d)
trap 'rm -rf "$P"' EXIT
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/target} PKG_CONFIG_ALLOW_CROSS=1
cargo zigbuild --release --locked --target $T.2.35 -p rustyrar-cli
cargo zigbuild --release --locked --target $T.2.35 --manifest-path crates/rustyrar-native/Cargo.toml
B=$CARGO_TARGET_DIR/$T/release; S=$P/usr/share
install -Dm755 -s "$B/rustyrar" "$P/usr/bin/rustyrar"
install -Dm755 -s "$B/rustyrar-desktop" "$P/usr/bin/rustyrar-desktop"
install -Dm755 $L/rustyrar-menu "$P/usr/lib/rustyrar/rustyrar-menu"
install -Dm644 -t "$S/nemo/actions" $L/nemo/*.nemo_action
install -Dm644 -t "$S/applications" $L/dev.rustyrar.app.desktop
for s in 32 128; do
  install -Dm644 desktop/src-tauri/icons/${s}x$s.png "$S/icons/hicolor/${s}x$s/apps/dev.rustyrar.app.png"
done
install -Dm644 $L/debian/copyright "$S/doc/rustyrar/copyright"
gzip -9nc $L/debian/changelog > "$S/doc/rustyrar/changelog.Debian.gz"
chmod 644 "$S/doc/rustyrar/changelog.Debian.gz"
mkdir "$P/DEBIAN"
sed "s/^Installed-Size:.*/Installed-Size: $(du -sk "$P/usr" | cut -f1)/" $L/debian/control > "$P/DEBIAN/control"
chmod 755 "$P"; find "$P" -type d -exec chmod 755 {} +
V=$(sed -n 's/^Version: \(.*\)-.*/\1/p' $L/debian/control)
mkdir -p $OUT
dpkg-deb --root-owner-group -Zxz --build "$P" "$OUT/rustyrar_${V}_amd64.deb"
