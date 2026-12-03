#!/bin/sh
# build-deb.sh VERSION ARCH BINARY OUTDIR
# Packages a prebuilt mdm-agent binary as mdm-agent_VERSION_ARCH.deb.
set -eu
version=$1 arch=$2 bin=$3 out=$4
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
chmod 755 "$work"
trap 'rm -rf "$work"' EXIT

install -Dm0755 "$bin" "$work/usr/bin/mdm-agent"
install -Dm0644 "$root/packaging/systemd/mdm-agent.service" "$work/usr/lib/systemd/system/mdm-agent.service"
install -Dm0644 "$root/packaging/desktop/linux-mdm-self-service.desktop" "$work/usr/share/applications/linux-mdm-self-service.desktop"
mkdir -p "$work/DEBIAN"
install -m0755 "$root/packaging/deb/postinst" "$root/packaging/deb/prerm" "$root/packaging/deb/postrm" "$work/DEBIAN/"
size=$(du -sk "$work/usr" | awk '{s+=$1} END {print s}')
cat > "$work/DEBIAN/control" <<CONTROL
Package: mdm-agent
Version: $version
Architecture: $arch
Maintainer: linux-mdm <noreply@linux-mdm.invalid>
Installed-Size: $size
Depends: systemd
Section: admin
Priority: optional
Homepage: https://github.com/mr-mish/linux-mdm
Description: linux-mdm device agent
 Enrolls this device with a linux-mdm server, keeps a connection to it,
 enforces signed configuration profiles and reports status and inventory.
CONTROL
mkdir -p "$out"
dpkg-deb --root-owner-group -Zgzip --build "$work" "$out/mdm-agent_${version}_${arch}.deb" >/dev/null
echo "$out/mdm-agent_${version}_${arch}.deb"
