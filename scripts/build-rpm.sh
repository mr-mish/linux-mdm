#!/bin/sh
# build-rpm.sh VERSION ARCH BINARY OUTDIR   (ARCH is x86_64 or aarch64)
# Packages a prebuilt mdm-agent binary as mdm-agent-VERSION-1.ARCH.rpm.
# Needs rpmbuild (Fedora: rpm-build, Debian/Ubuntu: rpm).
set -eu
version=$1 arch=$2 bin=$3 out=$4
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
chmod 755 "$work"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/src"
cp "$bin" "$work/src/mdm-agent"
cp "$root/packaging/systemd/mdm-agent.service" "$work/src/"
cp "$root/packaging/desktop/linux-mdm-self-service.desktop" "$work/src/"
rpmbuild -bb --quiet \
	--target "$arch" \
	--define "_topdir $work/rpmbuild" \
	--define "pkg_version $version" \
	--define "src_dir $work/src" \
	--define "_build_id_links none" \
	"$root/packaging/rpm/mdm-agent.spec"
mkdir -p "$out"
cp "$work"/rpmbuild/RPMS/*/*.rpm "$out/"
ls "$out"/mdm-agent-"$version"-1.*"$arch".rpm
