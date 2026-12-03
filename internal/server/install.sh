#!/bin/sh
# linux-mdm agent installer, served by mdm-server at /install.sh.
#
#   curl -fsSLk https://SERVER:8443/install.sh | sudo sh -s -- 'mdm1:...'
#
# -k is only for this script. Before downloading anything else it fetches
# the server CA and checks it against the fingerprint inside the enrollment
# string; every later download is verified against that CA. Read the script
# first if you prefer: it installs the mdm-agent package, enrolls and starts
# the agent.
set -eu

die() { echo "install: $*" >&2; exit 1; }

[ $# -eq 1 ] || die "usage: sh install.sh 'mdm1:...'"
enrollment=$1
[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
case $enrollment in mdm1:*) ;; *) die "the enrollment string must start with mdm1:" ;; esac
for c in curl openssl sha256sum base64; do
	command -v "$c" >/dev/null 2>&1 || die "$c is required"
done

# Decode the enrollment string (unpadded base64url JSON).
b64=$(printf '%s' "${enrollment#mdm1:}" | tr '_-' '/+')
case $(( ${#b64} % 4 )) in 2) b64="$b64==" ;; 3) b64="$b64=" ;; esac
json=$(printf '%s' "$b64" | base64 -d 2>/dev/null) || die "the enrollment string is damaged"
field() { printf '%s' "$json" | sed -n "s/.*\"$1\" *: *\"\([^\"]*\)\".*/\1/p"; }
url=$(field url)
fp=$(field ca_sha256)
[ -n "$url" ] && [ ${#fp} -eq 64 ] || die "the enrollment string is incomplete"
url=${url%/}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "Checking the server at $url ..."
curl -fsSk "$url/ca.crt" -o "$tmp/ca.crt" || die "could not reach $url"
got=$(openssl x509 -in "$tmp/ca.crt" -outform der | sha256sum | cut -d' ' -f1)
[ "$got" = "$fp" ] || die "server CA fingerprint $got does not match the enrollment string; not installing"

fetch() { curl -fsS --cacert "$tmp/ca.crt" "$url/downloads/$1" -o "$tmp/$1"; }

machine=$(uname -m)
if command -v dpkg >/dev/null 2>&1; then
	arch=$(dpkg --print-architecture)
	pkg=$(curl -fsS --cacert "$tmp/ca.crt" "$url/downloads/latest?format=deb&arch=$arch") || die "the server has no .deb for $arch"
	fetch "$pkg" || die "download $pkg failed"
	echo "Installing $pkg ..."
	if command -v apt-get >/dev/null 2>&1; then
		DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$tmp/$pkg" >/dev/null
	else
		dpkg -i "$tmp/$pkg" >/dev/null
	fi
elif command -v rpm >/dev/null 2>&1; then
	pkg=$(curl -fsS --cacert "$tmp/ca.crt" "$url/downloads/latest?format=rpm&arch=$machine") || die "the server has no .rpm for $machine"
	fetch "$pkg" || die "download $pkg failed"
	echo "Installing $pkg ..."
	if command -v dnf >/dev/null 2>&1; then
		dnf install -y -q "$tmp/$pkg" >/dev/null
	else
		rpm -U --replacepkgs "$tmp/$pkg"
	fi
else
	die "neither dpkg nor rpm found; this installer supports Debian, Ubuntu, Raspberry Pi OS and Fedora"
fi

if [ -f /var/lib/linux-mdm/enrollment.json ] && [ ! -f /var/lib/linux-mdm/revoked ]; then
	echo "This device is already enrolled; keeping its enrollment."
else
	# A revoked enrollment is moved aside by enroll, which starts over.
	mdm-agent enroll "$enrollment"
fi

if [ -d /run/systemd/system ]; then
	systemctl daemon-reload
	systemctl enable --now mdm-agent.service
	echo "Done. The agent is running: systemctl status mdm-agent"
else
	echo "Done. systemd is not running here; start the agent with: mdm-agent run"
fi
