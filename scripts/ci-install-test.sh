#!/bin/sh
# ci-install-test.sh IMAGE[@arm64]...
#
# IMAGE@arm64 runs the arm64 variant (needs qemu binfmt on an amd64 host),
# standing in for a Raspberry Pi.
#
# End-to-end check of the device install path on real distro images: starts
# mdm-server with the freshly built packages, runs install.sh inside each
# container (host network), starts the agent there, assigns a report-only
# baseline and waits until every device is online and has reported all
# declarations. Needs docker, jq, and `make build packages` done first.
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
cleanup() {
	for c in $(cat "$work/containers" 2>/dev/null); do docker rm -f "$c" >/dev/null 2>&1 || true; done
	[ -n "${server_pid:-}" ] && kill "$server_pid" 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT

export MDM_ADMIN_TOKEN=ci-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
export MDM_SERVER=https://localhost:8443 MDM_CA_FILE="$work/data/ca.crt"
bin/mdmctl keys init --out "$work/keys" >/dev/null
bin/mdm-server --listen 127.0.0.1:8443 --public-url "$MDM_SERVER" --data-dir "$work/data" \
	--keys-dir "$work/keys/server" --downloads-dir dist/packages >"$work/server.log" 2>&1 &
server_pid=$!
for _ in $(seq 50); do [ -f "$work/data/ca.crt" ] && curl -fsk "$MDM_SERVER/healthz" >/dev/null 2>&1 && break; sleep 0.2; done

sed 's/enforcement: remediate/enforcement: report/' examples/baseline.yaml >"$work/baseline.yaml"
bin/mdmctl profile apply -f "$work/baseline.yaml" >/dev/null
bin/mdmctl profile assign baseline --all >/dev/null

n=0
for spec in "$@"; do
	n=$((n + 1))
	image=${spec%@*}
	platform=
	case $spec in *@arm64) platform="--platform linux/arm64" ;; esac
	token=$(bin/mdmctl token create --label "$spec" 2>/dev/null)
	name=mdm-ci-$n
	echo "$name" >>"$work/containers"
	case $image in
	fedora*) prep="dnf install -y -q curl openssl >/dev/null" ;;
	*) prep="apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl openssl ca-certificates >/dev/null" ;;
	esac
	# shellcheck disable=SC2086
	docker run -d --name "$name" --network host $platform "$image" sh -c "
		set -e
		$prep
		curl -fsSLk $MDM_SERVER/install.sh | sh -s -- '$token'
		exec mdm-agent run" >/dev/null
done

echo "Waiting for $n devices to install, enroll and report ..."
deadline=$(( $(date +%s) + 600 ))
auth="Authorization: Bearer $MDM_ADMIN_TOKEN"
while :; do
	devs=$(curl -fsS --cacert "$MDM_CA_FILE" -H "$auth" "$MDM_SERVER/v1/admin/devices")
	ready=$(printf '%s' "$devs" | jq '[.[] | select(.online and ((.compliance // {}) | to_entries | map(select(.key != "pending") | .value) | add // 0) == 4)] | length')
	[ "$ready" -eq "$n" ] && break
	if [ "$(date +%s)" -gt "$deadline" ]; then
		echo "only $ready of $n devices ready" >&2
		printf '%s' "$devs" | jq . >&2
		for c in $(cat "$work/containers"); do echo "--- $c"; docker logs "$c" 2>&1 | tail -20; done >&2
		tail -30 "$work/server.log" >&2
		exit 1
	fi
	sleep 3
done
bin/mdmctl devices list
printf '%s' "$devs" | jq -e '[.[].arch] | unique | length' >/dev/null
printf '%s' "$devs" | jq -r '.[] | "\(.os_pretty_name) \(.arch): \(.compliance)"'
echo "All $n devices installed from packages, enrolled and reported."
