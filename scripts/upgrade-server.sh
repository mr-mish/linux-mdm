#!/bin/sh
# upgrade-server.sh [GIT_REF]
#
# Upgrades the Docker Compose server in place, from the repository root on
# the server:
#
#   scripts/upgrade-server.sh            # newest main from GitHub
#   scripts/upgrade-server.sh v0.9.0     # a tag, branch or commit
#
# 1. Checks deploy/.env and deploy/keys, so the new server comes up with the
#    same address, admin token and keys.
# 2. Backs up the database and the server's data volume (device CA) to
#    deploy/backups/<time>-<version>/. scripts/restore-server.sh puts one back.
# 3. Updates the code, builds the new image while the old server keeps
#    running, then restarts it. The server applies database migrations
#    itself when it starts.
# 4. Waits for /healthz. If the new server doesn't come up, it goes back to
#    the previous code and starts that again.
#
# Agents then update themselves to the new version when they reconnect, if
# automatic agent updates are on (console: Fleet). See docs/install/upgrade.md.
set -eu

die() { echo "upgrade: $*" >&2; exit 1; }
say() { printf '\n==> %s\n' "$*"; }

cd "$(dirname "$0")/.."
ref=${1:-origin/main}
compose="docker compose -f deploy/docker-compose.yml"
keep=${MDM_KEEP_BACKUPS:-10}

# --- 1. Preflight -----------------------------------------------------------
say "Checking settings"
command -v docker >/dev/null 2>&1 || die "docker is not installed"
docker compose version >/dev/null 2>&1 || die "the Docker Compose plugin is missing (apt install docker-compose-v2)"
command -v curl >/dev/null 2>&1 || die "curl is required"
[ -f deploy/.env ] || die "deploy/.env is missing. Create it with MDM_PUBLIC_HOST=<address devices use> and MDM_ADMIN_TOKEN=<token> (docs/install/fleet.md)"
envval() { sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" deploy/.env | tail -n1 | tr -d '"'"'"; }
host=$(envval MDM_PUBLIC_HOST)
token=$(envval MDM_ADMIN_TOKEN)
[ -n "$host" ] || die "MDM_PUBLIC_HOST is not set in deploy/.env"
[ -n "$token" ] || die "MDM_ADMIN_TOKEN is not set in deploy/.env"
case $host in
localhost | 127.* | ::1) die "MDM_PUBLIC_HOST is $host; devices can't reach that. Set it to the address devices use" ;;
esac
[ -d deploy/keys/server ] || die "deploy/keys/server is missing; the server needs its signing keys"
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
	git status --short --untracked-files=no
	die "the repository has local changes (above). Commit or stash them first"
fi
echo "Public address: $host"

running=$($compose ps --status running --services 2>/dev/null | grep -cx server || true)
from=unknown
if [ "$running" -gt 0 ]; then
	from=$($compose exec -T server /usr/bin/mdm-server --version 2>/dev/null | tr -d '\r' || echo unknown)
	# A server that is running on the wrong address is worth knowing about.
	if $compose logs --no-log-prefix server 2>/dev/null | grep 'server listening' | tail -n1 | grep -q 'public_url=https://localhost'; then
		echo "Note: the running server uses localhost as its public address; this upgrade fixes that with $host."
	fi
fi
prev=$(git rev-parse HEAD)
echo "Running version: $from ($(git rev-parse --short HEAD))"

# --- 2. Backup --------------------------------------------------------------
stamp=$(date -u +%Y%m%d-%H%M%S)
backup=deploy/backups/$stamp-$from
say "Backing up to $backup"
mkdir -p "$backup"
chmod 700 deploy/backups "$backup"
$compose up -d postgres >/dev/null
for _ in $(seq 30); do
	$compose exec -T postgres pg_isready -U mdm >/dev/null 2>&1 && break
	sleep 2
done
$compose exec -T postgres pg_dump -U mdm -Fc mdm >"$backup/db.dump" || die "database backup failed; nothing was changed"
[ -s "$backup/db.dump" ] || die "database backup is empty; nothing was changed"
docker run --rm -v deploy_serverdata:/data:ro -v "$(pwd)/$backup:/backup" postgres:16 \
	tar czf /backup/serverdata.tgz -C /data . || die "data volume backup failed; nothing was changed"
cp deploy/.env "$backup/env"
echo "$prev" >"$backup/git-rev"
echo "$from" >"$backup/version"
ls -lh "$backup"
# Keep the newest $keep backups.
ls -1d deploy/backups/*/ 2>/dev/null | sort | head -n -"$keep" | while read -r old; do
	rm -rf "$old"
done

# back returns the checkout to the code that was running.
back() {
	if [ -n "$branch" ] && [ "$(git symbolic-ref -q --short HEAD || true)" = "$branch" ]; then
		git reset -q --keep "$prev"
	else
		git checkout -q "${branch:-$prev}"
		[ -z "$branch" ] || git reset -q --keep "$prev"
	fi
}

# --- 3. Update and restart --------------------------------------------------
say "Updating code to $ref"
git fetch --tags -q origin
branch=$(git symbolic-ref -q --short HEAD || true)
if [ "$ref" = origin/main ] && [ "$branch" = main ]; then
	git merge -q --ff-only origin/main || die "main has local commits that aren't on GitHub; nothing was changed"
else
	git checkout -q --detach "$ref" 2>/dev/null || git checkout -q --detach "origin/$ref" || die "unknown version $ref"
fi
to_rev=$(git rev-parse --short HEAD)
echo "Now at $(cat VERSION 2>/dev/null || echo '?') ($to_rev)"

say "Building the new server image (the old server keeps running)"
$compose build -q server || {
	back
	die "build failed; back on the previous code, the running server was not touched"
}

say "Restarting the server"
$compose up -d

healthy() {
	for i in $(seq 60); do
		curl -fsk "https://localhost:8443/healthz" >/dev/null 2>&1 && return 0
		# A server that keeps crashing won't get better; don't wait 2 minutes.
		if [ "$i" -ge 10 ] && [ "$($compose ps -a --format '{{.State}}' server 2>/dev/null)" = restarting ]; then
			return 1
		fi
		sleep 2
	done
	return 1
}

if ! healthy; then
	echo "The new server did not become healthy. Last log lines:" >&2
	$compose logs --tail 30 server >&2 || true
	say "Rolling back to the previous code ($prev)"
	back
	$compose up -d --build
	healthy || die "the previous version did not come back either. Restore the backup: scripts/restore-server.sh $backup"
	die "upgrade failed; the previous version runs again. If it misbehaves, restore the backup: scripts/restore-server.sh $backup"
fi

to=$($compose exec -T server /usr/bin/mdm-server --version 2>/dev/null | tr -d '\r' || echo unknown)
versions=$(curl -fsk -H "Authorization: Bearer $token" https://localhost:8443/v1/admin/versions 2>/dev/null || true)

say "Upgraded $from -> $to"
echo "Backup: $backup"
case $versions in
*'"auto_update":true'*) echo "Agents update themselves to $to when they reconnect (automatic agent updates are on)." ;;
*'"auto_update":false'*) echo "Automatic agent updates are off. Update agents from the console (Devices > Update agents now) or: mdmctl agents update --all" ;;
esac
manual=$(printf '%s' "$versions" | sed -n 's/.*"manual":\([0-9]*\).*/\1/p')
if [ "${manual:-0}" -gt 0 ]; then
	echo "$manual device(s) run an agent from before 0.9.0, which can't update itself: run the install command on them once more (docs/install/upgrade.md)."
fi
echo "If something is wrong: scripts/restore-server.sh $backup"
