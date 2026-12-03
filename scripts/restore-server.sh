#!/bin/sh
# restore-server.sh BACKUP_DIR
#
# Puts the server back to a backup made by upgrade-server.sh: the code it
# ran, its database and its data volume (device CA). Devices enrolled after
# the backup was made are lost and must enroll again.
#
#   scripts/restore-server.sh deploy/backups/20261203-140000-0.7.0
set -eu

die() { echo "restore: $*" >&2; exit 1; }
say() { printf '\n==> %s\n' "$*"; }

cd "$(dirname "$0")/.."
[ $# -eq 1 ] || die "usage: scripts/restore-server.sh deploy/backups/<backup>"
backup=${1%/}
for f in db.dump serverdata.tgz git-rev; do
	[ -s "$backup/$f" ] || die "$backup/$f is missing; not a backup from upgrade-server.sh"
done
compose="docker compose -f deploy/docker-compose.yml"
rev=$(cat "$backup/git-rev")

echo "This replaces the server's database and data volume with $backup"
echo "and goes back to code $rev (version $(cat "$backup/version" 2>/dev/null || echo unknown))."
if [ "${MDM_RESTORE_YES:-}" != 1 ]; then
	printf 'Type "restore" to continue: '
	read -r answer
	[ "$answer" = restore ] || die "cancelled"
fi

say "Stopping the server"
$compose stop server

say "Restoring the code"
branch=$(git symbolic-ref -q --short HEAD || true)
if [ -n "$branch" ]; then
	git reset -q --keep "$rev" || die "could not move $branch to $rev (local changes?)"
else
	git checkout -q "$rev"
fi
[ -f "$backup/env" ] && [ ! -f deploy/.env ] && cp "$backup/env" deploy/.env

say "Restoring the database"
$compose up -d postgres >/dev/null
for _ in $(seq 30); do
	$compose exec -T postgres pg_isready -U mdm >/dev/null 2>&1 && break
	sleep 2
done
$compose exec -T postgres dropdb -U mdm --if-exists mdm
$compose exec -T postgres createdb -U mdm mdm
$compose exec -T postgres pg_restore -U mdm -d mdm --no-owner <"$backup/db.dump"

say "Restoring the data volume"
docker run --rm -v deploy_serverdata:/data -v "$(pwd)/$backup:/backup:ro" postgres:16 \
	sh -c 'find /data -mindepth 1 -delete && tar xzf /backup/serverdata.tgz -C /data && chown -R 65532:65532 /data'

say "Starting the server"
$compose up -d --build
for _ in $(seq 60); do
	if curl -fsk https://localhost:8443/healthz >/dev/null 2>&1; then
		say "Restored $backup"
		exit 0
	fi
	sleep 2
done
$compose logs --tail 30 server >&2 || true
die "the server did not come up after the restore; see the log above"
