#!/bin/sh
# Remove files older than $4 days (default 7) from /tmp and /var/tmp, and
# report how much space that freed. Jamf-style arguments: $1 is "/",
# $2 the hostname, $3 the user, $4 to $11 the policy's values.
days="${4:-7}"
before=$(df --output=avail / | tail -1)
find /tmp /var/tmp -xdev -type f -mtime +"$days" -delete 2>/dev/null
after=$(df --output=avail / | tail -1)
echo "Removed temp files older than $days days on $2; freed $(( (after - before) / 1024 )) MB"
