#!/bin/sh
# Copies new backups to the bucket every hour. It never deletes anything there.
set -u

while :; do
    delay=300
    # The server creates one every 24 hours.
    recent=$(find /backups -name 'vault-*.db.age' -mmin -1560 | head -n 1)
    if [ -z "$recent" ]; then
        echo "there is no backup from the last 26 hours" >&2
    elif rclone copy /backups "s3:$S3_BUCKET/backups" --max-age 30d --immutable \
        --include 'vault-*.db.age' --include 'vault-*.db.age.sha256'; then
        delay=3600
        touch /tmp/uploaded
        if [ -n "${PING_URL:-}" ]; then
            wget -q -T 20 -O /dev/null "$PING_URL" || echo "the ping failed" >&2
        fi
    fi
    sleep "$delay"
done
