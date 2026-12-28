#!/bin/sh
set -eu

: "${DATABASE_URL:?DATABASE_URL is required}"

BACKUP_DIR="${BACKUP_DIR:-./backups}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="${BACKUP_DIR}/localsharing-${STAMP}.sql.gz"
TMP_FILE="${OUT_FILE}.tmp"

mkdir -p "$BACKUP_DIR"
umask 077

pg_dump --no-owner --no-acl "$DATABASE_URL" | gzip -c > "$TMP_FILE"

if [ ! -s "$TMP_FILE" ]; then
  rm -f "$TMP_FILE"
  echo "Backup failed: output archive is empty" >&2
  exit 1
fi

mv "$TMP_FILE" "$OUT_FILE"
echo "Backup created: ${OUT_FILE}"

# Prune backups older than RETENTION_DAYS.
find "$BACKUP_DIR" -type f -name 'localsharing-*.sql.gz' -mtime "+${RETENTION_DAYS}" -delete
