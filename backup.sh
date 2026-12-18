#!/usr/bin/env bash
# Backup database dengan aman (konsisten walau server sedang jalan). Dijalankan otomatis tiap 02:30.
# Manual:  sudo bash backup.sh     Lokasi: /var/backups/malviz (simpan 14 hari)
set -euo pipefail
APP="$(cd "$(dirname "$0")" && pwd)"
OUT="${BACKUP_DIR:-/var/backups/malviz}"
umask 077; mkdir -p "$OUT"
python3 - "$APP/data/hpp.db" "$OUT/hpp-$(date +%Y%m%d-%H%M).db" <<'PY'
import sqlite3, sys
s = sqlite3.connect(sys.argv[1]); d = sqlite3.connect(sys.argv[2]); s.backup(d)
r = d.execute('pragma integrity_check').fetchone()[0]; d.close(); s.close()
if r != 'ok': sys.exit('Backup gagal, integrity_check: ' + r)
PY
find "$OUT" -name 'hpp-*.db' -mtime +14 -delete
echo "Backup tersimpan di $OUT"
