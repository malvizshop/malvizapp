#!/usr/bin/env bash
D=/var/backups/malviz; mkdir -p $D
python3 -c "import sqlite3,time;s=sqlite3.connect('$(dirname "$0")/hpp.db');s.backup(sqlite3.connect('$D/hpp-'+time.strftime('%Y%m%d')+'.db'))"
find $D -name 'hpp-*.db' -mtime +14 -delete
