#!/usr/bin/env bash
# Pasang atau perbarui layanan Malviz HPP (autostart, backup harian, firewall).
# Jalankan:  sudo bash install.sh        (aman dijalankan berulang kali)
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Jalankan dengan: sudo bash install.sh"; exit 1; }
APP="$(cd "$(dirname "$0")" && pwd)"
RUN="${SUDO_USER:-root}"
PORT="${HPP_PORT:-8090}"
[ -f "$APP/server.py" ] && [ -f "$APP/web/index.html" ] && [ -f "$APP/web/login.html" ] || { echo "server.py atau folder web/ tidak lengkap di $APP"; exit 1; }

command -v python3 >/dev/null && command -v git >/dev/null || { apt-get update -y && apt-get install -y python3 git; }

mkdir -p "$APP/data"; chown "$RUN":"$RUN" "$APP/data"; chmod 700 "$APP/data"
[ -f "$APP/data/hpp.db" ] && { chown "$RUN":"$RUN" "$APP/data/hpp.db"; chmod 600 "$APP/data/hpp.db"; }

systemctl stop malviz-hpp 2>/dev/null || true
pkill -f "python3 $APP/server.py" 2>/dev/null || true; sleep 1

case "$APP" in /home/*) PH=read-only;; *) PH=true;; esac
cat > /etc/systemd/system/malviz-hpp.service <<UNIT
[Unit]
Description=Malviz HPP
After=network.target

[Service]
User=$RUN
WorkingDirectory=$APP
Environment=HPP_PORT=$PORT
ExecStart=/usr/bin/python3 $APP/server.py
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=$PH
ReadWritePaths=$APP/data
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
UNIT

echo "30 2 * * * root /bin/bash $APP/backup.sh >> /var/log/malviz-backup.log 2>&1" > /etc/cron.d/malviz-backup
chmod 644 /etc/cron.d/malviz-backup

if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  NET="$(ip -o -4 route show scope link proto kernel 2>/dev/null | awk '{print $1}' | head -1)"
  if [ -n "$NET" ]; then ufw allow from "$NET" to any port "$PORT" proto tcp; else ufw allow "$PORT"/tcp; fi
fi

systemctl daemon-reload
systemctl enable malviz-hpp >/dev/null 2>&1
systemctl restart malviz-hpp
sleep 2

if systemctl is-active --quiet malviz-hpp && curl -fsS -D - -o /dev/null "http://127.0.0.1:$PORT/" 2>/dev/null | grep -qi '^x-frame-options'; then
  echo "SELESAI. Server baru berjalan: http://$(hostname -I | awk '{print $1}'):$PORT"
else
  echo "GAGAL start. Log terakhir:"; journalctl -u malviz-hpp -n 25 --no-pager
  echo "Kalau ada layanan lama yang memakai port $PORT, hentikan dulu lalu jalankan ulang."; exit 1
fi
