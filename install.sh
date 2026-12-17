#!/usr/bin/env bash
set -e
[ "$(id -u)" = 0 ] || { echo "Jalankan: sudo bash install.sh"; exit 1; }
APP="$(cd "$(dirname "$0")" && pwd)"
RUN="${SUDO_USER:-root}"
apt-get update -y && apt-get install -y python3 sqlite3 git
chown -R "$RUN":"$RUN" "$APP"
cat > /etc/systemd/system/malviz-hpp.service <<UNIT
[Unit]
Description=Malviz HPP
After=network.target
[Service]
User=$RUN
WorkingDirectory=$APP
ExecStart=/usr/bin/python3 $APP/server.py
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
echo "30 2 * * * root bash $APP/backup.sh" > /etc/cron.d/malviz-backup
systemctl daemon-reload
systemctl enable --now malviz-hpp
command -v ufw >/dev/null && ufw status | grep -q active && ufw allow 8090/tcp || true
echo "Selesai. Buka http://$(hostname -I | awk '{print $1}'):8090"
