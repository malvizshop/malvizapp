# Malviz HPP

Aplikasi HPP, resep, dan harga jual untuk MALVIZ COFFEE. Server hanya memakai Python bawaan (tanpa pip).

## Struktur folder

```
server.py        server (API, login, penyimpanan)
web/             tampilan: index.html (setelah login), login.html
data/            DATABASE + foto + akun  -> TIDAK masuk git, wajib di-backup
install.sh       pasang layanan otomatis (autostart, backup harian, firewall)
backup.sh        backup database (jalan otomatis 02:30, simpan 14 hari)
```

## Pasang di server baru (Ubuntu/Debian)

```bash
sudo git clone git@github.com:malvizshop/malvizapp.git /opt/malviz-hpp
sudo chown -R $USER: /opt/malviz-hpp
cd /opt/malviz-hpp && git config user.name "malviz" && git config user.email "malvizshop@gmail.com"
```

Pindahkan data dari server lama (hentikan server lama dulu):

```bash
# di server lama
sudo systemctl stop malviz-hpp
scp /opt/malviz-hpp/data/hpp.db USER@IP_BARU:/tmp/hpp.db
# di server baru
mkdir -p /opt/malviz-hpp/data && mv /tmp/hpp.db /opt/malviz-hpp/data/hpp.db
```

Lalu jalankan installer (port default 8080, ubah dengan `HPP_PORT=8090 sudo -E bash install.sh`):

```bash
cd /opt/malviz-hpp && sudo bash install.sh
```

Tanpa data lama? Buat akun owner pertama:
`python3 server.py owner` (password minimal 10 karakter).

## Sehari-hari

| Tugas | Perintah |
| --- | --- |
| Status | `systemctl status malviz-hpp` |
| Log | `journalctl -u malviz-hpp -n 50` |
| Restart | `sudo systemctl restart malviz-hpp` |
| Update kode | `cd /opt/malviz-hpp && git pull && sudo systemctl restart malviz-hpp` |
| Simpan perubahan | `git add -A && git commit -m "keterangan" && git push` |
| Backup manual | `sudo bash backup.sh` |
| Lupa password owner | `sudo systemctl stop malviz-hpp && python3 server.py owner && sudo systemctl start malviz-hpp` |

## Restore dari backup

```bash
sudo systemctl stop malviz-hpp
sudo cp /var/backups/malviz/hpp-TANGGAL.db /opt/malviz-hpp/data/hpp.db
sudo chown $USER: /opt/malviz-hpp/data/hpp.db && chmod 600 /opt/malviz-hpp/data/hpp.db
sudo systemctl start malviz-hpp
```

Backup ada di disk yang sama dengan server. Salin `/var/backups/malviz` ke PC atau flashdisk secara berkala.

## Keamanan

- Password di-hash PBKDF2 600.000 putaran; hash lama otomatis dinaikkan saat login berikutnya.
- 5 kali salah login dari satu IP: diblokir 15 menit. Sesi habis 12 jam.
- Karyawan hanya menerima resep yang tampil (tanpa harga, biaya, bahan, atau pemasok) dan tidak bisa menulis data.
- Gambar diperiksa jenisnya (JPG/PNG/WebP). Data tidak valid ditolak server.
- Layanan berjalan dengan pembatasan systemd; hanya folder `data/` yang bisa ditulis.
- Akses hanya lewat jaringan lokal. Jika dibuka ke internet, pasang HTTPS di depan server (Cloudflare Tunnel atau Caddy).
