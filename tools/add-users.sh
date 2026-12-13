#!/usr/bin/env bash
# Buat user Linux untuk tiap anggota dari public key mereka. Jalankan di setiap VM.
#
# Pemakaian:  sudo ./add-users.sh keys.txt
# Format keys.txt (satu orang per baris):
#   <username> ssh-ed25519 AAAA...isi-public-key... <komentar-opsional>
#
# Aman dijalankan ulang: user yang sudah ada tidak dibuat dua kali, key-nya diperbarui.
# User mendapat sudo tanpa password (user tidak punya password; login hanya dengan key).
set -euo pipefail
KEYS="${1:-keys.txt}"
[ -f "$KEYS" ] || { echo "file $KEYS tidak ada"; exit 1; }

while read -r user key; do
  [ -z "${user:-}" ] && continue
  case "$user" in \#*) continue ;; esac
  if ! [[ "$user" =~ ^[a-z][a-z0-9_-]{0,31}$ ]]; then echo "LEWATI $user: username harus huruf kecil, tanpa spasi"; continue; fi
  if ! [[ "$key" =~ ^ssh-(ed25519|rsa)\  ]]; then echo "LEWATI $user: bukan public key (harus diawali ssh-ed25519/ssh-rsa)"; continue; fi
  if ! echo "$key" | ssh-keygen -lf - >/dev/null 2>&1; then echo "LEWATI $user: public key rusak/terpotong"; continue; fi

  id "$user" >/dev/null 2>&1 || adduser --disabled-password --gecos "" "$user" >/dev/null
  usermod -aG sudo "$user"
  echo "$user ALL=(ALL) NOPASSWD:ALL" > "/etc/sudoers.d/$user"
  chmod 440 "/etc/sudoers.d/$user"
  install -d -m 700 -o "$user" -g "$user" "/home/$user/.ssh"
  echo "$key" > "/home/$user/.ssh/authorized_keys"
  chown "$user:$user" "/home/$user/.ssh/authorized_keys"
  chmod 600 "/home/$user/.ssh/authorized_keys"
  echo "OK $user  $(echo "$key" | ssh-keygen -lf - | awk '{print $2}')"
done < "$KEYS"

# Pastikan aturan sudo tidak rusak (file sudoers yang rusak bisa membuat sudo tidak bisa dipakai)
visudo -c >/dev/null && echo "sudoers OK" || echo "PERINGATAN: sudoers bermasalah, cek /etc/sudoers.d/"
