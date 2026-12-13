# 2. Pencatatan flow

- `softflowd` menangkap traffic di `eth0` dan mengekspor NetFlow v9 ke 127.0.0.1:9995.
- `nfcapd` menyimpannya di `~/flows`, satu file per 60 detik.

## Pemasangan
    mkdir -p ~/flows
    sudo systemctl disable --now softflowd
    sudo cp systemd/flow-*.service /etc/systemd/system/
    sudo systemctl daemon-reload
    sudo systemctl enable --now flow-collect flow-sensor

## Deteksi
    python3 watch.py learn   # rekam baseline
    python3 watch.py watch   # pantau

Alert muncul bila ada pasangan IP dan port baru, atau lebih dari 20 record flow per file.

## Keterbatasan
- Flow tidak menunjukkan isi paket atau berhasil tidaknya login.
- Baseline awal hanya berisi koneksi SSH pengelola.
- Port tujuan 10000 ke atas diabaikan.
