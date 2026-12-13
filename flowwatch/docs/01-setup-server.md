# 1. Setup server

| Item | Nilai |
|---|---|
| Platform | Azure for Students |
| Resource group | flowwatch |
| VM | server, Standard B2as_v2 (2 vCPU, 8 GB) |
| OS | Ubuntu 24.04 x64 |
| Region | India South Central |
| IP privat | 172.16.0.4 |

## Akses
- SSH memakai key pair (file key tidak disimpan di repo).
- Aturan inbound port 22 dibatasi ke IP publik pengelola.

## Paket
    sudo apt update
    sudo apt install -y nginx softflowd nfdump python3
