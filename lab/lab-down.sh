#!/usr/bin/env bash
# Hapus semua namespace lab v2 (veth dan bridge ikut terhapus).
systemctl stop zeek-sensor nfw-resolver nfw-dns@inet nfw-dns@ext nfw-web@dmz nfw-web@ext nfw-web@inet postgresql@16-main 2>/dev/null || true
for ns in $(ip netns list | awk '{print $1}' | grep '^dev-' || true); do ip netns del "$ns"; rm -rf "/etc/netns/$ns"; done
for ns in office office2 office3 dmz dns data rtr edge inet ext sensor; do ip netns del "$ns" 2>/dev/null || true; done
echo "lab down"
