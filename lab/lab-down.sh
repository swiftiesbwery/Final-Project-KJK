#!/usr/bin/env bash
# Hapus semua namespace lab (veth dan bridge ikut terhapus). Dipanggil oleh nfw-lab.service saat stop.
for ns in $(ip netns list | awk '{print $1}' | grep '^dev-' || true); do ip netns del "$ns"; rm -rf "/etc/netns/$ns"; done
for ns in office office2 office3 dmz dns data rtr edge inet ext sensor; do ip netns del "$ns" 2>/dev/null || true; done
echo "lab down"
