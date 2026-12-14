#!/usr/bin/env bash
# Hapus semua namespace lab (veth ikut terhapus).
systemctl stop zeek-sensor 2>/dev/null || true
for ns in office dmz data rtr edge inet sensor; do ip netns del "$ns" 2>/dev/null || true; done
echo "lab down"
