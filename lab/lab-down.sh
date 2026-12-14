#!/usr/bin/env bash
# Hapus semua namespace lab v2 (veth dan bridge ikut terhapus).
systemctl stop zeek-sensor 2>/dev/null || true
for ns in office office2 office3 dmz dns data rtr edge inet ext sensor; do ip netns del "$ns" 2>/dev/null || true; done
echo "lab down"
