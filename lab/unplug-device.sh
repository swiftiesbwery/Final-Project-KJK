#!/usr/bin/env bash
# Cabut perangkat yang dicolok dengan plug-device.sh.   unplug-device.sh <nama>
set -uo pipefail
NAME="${1:?pakai: unplug-device.sh <nama>}"
ip netns exec rtr nft delete chain netdev tap "in_p-$NAME" 2>/dev/null || true
ip netns del "dev-$NAME" 2>/dev/null && echo "dicabut: dev-$NAME" || echo "dev-$NAME tidak ada"
rm -rf "/etc/netns/dev-$NAME"
