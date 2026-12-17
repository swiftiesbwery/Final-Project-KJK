#!/usr/bin/env bash
# Tampilkan proses yang hidup di namespace lab, dan yang TERTINGGAL di namespace lama.
# Jalankan dengan sudo. Proses di namespace VM biasa tidak ditampilkan.
root=$(readlink /proc/1/ns/net)
declare -A lab
for n in $(ip netns list | awk '{print $1}'); do lab[$(ip netns exec "$n" readlink /proc/self/ns/net)]=$n; done
for p in $(ls /proc | grep -E '^[0-9]+$'); do
  ns=$(readlink /proc/$p/ns/net 2>/dev/null) || continue
  [ "$ns" = "$root" ] && continue
  echo "${lab[$ns]:-TERTINGGAL} | $(ps -o user=,pid=,etime=,cmd= -p $p)"
done | sort
