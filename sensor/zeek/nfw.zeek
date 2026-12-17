# Log dalam format JSON
@load policy/tuning/json-logs

# Catat MAC asal dan tujuan di conn.log
@load policy/protocols/conn/mac-logging

# Kesehatan sensor
@load misc/capture-loss
@load misc/stats

# Abaikan validasi checksum
redef ignore_checksums = T;

# Rotasi log tiap jam, hasil rotasi dipindah ke folder arsip
redef Log::default_rotation_interval = 1 hr;
redef Log::default_rotation_dir = "/var/log/zeek/archive";

