# samples/

Data contoh untuk pengujian.

- `alerts-mock.jsonl`: alert mentah seperti keluaran detektor (`ti`, `triage`, `response` bernilai null).
- `alerts-mock-final.jsonl`: alert yang sudah dilengkapi threat intel dan triage note; satu di antaranya memuat usulan aturan firewall.

Nilai di dalamnya (angka, uid, ID ATT&CK) hanya contoh.

## zeek/spike/

`conn.log` asli dari Zeek 8.0.12 di VM-lab (Azure), hasil `lab/lab-test.sh` pada lab spike (v1, sebelum bridge; MAC di sampel ini masih acak):
- 192.168.10.50 (office) → 172.16.10.10 (dmz) port 9000: transfer 1.000.000 byte, `SF`, MAC di `orig_l2_addr`
- 172.16.20.10 (data) → 203.0.113.66 (internet) port 9001: transfer 1.000.000 byte, sumber tetap IP internal walau ada NAT
- 172.16.10.10 (dmz) → 192.168.10.50 (office) port 22: diblok firewall, `S0`
- Beberapa baris ICMPv6 (router solicitation) dari antarmuka yang baru menyala

Format: JSON per baris, `ts` = epoch detik (UTC).
