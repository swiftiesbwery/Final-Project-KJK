import glob, json, os, subprocess, sys, time
from collections import Counter

SERVER = "172.16.0.4"
BLOCKLIST = {"172.16.0.5"}   # contoh; ganti dengan IP penyerang saat simulasi
DIR = os.path.expanduser("~/flows")
BASE = os.path.expanduser("~/baseline.json")

def baca(f):
    out = subprocess.run(["nfdump", "-r", f, "-q", "-N", "-o", "fmt:%sa %da %dp"],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        p = line.split()
        if len(p) == 3 and p[1] == SERVER:
            port = int(float(p[2]))
            if 0 < port < 10000:
                yield p[0], port

def files():
    return sorted(glob.glob(DIR + "/nfcapd.2*"))

if sys.argv[1] == "learn":
    pairs = {f"{s}>{p}" for f in files() for s, p in baca(f)}
    json.dump(sorted(pairs), open(BASE, "w"))
    print("Baseline:", sorted(pairs))
else:
    base = set(json.load(open(BASE)))
    seen = set(files())
    print("Memantau...")
    while True:
        for f in files():
            if f in seen:
                continue
            seen.add(f)
            for (src, port), n in Counter(baca(f)).items():
                info = f"{src} -> port {port}, {n} koneksi"
                if f"{src}>{port}" not in base:
                    print("ALERT pasangan baru:", info)
                if n > 20:
                    print("ALERT lonjakan:", info)
                    if src in BLOCKLIST:
                        print("  IP ada di daftar jahat, prioritas tinggi")
        time.sleep(10)
