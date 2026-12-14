# run_benchmark.py  —  Tekrarlanabilir benchmark (rapor Bölüm X.6 / X.7)
# ======================================================================
# İki iş yapar ve sonuçları benchmarks/results/ klasörüne CSV + JSON yazar:
#
#   A) GÜVENLİK DENEMELERİ: Her saldırıyı N kez (varsayılan 30) dener.
#      Her denemede İHA süreci SIFIRDAN başlatılır (bağımsız deneme).
#      v1 (güvensiz) ve v2 (güvenli) için saldırı başarı oranı ölçülür.
#
#   B) PERFORMANS: Kriptografinin maliyeti ölçülür:
#      - protect / unprotect süresi (mikrosaniye / paket)
#      - ECDH el sıkışma hesaplama süresi (milisaniye)
#      - paket boyutu (bayt): v1 açık metin vs v2 şifreli
#      - loopback UDP gidiş-dönüş süresi: açık metin vs şifreli
#      Her ölçüm R kez (varsayılan 10) tekrarlanır -> ortalama ± std.
#
# Çalıştırma (proje kök klasöründen, 9998/9999 portları boş olmalı):
#   python3 benchmarks/run_benchmark.py              # tam (yaklaşık 5-6 dk)
#   python3 benchmarks/run_benchmark.py --trials 10  # daha kısa
# ======================================================================
import argparse, csv, json, os, platform, socket, statistics, subprocess
import sys, threading, time, base64

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "v2_secure"))
import crypto_utils
import key_exchange

UAV_ADDR = ("127.0.0.1", 9999)
GCS_ADDR = ("127.0.0.1", 9998)
PSK = b"uav-gcs-preshared-auth-key-32byt"          # meşru tarafların PSK'sı
ATTACKER_PSK = b"attacker-does-not-know-the-psk!!"   # saldırganın tahmini
OUT = os.path.join(ROOT, "benchmarks", "results")


# ----------------------------------------------------------------------
# Yardımcılar: İHA sürecini başlat, çıktısını canlı topla
# ----------------------------------------------------------------------
def launch(script):
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    proc = subprocess.Popen([sys.executable, os.path.join(ROOT, script)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, env=env)
    lines = []
    threading.Thread(target=lambda: [lines.append(l.rstrip()) for l in proc.stdout],
                     daemon=True).start()
    return proc, lines


def count(lines, needle):
    return sum(needle in ln for ln in lines)


def wait_for(lines, needle, n=1, timeout=1.5):
    """'needle' içeren satır sayısı n'e ulaşana kadar bekler."""
    end = time.time() + timeout
    while time.time() < end:
        if count(lines, needle) >= n:
            return True
        time.sleep(0.02)
    return False


def gcs_socket(timeout=4):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(GCS_ADDR)
    s.settimeout(timeout)
    return s


def stop(proc, sock):
    sock.close()
    proc.terminate()
    proc.wait()
    time.sleep(0.2)          # portun serbest kalması için kısa bekleme


# ----------------------------------------------------------------------
# A) GÜVENLİK DENEMELERİ — v1
# ----------------------------------------------------------------------
def trial_v1():
    """Bir bağımsız v1 denemesi. 1 = saldırı başarılı, 0 = engellendi."""
    proc, out = launch("v1_insecure/uav.py")
    wait_for(out, "Listening", 1, 3)
    sock = gcs_socket()
    r = {}
    # Dinleme: telemetri açık metin mi?
    raw = sock.recvfrom(4096)[0].decode("utf-8", "replace")
    r["eavesdropping"] = int('"altitude"' in raw)
    # Replay: yakalanmış geçerli CLIMB paketini iki kez gönder
    cap = json.dumps({"type": "COMMAND", "seq": 1, "timestamp": int(time.time()),
                      "data": "CLIMB"}).encode()
    sock.sendto(cap, UAV_ADDR)
    sock.sendto(cap, UAV_ADDR)
    r["replay"] = int(wait_for(out, "Command received: CLIMB", 2))
    # Enjeksiyon: anahtarsız sahte SELF_DESTRUCT
    sock.sendto(json.dumps({"type": "COMMAND", "seq": 99, "timestamp": int(time.time()),
                            "data": "SELF_DESTRUCT"}).encode(), UAV_ADDR)
    r["injection"] = int(wait_for(out, "SELF_DESTRUCT executed", 1))
    stop(proc, sock)
    return r


# ----------------------------------------------------------------------
# A) GÜVENLİK DENEMELERİ — v2
# ----------------------------------------------------------------------
def handshake(sock, psk):
    priv, pub = key_exchange.generate_keypair()
    sock.sendto(json.dumps(key_exchange.make_handshake(
        key_exchange.public_bytes(pub), psk)).encode(), UAV_ADDR)
    while True:
        msg = json.loads(sock.recvfrom(4096)[0].decode())
        if msg.get("type") == "HS":
            peer = key_exchange.verify_handshake(msg, PSK)
            return crypto_utils.derive_keys(key_exchange.compute_shared_key(priv, peer))


def cmd_packet(ke, km, seq, command, ts=None):
    inner = json.dumps({"type": "COMMAND", "data": command,
                        "timestamp": int(time.time()) if ts is None else ts})
    return crypto_utils.protect(inner, ke, km, seq)


def trial_v2():
    """Bir bağımsız v2 denemesi. 1 = saldırı başarılı, 0 = engellendi."""
    proc, out = launch("v2_secure/uav_secure.py")
    wait_for(out, "Waiting for handshake", 1, 3)
    sock = gcs_socket()
    r = {}
    # MITM: saldırgan PSK'yı bilmeden kendi açık anahtarıyla el sıkışmaya çalışır
    a_priv, a_pub = key_exchange.generate_keypair()
    sock.sendto(json.dumps(key_exchange.make_handshake(
        key_exchange.public_bytes(a_pub), ATTACKER_PSK)).encode(), UAV_ADDR)
    wait_for(out, "REJECTED handshake", 1, 1.5)
    r["mitm_handshake"] = int(count(out, "Handshake OK") > 0)
    # Meşru GCS el sıkışır (oturum anahtarları)
    ke, km = handshake(sock, PSK)
    # Dinleme: telemetri okunabilir mi?
    tele = sock.recvfrom(4096)[0]
    r["eavesdropping"] = int(b'"altitude"' in tele)
    # Enjeksiyon: anahtarsız düz metin sahte komut
    sock.sendto(json.dumps({"type": "COMMAND", "seq": 1,
                            "data": "SELF_DESTRUCT"}).encode(), UAV_ADDR)
    wait_for(out, "REJECTED", 1)
    # Sahtecilik: doğru biçimde ama YANLIŞ anahtarla üretilmiş paket
    fe, fm = crypto_utils.derive_keys(b"attacker-guessed-wrong-key-32byt")
    sock.sendto(json.dumps(cmd_packet(fe, fm, 50, "SELF_DESTRUCT")).encode(), UAV_ADDR)
    wait_for(out, "REJECTED", 2)
    r["injection"] = int(count(out, "SELF_DESTRUCT executed") > 0)
    # Replay: geçerli paket (seq=1) bir kez kabul edilir, kopyası tekrar gönderilir
    valid = json.dumps(cmd_packet(ke, km, 1, "CLIMB")).encode()
    sock.sendto(valid, UAV_ADDR)
    wait_for(out, "ACCEPTED", 1)
    sock.sendto(valid, UAV_ADDR)
    wait_for(out, "REJECTED", 3)
    r["replay"] = int(count(out, "ACCEPTED") >= 2)
    # Kurcalama: geçerli paketin şifreli metninde tek bit çevrilir
    p = cmd_packet(ke, km, 2, "TURN_LEFT")
    ct = bytearray(base64.b64decode(p["ciphertext"])); ct[0] ^= 0x01
    p["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    base = count(out, "ACCEPTED")
    sock.sendto(json.dumps(p).encode(), UAV_ADDR)
    wait_for(out, "REJECTED", 4)
    r["tampering"] = int(count(out, "ACCEPTED") > base)
    # Gecikmeli replay: yeni seq ama 60 sn eski zaman damgası (bekletilmiş paket)
    base = count(out, "ACCEPTED")
    sock.sendto(json.dumps(cmd_packet(ke, km, 3, "DESCEND", int(time.time()) - 60)).encode(),
                UAV_ADDR)
    wait_for(out, "REJECTED", 5)
    r["delayed_replay"] = int(count(out, "ACCEPTED") > base)
    # Yansıtma: İHA'nın kendi telemetri paketi komut portuna geri yollanır
    base = count(out, "ACCEPTED")
    sock.sendto(sock.recvfrom(4096)[0], UAV_ADDR)
    wait_for(out, "REJECTED", 6)
    r["reflection"] = int(count(out, "ACCEPTED") > base)
    stop(proc, sock)
    return r


# ----------------------------------------------------------------------
# B) PERFORMANS
# ----------------------------------------------------------------------
SAMPLE_TELEMETRY = {"altitude": 100, "speed": 30, "heading": 90, "battery": 91,
                    "active": True, "x": 292.5, "y": 0.0, "vspeed": 0, "roll": 0,
                    "pitch": 0, "flight_time": 65, "returning": False}
SAMPLE_COMMAND = {"type": "COMMAND", "data": "CLIMB", "timestamp": 1795853890}


def per_op(fn, ops, warmup, runs):
    """fn'i ops kez çalıştırır; R tekrarın her biri için işlem başına µs döner."""
    for _ in range(warmup):
        fn()
    res = []
    for _ in range(runs):
        t0 = time.perf_counter()
        for _ in range(ops):
            fn()
        res.append((time.perf_counter() - t0) / ops * 1e6)
    return res


def perf(runs):
    ke, km = crypto_utils.derive_keys(os.urandom(32))
    tele = json.dumps(SAMPLE_TELEMETRY)
    cmd = json.dumps(SAMPLE_COMMAND)
    pkt_t = crypto_utils.protect(tele, ke, km, 65)
    pkt_c = crypto_utils.protect(cmd, ke, km, 1)
    m = {}
    m["protect_telemetry_us"] = per_op(lambda: crypto_utils.protect(tele, ke, km, 65), 5000, 500, runs)
    m["unprotect_telemetry_us"] = per_op(lambda: crypto_utils.unprotect(pkt_t, ke, km), 5000, 500, runs)
    m["protect_command_us"] = per_op(lambda: crypto_utils.protect(cmd, ke, km, 1), 5000, 500, runs)
    m["unprotect_command_us"] = per_op(lambda: crypto_utils.unprotect(pkt_c, ke, km), 5000, 500, runs)

    def full_handshake():   # iki tarafın el sıkışmadaki tüm hesapları
        a, ap = key_exchange.generate_keypair()
        b, bp = key_exchange.generate_keypair()
        ha = key_exchange.make_handshake(key_exchange.public_bytes(ap), PSK)
        hb = key_exchange.make_handshake(key_exchange.public_bytes(bp), PSK)
        pa = key_exchange.verify_handshake(hb, PSK)
        pb = key_exchange.verify_handshake(ha, PSK)
        crypto_utils.derive_keys(key_exchange.compute_shared_key(a, pa))
        crypto_utils.derive_keys(key_exchange.compute_shared_key(b, pb))
    m["handshake_ms"] = [x / 1000 for x in per_op(full_handshake, 300, 30, runs)]

    # Paket boyutu (bayt): v1'in gönderdiği biçim vs v2 şifreli biçim
    v1_pkt = json.dumps({"type": "TELEMETRY", "seq": 65, "timestamp": 1795853890,
                         "data": SAMPLE_TELEMETRY}).encode()
    v2_pkt = json.dumps(pkt_t).encode()
    v1_cmd = json.dumps({"type": "COMMAND", "seq": 1, "timestamp": 1795853890,
                         "data": "CLIMB"}).encode()
    v2_cmd = json.dumps(pkt_c).encode()
    sizes = {"telemetry_v1_bytes": len(v1_pkt), "telemetry_v2_bytes": len(v2_pkt),
             "command_v1_bytes": len(v1_cmd), "command_v2_bytes": len(v2_cmd)}

    # Loopback UDP gidiş-dönüş: yankı sunucusu paketi çözüp tekrar paketler
    m["rtt_plain_us"], m["rtt_secure_us"] = rtt(runs, ke, km, tele)
    return m, sizes


def rtt(runs, ke, km, tele, n=1000):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); srv.bind(("127.0.0.1", 0))
    cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); cli.bind(("127.0.0.1", 0))
    mode = {"secure": False}

    def echo():
        while True:
            data, addr = srv.recvfrom(4096)
            if data == b"STOP":
                return
            if mode["secure"]:
                pt = crypto_utils.unprotect(json.loads(data), ke, km)
                reply = json.dumps(crypto_utils.protect(pt, ke, km, 1)).encode()
            else:
                reply = json.dumps(json.loads(data)).encode()
            srv.sendto(reply, addr)
    th = threading.Thread(target=echo, daemon=True); th.start()
    dest = srv.getsockname()

    def one(secure):
        if secure:
            msg = json.dumps(crypto_utils.protect(tele, ke, km, 1)).encode()
        else:
            msg = json.dumps({"type": "TELEMETRY", "seq": 1, "data": json.loads(tele)}).encode()
        cli.sendto(msg, dest)
        data = cli.recvfrom(4096)[0]
        if secure:
            crypto_utils.unprotect(json.loads(data), ke, km)
        else:
            json.loads(data)

    plain, sec = [], []
    for secure, bucket in ((False, plain), (True, sec)):
        mode["secure"] = secure
        for _ in range(100):
            one(secure)                       # ısınma
        for _ in range(runs):
            t0 = time.perf_counter()
            for _ in range(n):
                one(secure)
            bucket.append((time.perf_counter() - t0) / n * 1e6)
    cli.sendto(b"STOP", dest); th.join(); srv.close(); cli.close()
    return plain, sec


# ----------------------------------------------------------------------
# İstatistik ve çıktı
# ----------------------------------------------------------------------
def summary(xs):
    mean = statistics.mean(xs)
    sd = statistics.stdev(xs) if len(xs) > 1 else 0.0
    try:
        from scipy import stats
        half = stats.t.ppf(0.975, len(xs) - 1) * sd / len(xs) ** 0.5
    except Exception:
        half = 1.96 * sd / len(xs) ** 0.5
    return {"n": len(xs), "mean": mean, "std": sd, "ci95": [float(mean - half), float(mean + half)]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=30, help="bağımsız güvenlik denemesi sayısı")
    ap.add_argument("--runs", type=int, default=10, help="performans tekrar sayısı")
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)

    env = {"python": sys.version.split()[0], "platform": platform.platform(),
           "processor": platform.processor() or platform.machine(),
           "cryptography": __import__("cryptography").__version__,
           "trials": a.trials, "runs": a.runs, "date": time.strftime("%Y-%m-%d %H:%M")}
    print("Environment:", env)

    rows = []
    for version, fn in (("v1", trial_v1), ("v2", trial_v2)):
        for i in range(a.trials):
            r = fn()
            for attack, ok in r.items():
                rows.append({"version": version, "trial": i + 1, "attack": attack, "success": ok})
            print(f"  {version} trial {i + 1}/{a.trials}: {r}")
    with open(os.path.join(OUT, "security_trials.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["version", "trial", "attack", "success"])
        w.writeheader(); w.writerows(rows)

    # Başarı oranı + Clopper-Pearson %95 GA + Fisher kesin testi
    sec = {}
    from scipy import stats
    for version in ("v1", "v2"):
        for attack in sorted({r["attack"] for r in rows if r["version"] == version}):
            k = sum(r["success"] for r in rows if r["version"] == version and r["attack"] == attack)
            n = sum(1 for r in rows if r["version"] == version and r["attack"] == attack)
            ci = stats.binomtest(k, n).proportion_ci(method="exact")
            sec[f"{version}:{attack}"] = {"k": k, "n": n, "rate": k / n,
                                          "ci95": [ci.low, ci.high]}
    for attack in ("eavesdropping", "injection", "replay"):
        a1, a2 = sec[f"v1:{attack}"], sec[f"v2:{attack}"]
        _, p = stats.fisher_exact([[a1["k"], a1["n"] - a1["k"]], [a2["k"], a2["n"] - a2["k"]]])
        sec[f"fisher:{attack}"] = p

    print("\nRunning performance measurements...")
    m, sizes = perf(a.runs)
    with open(os.path.join(OUT, "performance_runs.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["metric", "run", "value"])
        for k, xs in m.items():
            for i, x in enumerate(xs):
                w.writerow([k, i + 1, f"{x:.4f}"])
    perf_sum = {k: summary(v) for k, v in m.items()}
    t = stats.ttest_ind(m["rtt_secure_us"], m["rtt_plain_us"], equal_var=False)
    perf_sum["welch_rtt"] = {"t": float(t.statistic), "p": float(t.pvalue)}

    result = {"environment": env, "security": sec, "performance": perf_sum, "sizes": sizes}
    with open(os.path.join(OUT, "summary.json"), "w") as f:
        json.dump(result, f, indent=2)

    print("\n=== SECURITY (success rate, 95% CI) ===")
    for k, v in sec.items():
        print(f"  {k:28s} {v}" if k.startswith("fisher") else
              f"  {k:28s} {v['k']}/{v['n']}  CI95=[{v['ci95'][0]:.3f}, {v['ci95'][1]:.3f}]")
    print("\n=== PERFORMANCE (mean ± std over runs) ===")
    for k, v in perf_sum.items():
        print(f"  {k:28s} {v}")
    print("  sizes:", sizes)
    print(f"\nRaw results written to {OUT}")


if __name__ == "__main__":
    main()
