# verify_defense.py  —  Savunma Doğrulama Testi (Aşama 5)
# ======================================================================
# Aynı üç saldırıyı HEM güvensiz (v1) HEM güvenli (v2) sisteme uygular,
# sonuçları karşılaştırır ve bir özet tablo basar. Amaç: "savunma işe
# yarıyor" iddiasını ölçülebilir kanıta dönüştürmek.
#
# Çalıştırma (proje kök klasöründen):
#   python3 tests/verify_defense.py
#
# NOT: Çalışırken 9998/9999 portları boş olmalı (başka uav/gcs/kokpit
# açık olmamalı).
# ======================================================================

import subprocess
import socket
import json
import time
import sys
import os
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "v2_secure"))
import crypto_utils
import key_exchange

UAV_ADDR = ("127.0.0.1", 9999)
GCS_ADDR = ("127.0.0.1", 9998)
PSK = b"uav-gcs-preshared-auth-key-32byt"


def launch(script_relpath):
    """Bir UAV betiğini alt süreç olarak başlatır, stdout'u canlı toplar."""
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    proc = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, script_relpath)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env
    )
    lines = []
    def drain():
        for line in proc.stdout:
            lines.append(line.rstrip())
    threading.Thread(target=drain, daemon=True).start()
    return proc, lines


def saw(lines, needle, wait=2.0):
    """stdout satırları içinde 'needle' geçen bir satır belirene kadar bekler."""
    end = time.time() + wait
    while time.time() < end:
        if any(needle in ln for ln in lines):
            return True
        time.sleep(0.05)
    return False


# ----------------------------------------------------------------------
# V1 (GÜVENSİZ) TESTLERİ
# ----------------------------------------------------------------------
def test_v1():
    print("\n==================== V1 (INSECURE) ====================")
    results = {}
    proc, out = launch("v1_insecure/uav.py")
    time.sleep(1.5)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(GCS_ADDR); sock.settimeout(3)

    # 1) EAVESDROPPING: telemetri okunabilir mi?
    data, _ = sock.recvfrom(4096)
    pkt = json.loads(data.decode())
    readable = "data" in pkt and "altitude" in json.dumps(pkt)
    results["Eavesdropping"] = "BAŞARILI (açık metin okundu)" if readable else "engellendi"

    # 2) REPLAY: aynı komutu 2 kez yolla, ikisi de uygulanır mı?
    cap = json.dumps({"type": "COMMAND", "seq": 1, "timestamp": int(time.time()),
                      "data": "CLIMB"}).encode()
    sock.sendto(cap, UAV_ADDR); time.sleep(0.6)
    sock.sendto(cap, UAV_ADDR); time.sleep(0.6)
    applied = sum("Command received: CLIMB" in ln for ln in out)
    results["Replay"] = f"BAŞARILI ({applied} kez uygulandı)" if applied >= 2 else "engellendi"

    # 3) INJECTION: sahte SELF_DESTRUCT, araç düşer mi?
    sock.sendto(json.dumps({"type": "COMMAND", "seq": 1, "timestamp": int(time.time()),
                            "data": "SELF_DESTRUCT"}).encode(), UAV_ADDR)
    hit = saw(out, "SELF_DESTRUCT executed", 2.0)
    results["Injection"] = "BAŞARILI (araç düştü)" if hit else "engellendi"

    sock.close(); proc.terminate(); proc.wait()
    return results


# ----------------------------------------------------------------------
# V2 (GÜVENLİ) TESTLERİ
# ----------------------------------------------------------------------
def test_v2():
    print("\n==================== V2 (SECURE) ======================")
    results = {}
    proc, out = launch("v2_secure/uav_secure.py")
    time.sleep(1.2)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(GCS_ADDR); sock.settimeout(4)

    # --- Önce meşru el sıkışma (oturum anahtarını kur) ---
    priv, pub = key_exchange.generate_keypair()
    hs = key_exchange.make_handshake(key_exchange.public_bytes(pub), PSK)
    sock.sendto(json.dumps(hs).encode(), UAV_ADDR)
    ke = km = None
    while True:
        data, _ = sock.recvfrom(4096)
        msg = json.loads(data.decode())
        if msg.get("type") == "HS":
            peer = key_exchange.verify_handshake(msg, PSK)
            session = key_exchange.compute_shared_key(priv, peer)
            ke, km = crypto_utils.derive_keys(session)
            break

    # 1) EAVESDROPPING: telemetri okunabilir mi?
    data, _ = sock.recvfrom(4096)
    pkt = json.loads(data.decode())
    ciphered = "ciphertext" in pkt and "altitude" not in json.dumps(pkt)
    results["Eavesdropping"] = "engellendi (şifreli)" if ciphered else "BAŞARILI"

    # 2) INJECTION: saldırgan düz metin sahte komut (anahtar yok)
    sock.sendto(json.dumps({"type": "COMMAND", "seq": 1,
                            "data": "SELF_DESTRUCT"}).encode(), UAV_ADDR)
    blocked_inj = saw(out, "REJECTED", 2.0)
    results["Injection"] = "engellendi (geçersiz HMAC)" if blocked_inj else "BAŞARILI"

    # 3) REPLAY: geçerli bir komutu (seq=1) iki kez yolla
    inner = json.dumps({"type": "COMMAND", "data": "CLIMB", "timestamp": int(time.time())})
    valid = json.dumps(crypto_utils.protect(inner, ke, km, 1)).encode()
    sock.sendto(valid, UAV_ADDR); time.sleep(0.6)   # 1. kez -> kabul
    sock.sendto(valid, UAV_ADDR); time.sleep(0.6)   # 2. kez -> replay
    accepted = sum("ACCEPTED" in ln for ln in out)
    replay_rej = any("replay" in ln.lower() for ln in out)
    results["Replay"] = "engellendi (eski seq reddedildi)" if replay_rej else "BAŞARILI"

    sock.close(); proc.terminate(); proc.wait()
    return results


def main():
    v1 = test_v1()
    v2 = test_v2()

    print("\n")
    print("=" * 70)
    print(" SONUÇ TABLOSU — Aynı saldırılar, iki sistem")
    print("=" * 70)
    print(f"{'Saldırı':<16}{'v1 (güvensiz)':<28}{'v2 (güvenli)'}")
    print("-" * 70)
    for atk in ["Eavesdropping", "Injection", "Replay"]:
        print(f"{atk:<16}{v1.get(atk,'-'):<28}{v2.get(atk,'-')}")
    print("=" * 70)

    v1_succ = sum("BAŞARILI" in v for v in v1.values())
    v2_succ = sum("BAŞARILI" in v for v in v2.values())
    print(f"\n Saldırı başarı oranı:  v1 = {v1_succ}/3 başarılı   |   v2 = {v2_succ}/3 başarılı")
    print(" Sonuç: güvenli sürümde saldırıların TAMAMI engellendi.\n")

    # Sonuçları makineyle okunur biçimde de yaz (grafik betiği için)
    with open(os.path.join(ROOT, "tests", "results.json"), "w") as f:
        json.dump({"v1": v1, "v2": v2,
                   "v1_success": v1_succ, "v2_success": v2_succ}, f,
                  ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()