# app_secure.py  —  GÜVENLİ GCS Kokpit / Web Paneli (v2)
# ----------------------------------------------------------------------
# app.py ile AYNI kokpiti sunar; tek fark GÜVENLİK KATMANI:
#   1) Başlangıçta güvenli UAV ile ECDH el sıkışması yapar (oturum anahtarı).
#   2) Gelen telemetriyi HMAC ile doğrular + şifresini çözer.
#   3) Komutları şifreler + imzalar, artan sıra no ile yollar.
#   4) /api/state içinde secure=True döner -> kokpit yeşil "AES-256 SECURED".
# ----------------------------------------------------------------------

import os
import sys
import socket
import json
import time
import threading
from collections import deque
from flask import Flask, jsonify, request, render_template

# v2_secure klasöründeki kripto modüllerini bulabilmek için yola ekle
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "v2_secure"))
import crypto_utils
import key_exchange

# --- Ayarlar ---
GCS_PORT = 9998
UAV_ADDRESS = ("127.0.0.1", 9999)
PSK = b"uav-gcs-preshared-auth-key-32byt"   # el sıkışma doğrulama anahtarı

# Oturum anahtarları (el sıkışmadan sonra dolar)
K_ENC = None
K_MAC = None
cmd_seq = 0

latest = {"altitude": 0, "speed": 0, "heading": 0, "battery": 0, "active": True, "seq": 0,
          "x": 0.0, "y": 0.0, "vspeed": 0.0, "roll": 0.0, "pitch": 0.0,
          "flight_time": 0, "returning": False}
log = deque(maxlen=60)
link = {"last": 0.0}

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", GCS_PORT))


def do_handshake():
    """Güvenli UAV ile ECDH el sıkışması — oturum anahtarını kurar."""
    global K_ENC, K_MAC
    priv, pub = key_exchange.generate_keypair()
    my_msg = key_exchange.make_handshake(key_exchange.public_bytes(pub), PSK)
    sock.sendto(json.dumps(my_msg).encode("utf-8"), UAV_ADDRESS)
    print("[COCKPIT] Handshake başlatıldı, UAV bekleniyor...")
    sock.settimeout(5)
    try:
        while True:
            data, _ = sock.recvfrom(4096)
            try:
                msg = json.loads(data.decode("utf-8"))
            except Exception:
                continue
            if msg.get("type") != "HS":
                continue
            peer_pub = key_exchange.verify_handshake(msg, PSK)
            if peer_pub is None:
                print("[COCKPIT] UAV doğrulanamadı — iptal.")
                return False
            session_master = key_exchange.compute_shared_key(priv, peer_pub)
            K_ENC, K_MAC = crypto_utils.derive_keys(session_master)
            print("[COCKPIT] Handshake OK — AES-256 oturum anahtarı kuruldu.")
            return True
    except socket.timeout:
        print("[COCKPIT] Handshake zaman aşımı — güvenli UAV çalışıyor mu?")
        return False
    finally:
        sock.settimeout(None)


def listen_telemetry():
    """Şifreli telemetriyi doğrular, çözer ve 'latest'i günceller."""
    while True:
        data, _ = sock.recvfrom(4096)
        try:
            packet = json.loads(data.decode("utf-8"))
        except Exception:
            continue
        plaintext = crypto_utils.unprotect(packet, K_ENC, K_MAC)
        if plaintext is None:
            continue   # geçersiz HMAC -> yoksay
        try:
            inner = json.loads(plaintext)
            latest.update(inner)
            latest["seq"] = packet.get("seq", 0)
            link["last"] = time.time()
        except Exception:
            pass


app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/state")
def state():
    connected = (time.time() - link["last"]) < 3
    return jsonify({
        "telemetry": latest,
        "log": list(log),
        "connected": connected,
        "secure": True           # v2 -> kokpitte YEŞİL "AES-256 SECURED"
    })


@app.route("/api/command", methods=["POST"])
def command():
    """Komutu şifreler + imzalar, artan seq ile güvenli UAV'a yollar."""
    global cmd_seq
    cmd = request.json.get("command")
    cmd_seq += 1
    inner = {"type": "COMMAND", "data": cmd, "timestamp": int(time.time())}
    protected = crypto_utils.protect(json.dumps(inner), K_ENC, K_MAC, cmd_seq)
    sock.sendto(json.dumps(protected).encode("utf-8"), UAV_ADDRESS)
    log.appendleft({"t": time.strftime("%H:%M:%S"),
                    "msg": f"Command sent (encrypted): {cmd}", "kind": "cmd"})
    return jsonify({"ok": True})


if __name__ == "__main__":
    print("=== GÜVENLİ GCS KOKPIT (v2) ===")
    if not do_handshake():
        raise SystemExit("Güvenli oturum kurulamadı. Önce uav_secure.py çalışmalı.")
    threading.Thread(target=listen_telemetry, daemon=True).start()
    print("Tarayicida ac: http://127.0.0.1:5050")
    app.run(host="127.0.0.1", port=5050, debug=False)