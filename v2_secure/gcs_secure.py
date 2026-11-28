# gcs_secure.py  —  GÜVENLİ Yer Kontrol İstasyonu (v2, terminal sürümü)
# ======================================================================
# v1'deki gcs.py ile aynı; tek fark güvenlik katmanı:
#   - Gelen telemetri: HMAC doğrulanır + şifresi çözülür (okunur hale gelir).
#   - Giden komut: zaman damgası eklenir, şifrelenir + imzalanır, artan
#     sıra no ile gönderilir (UAV tarafında replay kontrolü için).
# ======================================================================

import socket
import json
import time
import threading
import crypto_utils
import key_exchange

GCS_PORT = 9998
UAV_ADDRESS = ("127.0.0.1", 9999)

# UAV ile AYNI ön paylaşımlı DOĞRULAMA anahtarı (sadece el sıkışma kimliği için)
PSK = b"uav-gcs-preshared-auth-key-32byt"

# Oturum anahtarları — el sıkışmadan sonra dolacak
K_ENC = None
K_MAC = None

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", GCS_PORT))

cmd_seq = 0   # giden komut sıra no — her komutta artar (replay korumasının temeli)


def listen_telemetry():
    """Şifreli telemetriyi alır, doğrular, çözer ve ekrana yazar."""
    while True:
        data, _ = sock.recvfrom(4096)
        try:
            packet = json.loads(data.decode("utf-8"))
        except Exception:
            continue
        plaintext = crypto_utils.unprotect(packet, K_ENC, K_MAC)
        if plaintext is None:
            print("[GCS] REJECTED telemetry: geçersiz HMAC")
            continue
        d = json.loads(plaintext)
        print(f"[TELEMETRY] alt:{d['altitude']}m  speed:{d['speed']}km/h  "
              f"battery:{d['battery']}%  active:{d['active']}")


def send_command(command):
    """Komutu zaman damgasıyla paketler, şifreler+imzalar, artan seq ile yollar."""
    global cmd_seq
    cmd_seq += 1
    inner = {"type": "COMMAND", "data": command, "timestamp": int(time.time())}
    protected = crypto_utils.protect(json.dumps(inner), K_ENC, K_MAC, cmd_seq)
    sock.sendto(json.dumps(protected).encode("utf-8"), UAV_ADDRESS)
    print(f"[GCS] Command sent (encrypted+signed): {command}  seq={cmd_seq}")


def do_handshake():
    """
    UAV ile ECDH el sıkışmasını BAŞLATIR: kendi açık anahtarını PSK ile
    imzalayıp yollar, UAV'ın cevabını doğrular, ortak oturum sırrını hesaplar.
    """
    global K_ENC, K_MAC
    priv, pub = key_exchange.generate_keypair()
    my_msg = key_exchange.make_handshake(key_exchange.public_bytes(pub), PSK)
    sock.sendto(json.dumps(my_msg).encode("utf-8"), UAV_ADDRESS)
    print("[GCS] Handshake başlatıldı, UAV cevabı bekleniyor...")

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
                print("[GCS] UAV cevabı doğrulanamadı (MITM?) — iptal.")
                return False
            session_master = key_exchange.compute_shared_key(priv, peer_pub)
            K_ENC, K_MAC = crypto_utils.derive_keys(session_master)
            print("[GCS] Handshake OK — oturum anahtarı ECDH ile kuruldu.")
            return True
    except socket.timeout:
        print("[GCS] Handshake zaman aşımı — UAV çalışıyor mu?")
        return False
    finally:
        sock.settimeout(None)


# 1) Önce el sıkışma
if not do_handshake():
    raise SystemExit("Güvenli oturum kurulamadı.")

# 2) Sonra normal güvenli çalışma
threading.Thread(target=listen_telemetry, daemon=True).start()

print("\n=== Ground Control Station (SECURE v2) ===")
print("Commands: CLIMB, DESCEND, SPEED_UP, TURN_LEFT, TURN_RIGHT, RETURN_HOME, SELF_DESTRUCT")
print("Type EXIT to quit\n")

while True:
    command = input("Enter command > ").strip().upper()
    if command == "EXIT":
        break
    if command == "":
        continue
    send_command(command)