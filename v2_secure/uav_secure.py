# uav_secure.py  —  GÜVENLİ İHA (v2)
# ======================================================================
# v1'deki uav.py ile uçuş mantığı AYNIDIR. Tek fark: GÜVENLİK KATMANI.
#   - Giden telemetri: AES-256 ile şifrelenir + HMAC ile imzalanır.
#   - Gelen komut: önce HMAC doğrulanır (sahte/değiştirilmiş reddedilir),
#     sonra REPLAY kontrolü (eski/tekrar sıra no reddedilir), sonra çözülür.
#
# Böylece v1'de başarılı olan saldırılar (eavesdropping, injection, replay)
# burada BAŞARISIZ olur.
# ======================================================================

import socket
import json
import time
import threading
import math
import crypto_utils     # kripto çekirdeği (AES + HMAC)
import key_exchange     # ECDH anahtar değişimi

# --- Ayarlar ---
UAV_PORT = 9999
GCS_ADDRESS = ("127.0.0.1", 9998)
HOME = (0.0, 0.0)

# --- ÖN PAYLAŞIMLI DOĞRULAMA ANAHTARI (PSK) ---
# Bu anahtar artık VERİYİ şifrelemiyor! Sadece el sıkışma sırasında
# tarafların KİMLİĞİNİ doğruluyor (MITM'i engellemek için). Asıl veri
# anahtarı, aşağıda ECDH ile her oturumda TAZE üretiliyor.
PSK = b"uav-gcs-preshared-auth-key-32byt"   # 32 bayt

# Oturum anahtarları — el sıkışmadan SONRA dolacak (başta boş).
K_ENC = None
K_MAC = None

FRESHNESS = 30   # saniye: bundan eski komutlar "bayat" sayılır (replay'e karşı)

state = {
    "altitude": 100, "target_altitude": 100,
    "speed": 30, "target_speed": 30,
    "heading": 90, "target_heading": 90,
    "battery": 95, "active": True,
    "x": 0.0, "y": 0.0, "vspeed": 0.0, "roll": 0.0, "pitch": 0.0,
    "flight_time": 0, "returning": False
}

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", UAV_PORT))

seq = 0                 # giden telemetri sıra no
last_cmd_seq = -1       # kabul edilen EN SON komut sıra no (replay kontrolü için)
tick = 0


def glide(current, target, step):
    if current < target:
        return min(current + step, target)
    elif current > target:
        return max(current - step, target)
    return current


def update_physics():
    old_alt = state["altitude"]
    state["altitude"] = glide(state["altitude"], state["target_altitude"], 4)
    state["vspeed"] = round(state["altitude"] - old_alt, 1)
    state["pitch"] = max(-15, min(15, state["vspeed"] * 3))
    state["speed"] = glide(state["speed"], state["target_speed"], 3)
    if state["returning"]:
        dx = HOME[0] - state["x"]; dy = HOME[1] - state["y"]
        if math.hypot(dx, dy) < 15:
            state["returning"] = False; state["target_speed"] = 0
        else:
            state["target_heading"] = math.degrees(math.atan2(dx, dy)) % 360
    diff = (state["target_heading"] - state["heading"] + 540) % 360 - 180
    turn = max(-12, min(12, diff))
    state["heading"] = (state["heading"] + turn) % 360
    state["roll"] = max(-25, min(25, turn * 2))
    rad = math.radians(state["heading"])
    move = state["speed"] * 0.15
    state["x"] += move * math.sin(rad)
    state["y"] += move * math.cos(rad)


def send_telemetry():
    """Telemetriyi ŞİFRELEYEREK yollar (v1'de açık metin gidiyordu)."""
    global seq, tick
    while True:
        tick += 1
        if state["active"]:
            state["flight_time"] += 1
            if tick % 15 == 0 and state["battery"] > 0:
                state["battery"] -= 1
            if state["battery"] <= 0:
                state["battery"] = 0; state["active"] = False
                state["target_altitude"] = 0; state["altitude"] = 0
                state["target_speed"] = 0; state["speed"] = 0
                print("  !!! Batarya bitti — İHA iniş yaptı ve durdu !!!")
            else:
                update_physics()

        seq += 1
        # İç veri (açık haliyle)
        inner = {
            "altitude": round(state["altitude"]), "speed": round(state["speed"]),
            "heading": round(state["heading"]), "battery": state["battery"],
            "active": state["active"], "x": round(state["x"], 1), "y": round(state["y"], 1),
            "vspeed": state["vspeed"], "roll": round(state["roll"], 1),
            "pitch": round(state["pitch"], 1), "flight_time": state["flight_time"],
            "returning": state["returning"]
        }
        # ŞİFRELE + İMZALA: artık hatta açık metin gitmiyor
        protected = crypto_utils.protect(json.dumps(inner), K_ENC, K_MAC, seq)
        sock.sendto(json.dumps(protected).encode("utf-8"), GCS_ADDRESS)
        time.sleep(1)


def apply_command(command):
    if not state["active"]:
        print("      (İHA pasif durumda — komut yok sayıldı)")
        return
    if command == "CLIMB": state["target_altitude"] += 20
    elif command == "DESCEND": state["target_altitude"] = max(0, state["target_altitude"] - 20)
    elif command == "SPEED_UP": state["target_speed"] += 10
    elif command == "SLOW_DOWN": state["target_speed"] = max(0, state["target_speed"] - 10)
    elif command == "TURN_LEFT":
        state["target_heading"] = (state["target_heading"] - 15) % 360; state["returning"] = False
    elif command == "TURN_RIGHT":
        state["target_heading"] = (state["target_heading"] + 15) % 360; state["returning"] = False
    elif command == "RETURN_HOME":
        state["returning"] = True
        if state["target_speed"] == 0: state["target_speed"] = 30
    elif command == "SELF_DESTRUCT":
        state["active"] = False; state["altitude"] = 0
        state["target_altitude"] = 0; state["speed"] = 0
        print("  !!! CRITICAL: SELF_DESTRUCT executed — UAV down !!!")


def listen_commands():
    """Gelen komutu ÜÇ AŞAMALI süzer: HMAC -> replay -> çöz."""
    global last_cmd_seq
    print(f"[UAV-SECURE] Listening on port {UAV_PORT}. AES-256 + HMAC active.")
    while True:
        data, sender = sock.recvfrom(4096)
        # Gelen ham paketi JSON'a çevir (iv/ciphertext/hmac/seq alanları)
        try:
            packet = json.loads(data.decode("utf-8"))
        except Exception:
            print(f"[UAV-SECURE] REJECTED: bozuk paket (from {sender[0]}:{sender[1]})")
            continue

        # 1) HMAC DOĞRULA + ÇÖZ (crypto_utils önce imzayı kontrol eder)
        plaintext = crypto_utils.unprotect(packet, K_ENC, K_MAC)
        if plaintext is None:
            # İmza tutmadı -> sahte veya değiştirilmiş paket (injection/tampering)
            print(f"[UAV-SECURE] REJECTED: geçersiz HMAC — sahte/değiştirilmiş "
                  f"komut (from {sender[0]}:{sender[1]})")
            continue

        # 2) REPLAY KONTROLÜ: sıra no eski veya tekrar mı?
        seq_in = int(packet.get("seq", -1))
        if seq_in <= last_cmd_seq:
            print(f"[UAV-SECURE] REJECTED: replay/eski paket — seq {seq_in} "
                  f"(son kabul: {last_cmd_seq})")
            continue

        inner = json.loads(plaintext)

        # 3) TAZELİK KONTROLÜ: zaman damgası çok eski mi? (geç replay'e karşı)
        if abs(time.time() - inner.get("timestamp", 0)) > FRESHNESS:
            print(f"[UAV-SECURE] REJECTED: bayat zaman damgası (replay şüphesi)")
            continue

        # Tüm kontrolleri geçti -> güvenli, uygula
        last_cmd_seq = seq_in
        command = inner.get("data")
        print(f"[UAV-SECURE] ACCEPTED (valid): {command}  seq={seq_in}")
        apply_command(command)
        print(f"             State -> alt:{round(state['altitude'])}m  "
              f"active:{state['active']}")


def do_handshake():
    """
    Başlangıçta GCS ile ECDH el sıkışması yapar ve oturum anahtarını kurar.
    GCS'ten gelen açık anahtarı PSK ile DOĞRULAR (sahteyse reddeder), kendi
    açık anahtarını imzalayıp gönderir, ortak oturum sırrını hesaplar.
    """
    global K_ENC, K_MAC
    priv, pub = key_exchange.generate_keypair()
    my_msg = key_exchange.make_handshake(key_exchange.public_bytes(pub), PSK)
    print(f"[UAV-SECURE] Waiting for handshake on port {UAV_PORT}...")

    while True:
        data, sender = sock.recvfrom(4096)
        try:
            msg = json.loads(data.decode("utf-8"))
        except Exception:
            continue
        if msg.get("type") != "HS":
            continue   # el sıkışma dışı paketleri yok say (henüz anahtar yok)

        peer_pub = key_exchange.verify_handshake(msg, PSK)
        if peer_pub is None:
            print(f"[UAV-SECURE] REJECTED handshake: doğrulama başarısız "
                  f"(MITM/yetkisiz, from {sender[0]}:{sender[1]})")
            continue   # gerçek GCS'i beklemeye devam et

        # Doğrulandı: kendi açık anahtarımı yolla ve ortak sırrı hesapla
        sock.sendto(json.dumps(my_msg).encode("utf-8"), sender)
        session_master = key_exchange.compute_shared_key(priv, peer_pub)
        K_ENC, K_MAC = crypto_utils.derive_keys(session_master)
        print(f"[UAV-SECURE] Handshake OK — oturum anahtarı ECDH ile kuruldu.")
        return


# 1) Önce el sıkışma (oturum anahtarını kur)
do_handshake()
# 2) Sonra normal güvenli çalışma
threading.Thread(target=send_telemetry, daemon=True).start()
listen_commands()