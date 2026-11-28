# key_exchange.py  —  ECDH Anahtar Değişimi (X25519)
# ======================================================================
# Bu modül, UAV ve GCS'in gizli anahtarı KANALDAN HİÇ GEÇİRMEDEN ortak
# üretmesini sağlar (Diffie-Hellman). Böylece anahtarı kodun içine
# gömmek yerine, her bağlantıda taze bir anahtar kurulabilir.
#
# Kullanılan: X25519 — modern, hızlı ve güvenli bir eliptik eğri.
#
# MANTIK (boya benzetmesi):
#   - Her taraf bir "gizli renk" (private key) üretir, saklar.
#   - Her taraf bundan bir "açık karışım" (public key) üretir ve GÖNDERİR.
#   - Her taraf, karşıdan gelen açık karışıma kendi gizlisini ekleyip
#     AYNI ortak sırra ulaşır. Dinleyen, açık karışımları görse bile
#     gizli rengi geri ayıramadığı için ortak sırra ulaşamaz.
# ======================================================================

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey
)
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.exceptions import InvalidSignature


def generate_keypair():
    """Bir tarafa gizli + açık anahtar çifti üretir."""
    private_key = X25519PrivateKey.generate()      # GİZLİ — asla gönderilmez
    public_key = private_key.public_key()           # AÇIK — karşıya gönderilir
    return private_key, public_key


def public_bytes(public_key) -> bytes:
    """Açık anahtarı, ağdan gönderilebilir 32 baytlık ham veriye çevirir."""
    return public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def compute_shared_key(my_private_key, peer_public_bytes: bytes) -> bytes:
    """
    Kendi gizli anahtarım + karşının açık anahtarı -> ortak gizli anahtar.
    İki taraf da bunu çağırınca AYNI sonucu üretir (DH'nin sihri).
    Sonucu HKDF'den geçirip 32 baytlık temiz bir ana anahtara dönüştürürüz.
    """
    peer_public_key = X25519PublicKey.from_public_bytes(peer_public_bytes)
    shared_secret = my_private_key.exchange(peer_public_key)   # ortak ham sır
    # Ham sırrı doğrudan anahtar olarak kullanmayız; HKDF ile "temizleriz".
    master_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                      info=b"uav-gcs-session-key").derive(shared_secret)
    return master_key


# ----------------------------------------------------------------------
# EL SIKIŞMA DOĞRULAMA (authenticated handshake)
# ----------------------------------------------------------------------
# Düz ECDH tek başına MITM'e açıktır: saldırgan araya girip kendi açık
# anahtarını gönderebilir. Bunu engellemek için açık anahtarı, ÖN
# PAYLAŞIMLI bir anahtarla (PSK) HMAC'leriz. Böylece karşı taraf "bu açık
# anahtar gerçekten yetkili taraftan mı geldi?" sorusunu doğrulayabilir.
# DİKKAT: PSK artık VERİYİ şifrelemiyor — sadece el sıkışmada KİMLİĞİ
# doğruluyor. Asıl veri anahtarı her oturumda ECDH ile taze üretiliyor.

def make_handshake(my_public_bytes: bytes, psk: bytes) -> dict:
    """Açık anahtarı PSK ile imzalayıp gönderilebilir el sıkışma mesajı üretir."""
    h = hmac.HMAC(psk, hashes.SHA256())
    h.update(my_public_bytes)
    tag = h.finalize()
    return {"type": "HS", "pub": my_public_bytes.hex(), "mac": tag.hex()}


def verify_handshake(msg: dict, psk: bytes):
    """
    El sıkışma mesajını doğrular. İmza geçerliyse karşının açık anahtarını
    (bytes) döndürür; geçersizse None (sahte/MITM — reddet).
    """
    try:
        pub = bytes.fromhex(msg["pub"])
        tag = bytes.fromhex(msg["mac"])
    except Exception:
        return None
    h = hmac.HMAC(psk, hashes.SHA256())
    h.update(pub)
    try:
        h.verify(tag)
    except InvalidSignature:
        return None
    return pub


# ======================================================================
# KENDİ KENDİNİ TEST:  python3 v2_secure/key_exchange.py
# ======================================================================
if __name__ == "__main__":
    print("=== ECDH (X25519) anahtar değişimi self-test ===\n")

    # 1) İki taraf kendi anahtar çiftini üretir
    uav_priv, uav_pub = generate_keypair()
    gcs_priv, gcs_pub = generate_keypair()
    print("UAV ve GCS birer gizli+açık anahtar çifti üretti.")
    print("Açık anahtarlar (bunlar kanaldan GÖNDERİLİR, saldırgan görebilir):")
    print("  UAV_pub:", public_bytes(uav_pub).hex()[:32], "...")
    print("  GCS_pub:", public_bytes(gcs_pub).hex()[:32], "...")
    print()

    # 2) Açık anahtarları DEĞİŞTİRİRLER, sonra her biri ortak sırrı hesaplar
    uav_shared = compute_shared_key(uav_priv, public_bytes(gcs_pub))
    gcs_shared = compute_shared_key(gcs_priv, public_bytes(uav_pub))
    print("Her iki taraf ortak anahtarı BAĞIMSIZ hesapladı:")
    print("  UAV'ın hesapladığı:", uav_shared.hex()[:32], "...")
    print("  GCS'in hesapladığı:", gcs_shared.hex()[:32], "...")
    print("  Aynı mı? ->", "EVET ✓ (ortak sır kuruldu)" if uav_shared == gcs_shared else "HAYIR ✗")
    print()

    # 3) SALDIRGAN: iki açık anahtarı da gördü. Ortak sırrı bulabilir mi?
    print("--- Saldırgan iki açık anahtarı da yakaladı, sırrı üretmeye çalışıyor ---")
    attacker_priv, _ = generate_keypair()   # saldırganın kendi gizlisi (işe yaramaz)
    attacker_guess = compute_shared_key(attacker_priv, public_bytes(uav_pub))
    print("  Saldırganın ürettiği:", attacker_guess.hex()[:32], "...")
    print("  Gerçek sırra eşit mi? ->",
          "HAYIR — saldırgan sırrı üretemedi ✓" if attacker_guess != uav_shared else "HATA!")
    print("\n  Sebep: ortak sırrı üretmek için taraflardan BİRİNİN GİZLİ anahtarı")
    print("  gerekir. Saldırgan sadece açık anahtarları gördü; gizliler hiç gönderilmedi.")