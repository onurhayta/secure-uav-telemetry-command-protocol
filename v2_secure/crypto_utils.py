# crypto_utils.py  —  Kriptografik yardımcı fonksiyonlar (v2 güvenli protokol)
# ======================================================================
# Bu dosya, güvenli protokolün KRİPTO ÇEKİRDEĞİDİR. UAV ve GCS bunu
# ortak kullanır. İçinde üç iş yapılır:
#
#   1) ANAHTAR TÜRETME (derive_keys): Tek bir ana anahtardan, biri
#      şifreleme biri imzalama için İKİ ayrı anahtar üretir.
#   2) KORUMA (protect): Veriyi AES-256 ile şifreler, sonra HMAC ile
#      imzalar (Encrypt-then-MAC). -> gizlilik + bütünlük + kimlik.
#   3) DOĞRULAMA (unprotect): Önce HMAC'i doğrular, tutmazsa paketi
#      REDDEDER; tutuyorsa şifreyi çözer.
#
# Kullanılan standart algoritmalar:
#   - AES-256-CBC  : simetrik şifreleme (256 bitlik anahtar)
#   - HMAC-SHA256  : mesaj doğrulama kodu (imza)
#   - HKDF-SHA256  : ana anahtardan alt anahtar türetme
# ======================================================================

import os
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidSignature


# ----------------------------------------------------------------------
# 1) ANAHTAR TÜRETME
# ----------------------------------------------------------------------
def derive_keys(master_key: bytes):
    """
    Tek bir ana anahtardan (master key) İKİ ayrı anahtar türetir:
      - k_enc : AES şifreleme için (32 bayt = 256 bit)
      - k_mac : HMAC imzalama için (32 bayt)

    NEDEN iki ayrı anahtar? Güvenlik kuralı: bir anahtarı iki farklı iş
    için kullanma. Şifreleme ve imzalama ayrı anahtarlar kullanmalı ki
    birindeki olası bir zayıflık diğerini etkilemesin. HKDF, tek bir
    gizli değerden istediğimiz kadar bağımsız anahtar üretmemizi sağlar.
    """
    # HKDF'yi iki kez, farklı "info" etiketiyle çağırıyoruz; her çağrı
    # aynı ana anahtardan farklı ama deterministik bir alt anahtar verir.
    k_enc = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                 info=b"uav-encryption-key").derive(master_key)
    k_mac = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                 info=b"uav-mac-key").derive(master_key)
    return k_enc, k_mac


# ----------------------------------------------------------------------
# 2) KORUMA: Encrypt-then-MAC (önce şifrele, sonra imzala)
# ----------------------------------------------------------------------
def protect(plaintext: str, k_enc: bytes, k_mac: bytes, seq: int) -> dict:
    """
    Açık metni alır, AES-256 ile şifreler, sonra HMAC ile imzalar.
    JSON'a sığsın diye ikili (binary) verileri base64 metne çevirir.

    Dönen paket:  {"seq", "iv", "ciphertext", "hmac"}
    """
    data = plaintext.encode("utf-8")

    # --- a) PADDING (dolgu) ---
    # AES-CBC blok şifredir: veriyi 16 baytlık bloklar halinde işler.
    # Veri 16'nın katı değilse PKCS7 ile tamamlanır (sonuna dolgu eklenir).
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()

    # --- b) IV (Initialization Vector / başlangıç vektörü) ---
    # Her şifreleme için YENİ, rastgele 16 baytlık bir IV üretiriz.
    # Önemi: aynı veriyi iki kez şifrelesek bile IV farklı olduğu için
    # çıkan şifreli metin farklı olur. Böylece saldırgan "şu paket şununla
    # aynı" gibi örüntü çıkaramaz. IV gizli değildir, paketle gönderilir.
    iv = os.urandom(16)

    # --- c) AES-256-CBC ile şifrele ---
    cipher = Cipher(algorithms.AES(k_enc), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    # --- d) HMAC ile imzala (Encrypt-then-MAC) ---
    # İmzayı ŞİFRELİ metnin üzerine atıyoruz (açık metnin değil).
    # İmzaya iv + ciphertext + seq'i dahil ediyoruz ki saldırgan bunların
    # HİÇBİRİNİ değiştiremesin (değiştirirse imza tutmaz).
    h = hmac.HMAC(k_mac, hashes.SHA256())
    h.update(iv + ciphertext + seq.to_bytes(8, "big"))
    tag = h.finalize()

    return {
        "seq": seq,
        "iv": base64.b64encode(iv).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "hmac": base64.b64encode(tag).decode()
    }


# ----------------------------------------------------------------------
# 3) DOĞRULAMA: önce HMAC, sonra çöz (MAC-then-Decrypt)
# ----------------------------------------------------------------------
def unprotect(packet: dict, k_enc: bytes, k_mac: bytes):
    """
    Gelen paketi doğrular ve çözer.
      - HMAC tutmazsa  -> None döner (paket SAHTE veya DEĞİŞTİRİLMİŞ).
      - HMAC tutarsa   -> şifreyi çözer, açık metni döndürür.

    Kritik kural: ÖNCE imzayı doğrula, SONRA çöz. Çünkü doğrulanmamış
    (belki saldırgandan gelen) veriyi şifre çözücüye sokmak risklidir.
    """
    try:
        iv = base64.b64decode(packet["iv"])
        ciphertext = base64.b64decode(packet["ciphertext"])
        tag = base64.b64decode(packet["hmac"])
        seq = int(packet["seq"])
    except Exception:
        return None   # paket bozuk / eksik

    # --- a) HMAC doğrula ---
    # Paketin imzasını, kendi hesapladığımız imzayla karşılaştırırız.
    # h.verify() sabit zamanlı (constant-time) karşılaştırma yapar — bu
    # önemli: normal '==' karşılaştırması zamanlama saldırısına açıktır.
    h = hmac.HMAC(k_mac, hashes.SHA256())
    h.update(iv + ciphertext + seq.to_bytes(8, "big"))
    try:
        h.verify(tag)
    except InvalidSignature:
        return None   # İMZA TUTMADI -> sahte/değiştirilmiş paket, REDDET

    # --- b) Şifreyi çöz (yalnızca imza geçtiyse buraya geliriz) ---
    cipher = Cipher(algorithms.AES(k_enc), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    # --- c) Dolguyu kaldır ---
    unpadder = padding.PKCS7(128).unpadder()
    data = unpadder.update(padded) + unpadder.finalize()
    return data.decode("utf-8")


# ======================================================================
# KENDİ KENDİNİ TEST — bu dosyayı doğrudan çalıştırınca çalışır:
#   python3 v2_secure/crypto_utils.py
# ======================================================================
if __name__ == "__main__":
    print("=== crypto_utils self-test ===\n")

    # Demo ana anahtar (gerçekte güvenli şekilde yüklenir / ECDH ile kurulur)
    master = b"this-is-a-demo-master-key-32byte"   # 32 bayt
    k_enc, k_mac = derive_keys(master)
    print("Anahtarlar türetildi (k_enc, k_mac) — ikisi de 32 bayt\n")

    # 1) Normal durum: şifrele -> çöz, geri aynı veriyi almalıyız
    mesaj = '{"type":"COMMAND","data":"CLIMB"}'
    pkt = protect(mesaj, k_enc, k_mac, seq=1)
    print("Açık metin   :", mesaj)
    print("Şifreli paket:", pkt["ciphertext"][:40], "...  (okunamaz!)")
    cozulen = unprotect(pkt, k_enc, k_mac)
    print("Çözülen metin:", cozulen)
    print("Sonuc        :", "OK (aynı)" if cozulen == mesaj else "HATA")
    print()

    # 2) SALDIRI SİMÜLASYONU: saldırgan şifreli metni kurcalarsa?
    print("--- Saldırgan paketi değiştirmeye çalışıyor ---")
    sahte = dict(pkt)
    bozuk_ct = bytearray(base64.b64decode(sahte["ciphertext"]))
    bozuk_ct[0] ^= 0x01                       # tek bir biti çevir
    sahte["ciphertext"] = base64.b64encode(bytes(bozuk_ct)).decode()
    sonuc = unprotect(sahte, k_enc, k_mac)
    print("Değiştirilmiş paketin sonucu:", sonuc)
    print("Sonuc :", "REDDEDİLDİ (HMAC yakaladı) ✓" if sonuc is None else "HATA: geçti!")
    print()

    # 3) SALDIRI SİMÜLASYONU: saldırgan anahtarı bilmeden sahte komut üretirse?
    print("--- Saldırgan anahtarsız sahte paket üretmeye çalışıyor ---")
    yanlis_enc, yanlis_mac = derive_keys(b"attacker-guessed-wrong-key-32byt")
    sahte2 = protect('{"type":"COMMAND","data":"SELF_DESTRUCT"}', yanlis_enc, yanlis_mac, seq=2)
    sonuc2 = unprotect(sahte2, k_enc, k_mac)   # doğru anahtarla doğrulanıyor
    print("Yanlış anahtarla üretilen paketin sonucu:", sonuc2)
    print("Sonuc :", "REDDEDİLDİ (anahtar yok, imza tutmadı) ✓" if sonuc2 is None else "HATA: geçti!")