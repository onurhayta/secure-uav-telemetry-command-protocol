# make_chart.py  —  Sonuç grafiğini üretir (Aşama 5)
# ======================================================================
# verify_defense.py sonuçlarını görsel bir "önce/sonra" grafiğine döker.
# Çıktı: docs/results_chart.png  (README ve sunumda kullanılır)
# ======================================================================

import os
import matplotlib
matplotlib.use("Agg")                      # ektransız ortamda da çalışsın
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

attacks = ["Eavesdropping", "Injection", "Replay"]
# 1 = saldırı BAŞARILI (sistem savunmasız), 0 = saldırı ENGELLENDİ
v1 = [1, 1, 1]     # güvensiz: hepsi başarılı
v2 = [0, 0, 0]     # güvenli: hepsi engellendi

RED, GREEN, INK, MUTED = "#e24b4a", "#2ba86b", "#15304f", "#6b8099"

fig, ax = plt.subplots(figsize=(8, 4.2))
x = range(len(attacks))
w = 0.38
b1 = ax.bar([i - w/2 for i in x], v1, w, color=RED, label="v1 — insecure")
b2 = ax.bar([i + w/2 for i in x], v2, w, color=GREEN, label="v2 — secure (AES + HMAC + ECDH)")

# Değer etiketleri (0 yükseklikli çubuk görünmez, o yüzden yazıyla belirt)
for i in x:
    ax.text(i - w/2, 1.02, "succeeded", ha="center", va="bottom",
            color=RED, fontsize=9, fontweight="bold")
    ax.text(i + w/2, 0.02, "blocked", ha="center", va="bottom",
            color=GREEN, fontsize=9, fontweight="bold")

ax.set_ylim(0, 1.25)
ax.set_yticks([0, 1]); ax.set_yticklabels(["blocked (0)", "succeeded (1)"], color=INK)
ax.set_xticks(list(x)); ax.set_xticklabels(attacks, color=INK, fontsize=11)
ax.set_title("Attack Outcome: Insecure (v1) vs Secure (v2)",
             color=INK, fontsize=13, fontweight="bold", pad=14)
ax.spines["top"].set_visible(False); ax.spines["right"].set_visible(False)
ax.spines["left"].set_color(MUTED); ax.spines["bottom"].set_color(MUTED)
ax.tick_params(colors=MUTED)
ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=2, frameon=False)

# Alt bilgi: başarı oranı özeti
fig.text(0.5, 0.005, "v1: 3/3 attacks succeeded     v2: 0/3 attacks succeeded",
         ha="center", color=MUTED, fontsize=9)

plt.tight_layout(rect=[0, 0.06, 1, 1])
out = os.path.join(ROOT, "docs", "results_chart.png")
os.makedirs(os.path.dirname(out), exist_ok=True)
plt.savefig(out, dpi=150, bbox_inches="tight")
print("Grafik kaydedildi:", out)