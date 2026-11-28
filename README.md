# 🛡️ Secure Telemetry & Command Protocol for UAV / Military Vehicles

> A hands-on computer-security project: **first break it, then defend it.**
> An insecure UAV command-and-control protocol is attacked (eavesdropping, replay, injection, MITM), then rebuilt with cryptography (AES-256, HMAC, key exchange, replay protection) so the same attacks fail.

![Python](https://img.shields.io/badge/Python-3.15-blue?logo=python&logoColor=white)
![Cryptography](https://img.shields.io/badge/crypto-AES--256%20%7C%20HMAC%20%7C%20ECDH-green)
![Status](https://img.shields.io/badge/status-complete-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

---

## 📌 Overview

Unmanned aerial vehicles (UAVs) and military ground vehicles communicate with a **Ground Control Station (GCS)** over a wireless link. This link carries two kinds of data:

- **Telemetry (downlink):** position, speed, altitude, battery — vehicle → ground
- **Commands (uplink):** "turn left", "climb", "return home" — ground → vehicle

If this channel is unprotected, an attacker can **listen in, inject fake commands, replay old ones, or hijack the vehicle.** This is not theoretical: the widely used **MAVLink** protocol ships, by default, with **no encryption and no authentication**, and GPS/command spoofing of UAVs has been demonstrated in the real world.

This project models that exact gap in two phases.

## 🎯 The Two-Phase Approach

### 🔴 Attack — break the insecure protocol

| Attack | What it does |
|--------|--------------|
| **Eavesdropping** | Captures telemetry/command packets and reads them in plaintext |
| **Injection / Spoofing** | Injects a forged command the vehicle obeys |
| **Replay** | Records a command and re-sends it later to fool the vehicle |
| **Man-in-the-Middle** | Sits between GCS and vehicle during key exchange |

### 🟢 Defense — make the same attacks fail

| Mechanism | What it provides / stops |
|-----------|--------------------------|
| **AES-256 encryption** | Confidentiality — stops eavesdropping |
| **HMAC-SHA256** | Authenticity + integrity — stops injection and tampering |
| **Nonce + sequence + timestamp** | Freshness — stops replay |
| **ECDH (X25519) key exchange** | Establishes a fresh session key with no key sent on the wire |
| **Authenticated handshake (pre-shared key)** | Stops man-in-the-middle during the key exchange |

> **Scope note:** jamming / denial-of-service and an intrusion-detection (IDS) layer are
> identified in the threat model but left as future work; this version focuses on
> confidentiality, authenticity, and replay/MITM protection.

## 🗺️ Architecture

```mermaid
graph LR
    GCS[🖥️ Ground Control Station<br/>sends commands] <-->|UDP link| UAV[🛩️ UAV<br/>sends telemetry]
    ATK[😈 Attacker] -.->|intercepts / injects| GCS
    ATK -.->|intercepts / injects| UAV
```

## 🧰 Tech Stack

- **Language:** Python 3.15
- **Networking:** `socket`, `threading` (standard library)
- **Cryptography:** [`cryptography`](https://cryptography.io) — AES-256, HMAC, ECDH/RSA
- **Visualization:** `matplotlib` (before/after results)
- **Analysis:** Wireshark (packet capture — plaintext vs. encrypted proof)

## 📁 Project Structure

```
secure-uav-telemetry-command-protocol/
├── README.md
├── .gitignore
├── v1_insecure/        # the vulnerable system
│   ├── uav.py              # sends plaintext telemetry, listens for commands
│   └── gcs.py              # sends commands
├── dashboard/          # web-based GCS cockpit (Flask)
│   ├── app.py              # insecure cockpit (v1)
│   ├── app_secure.py       # secure cockpit (v2) — ECDH handshake + AES
│   └── templates/
│       └── index.html      # live flight-instrument panel + GPS map
├── attacks/            # the exploits
│   └── attacker.py         # eavesdrop / replay / inject
├── v2_secure/          # the hardened system
│   ├── crypto_utils.py     # AES-256 encryption + HMAC authentication
│   ├── key_exchange.py     # ECDH (X25519) authenticated handshake
│   ├── uav_secure.py       # secure UAV
│   └── gcs_secure.py       # secure GCS (CLI)
├── tests/              # verification
│   ├── verify_defense.py   # runs all attacks vs v1 and v2, prints results table
│   └── make_chart.py       # renders the before/after chart
└── docs/               # diagrams, screenshots, results chart
```

## 🚀 Getting Started

```bash
# 1. Clone
git clone https://github.com/onurhayta/secure-uav-telemetry-command-protocol.git
cd secure-uav-telemetry-command-protocol

# 2. Install dependencies
pip3 install cryptography matplotlib flask

# 3. Run the insecure demo (two terminals)
python3 v1_insecure/uav.py        # terminal 1
python3 v1_insecure/gcs.py        # terminal 2

# 4. (optional) Run the web cockpit instead of the CLI
python3 dashboard/app.py          # then open http://127.0.0.1:5050
```

## 📊 Results

The same three attacks were run against both the insecure (v1) and secure (v2)
systems with an automated verification script (`tests/verify_defense.py`).

| Attack | v1 (insecure) | v2 (secure) | Mechanism that blocks it |
|--------|---------------|-------------|--------------------------|
| **Eavesdropping** | ✅ succeeded — telemetry read as plaintext | 🛡️ blocked — only ciphertext visible | AES-256 encryption |
| **Injection** | ✅ succeeded — UAV obeyed forged `SELF_DESTRUCT` | 🛡️ blocked — invalid HMAC rejected | HMAC authentication |
| **Replay** | ✅ succeeded — command applied twice | 🛡️ blocked — stale sequence number rejected | Nonce + sequence + timestamp |

**Attack success rate: v1 = 3/3, v2 = 0/3.** Same attacks, same code — the only
difference is the cryptographic defense layer.

![Attack outcome chart](docs/results_chart.png)

### Reproduce

```bash
python3 tests/verify_defense.py    # runs all attacks against v1 and v2, prints the table
python3 tests/make_chart.py        # regenerates docs/results_chart.png
```

## ⚠️ Disclaimer

This project is for **educational purposes only**, built for a university Computer Security course. All attacks run against a local, self-made test system. It must not be used against any real vehicle, network, or system you do not own.

## 👤 Author

**Onur Hayta** — Introduction to Computer Security, Term Project (2026)