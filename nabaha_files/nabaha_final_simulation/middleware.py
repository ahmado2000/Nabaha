#!/usr/bin/env python3

import socket
import hmac
import hashlib
import json
import time
import struct
import secrets
import logging
import select

HMAC_SECRET_KEY  = b"NABAHA_SECRET_KEY_2025_KFU"
WRONG_KEY        = b"WRONG_KEY_ATTACKER_2025"
CHACHA20_KEY     = b"NABAHA_FIREDEPT_KEY_32BYTES_KFU!"

SENSOR_PORT  = 4999
ALERT_PORT   = 4998
FIREDEPT_PORT = 6000
FIREDEPT_ADDR = "127.0.0.1"
BUFFER_SIZE  = 4096

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [MIDDLEWARE] %(message)s",
                    datefmt="%H:%M:%S")
log = logging.getLogger()

_MASK32 = 0xFFFFFFFF

def _rotl32(v, n):
    return ((v << n) | (v >> (32 - n))) & _MASK32

def _quarter_round(s, a, b, c, d):
    s[a] = (s[a]+s[b])&_MASK32; s[d] ^= s[a]; s[d] = _rotl32(s[d],16)
    s[c] = (s[c]+s[d])&_MASK32; s[b] ^= s[c]; s[b] = _rotl32(s[b],12)
    s[a] = (s[a]+s[b])&_MASK32; s[d] ^= s[a]; s[d] = _rotl32(s[d], 8)
    s[c] = (s[c]+s[d])&_MASK32; s[b] ^= s[c]; s[b] = _rotl32(s[b], 7)

def _chacha20_block(key, counter, nonce):
    C = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
    k = list(struct.unpack('<8I', key))
    n = list(struct.unpack('<3I', nonce))
    state = C + k + [counter & _MASK32] + n
    w = state[:]
    for _ in range(10):
        _quarter_round(w, 0, 4,  8, 12)
        _quarter_round(w, 1, 5,  9, 13)
        _quarter_round(w, 2, 6, 10, 14)
        _quarter_round(w, 3, 7, 11, 15)
        _quarter_round(w, 0, 5, 10, 15)
        _quarter_round(w, 1, 6, 11, 12)
        _quarter_round(w, 2, 7,  8, 13)
        _quarter_round(w, 3, 4,  9, 14)
    return struct.pack('<16I', *[(w[i]+state[i])&_MASK32 for i in range(16)])

def chacha20_encrypt(key, nonce, plaintext, counter=1):
    out = bytearray()
    for i, offset in enumerate(range(0, len(plaintext), 64)):
        ks    = _chacha20_block(key, counter+i, nonce)
        chunk = plaintext[offset:offset+64]
        out.extend(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)

seq_counter = 0

def compute_hmac(message, seq, ts, key):
    signing_input = f"{message}|seq={seq}|ts={ts:.6f}"
    return hmac.new(key=key, msg=signing_input.encode(), digestmod=hashlib.sha256).hexdigest()

def handle_sensor_packet(raw, addr, sensor_sock, fwd_sock):
    global seq_counter

    attack_mode = raw.endswith(":ATTACK")
    if attack_mode:
        raw = raw[:-7]

    parts = raw.split(":")
    if len(parts) != 4:
        sensor_sock.sendto(b"FAIL", addr)
        return

    seq_counter += 1
    ts  = time.time()
    key = WRONG_KEY if attack_mode else HMAC_SECRET_KEY
    hmac_hex = compute_hmac(raw, seq_counter, ts, key)

    signed = {
        "payload":   raw,
        "sensor_id": parts[0],
        "seq":       seq_counter,
        "ts":        round(ts, 6),
        "hmac":      hmac_hex,
        "attack":    attack_mode,
    }

    log.info(f"HMAC | sensor={parts[0]} seq={seq_counter} "
             f"hmac={hmac_hex[:16]}... "
             f"({'WRONG KEY' if attack_mode else 'correct key'})")

    fwd_sock.sendto(json.dumps(signed).encode(), (FIREDEPT_ADDR, 5000))
    sensor_sock.sendto(b"OK", addr)

def handle_alert_packet(raw, addr, alert_sock, fwd_sock):
    nonce      = secrets.token_bytes(12)
    ciphertext = chacha20_encrypt(CHACHA20_KEY, nonce, raw.encode())

    envelope = {
        "nonce_hex":      nonce.hex(),
        "ciphertext_hex": ciphertext.hex(),
        "ts":             time.time(),
    }

    fwd_sock.sendto(json.dumps(envelope).encode(), (FIREDEPT_ADDR, FIREDEPT_PORT))

    log.info(f"ChaCha20 encrypted alert | nonce={nonce.hex()} | "
             f"ciphertext={ciphertext.hex()[:24]}...")

    alert_sock.sendto(b"ENCRYPTED_OK", addr)

def run():
    sensor_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sensor_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sensor_sock.bind(("0.0.0.0", SENSOR_PORT))
    sensor_sock.setblocking(False)

    alert_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    alert_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    alert_sock.bind(("0.0.0.0", ALERT_PORT))
    alert_sock.setblocking(False)

    fwd_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    print("-" * 55)
    log.info(f"Sensor HMAC  listening on port {SENSOR_PORT}")
    log.info(f"Alert        listening on port {ALERT_PORT}")
    log.info(f"Fire dept    forwarding {FIREDEPT_ADDR}:{FIREDEPT_PORT}")
    print("-" * 55)

    stats = {"sensor": 0, "alerts": 0, "attack": 0, "errors": 0}

    try:
        while True:
            readable, _, _ = select.select([sensor_sock, alert_sock], [], [], 1.0)

            if sensor_sock in readable:
                data, addr = sensor_sock.recvfrom(BUFFER_SIZE)
                raw = data.decode("utf-8", errors="replace").strip()
                stats["sensor"] += 1
                if ":ATTACK" in raw:
                    stats["attack"] += 1
                log.info(f"Sensor packet | {raw[:60]}")
                handle_sensor_packet(raw, addr, sensor_sock, fwd_sock)

            if alert_sock in readable:
                data, addr = alert_sock.recvfrom(BUFFER_SIZE)
                raw = data.decode("utf-8", errors="replace").strip()
                stats["alerts"] += 1
                log.info(f"Alert packet | {raw[:60]}")
                handle_alert_packet(raw, addr, alert_sock, fwd_sock)

    except KeyboardInterrupt:
        log.info("Stopped.")
    finally:
        sensor_sock.close()
        alert_sock.close()
        fwd_sock.close()
        print("\n" + "=" * 55)
        print("  NABAHA Middleware: Final Statistics")
        print("=" * 55)
        print(f"  Sensor Packets   : {stats['sensor']}")
        print(f"  Fire Alerts      : {stats['alerts']}")
        print(f"  Attack Packets   : {stats['attack']}")
        print(f"  Errors           : {stats['errors']}")
        print("=" * 55)

if __name__ == "__main__":
    run()
