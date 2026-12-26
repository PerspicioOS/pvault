#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Perspicio OS
"""Abre as exportações cifradas do PVault com bibliotecas independentes (cryptography, argon2-cffi,
PyNaCl), seguindo a documentação de cada aplicativo.

    PVAULT_EXPORT_DIR=/tmp/saidas ./build/tests/tst_transfer exportsRoundTrip
    python3 tests/verify_exports.py /tmp/saidas
"""
import base64, csv, hashlib, hmac, json, sys
from pathlib import Path
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from nacl import bindings as nacl

D, PASSWORD, b64, unhex = Path(sys.argv[1]), "saída ç".encode(), base64.b64decode, bytes.fromhex
load = lambda n: json.loads((D / n).read_text())

o = load("aegis-enc.json"); s = o["header"]["slots"][0]; p = o["header"]["params"]
master = AESGCM(Scrypt(salt=unhex(s["salt"]), length=32, n=s["n"], r=s["r"], p=s["p"]).derive(PASSWORD)).decrypt(unhex(s["key_params"]["nonce"]), unhex(s["key"] + s["key_params"]["tag"]), None)
db = json.loads(AESGCM(master).decrypt(unhex(p["nonce"]), b64(o["db"]) + unhex(p["tag"]), None))
assert [e["info"]["secret"] for e in db["entries"]][0] == "JBSWY3DPEHPK3PXP"; print("Aegis cifrado: ok,", len(db["entries"]), "contas")

o = load("ente-enc.json"); k = o["kdfParams"]
key = nacl.crypto_pwhash_alg(32, PASSWORD, b64(k["salt"]), k["opsLimit"], k["memLimit"], nacl.crypto_pwhash_ALG_ARGON2ID13)
st = nacl.crypto_secretstream_xchacha20poly1305_state(); nacl.crypto_secretstream_xchacha20poly1305_init_pull(st, b64(o["encryptionNonce"]), key)
text, tag = nacl.crypto_secretstream_xchacha20poly1305_pull(st, b64(o["encryptedData"]))
assert tag == nacl.crypto_secretstream_xchacha20poly1305_TAG_FINAL and text.startswith(b"otpauth://"); print("Ente cifrado: ok,", len(text.split()), "contas")

o = load("protonauth-enc.json"); c = b64(o["content"])
d = json.loads(AESGCM(hash_secret_raw(PASSWORD, b64(o["salt"]), 2, 19 * 1024, 1, 32, Type.ID)).decrypt(c[:12], c[12:], b"proton.authenticator.export.v1"))
assert d["version"] == 1; print("Proton Authenticator cifrado: ok,", len(d["entries"]), "contas")

o = load("bitwarden-enc.json")
m = PBKDF2HMAC(hashes.SHA256(), 32, o["salt"].encode(), o["kdfIterations"]).derive(PASSWORD)
enc, mac = (HKDFExpand(hashes.SHA256(), 32, i).derive(m) for i in (b"enc", b"mac"))
def dec(es):
    iv, ct, t = map(b64, es[2:].split("|"))
    assert hmac.compare_digest(t, hmac.new(mac, iv + ct, "sha256").digest())
    x = Cipher(algorithms.AES(enc), modes.CBC(iv)).decryptor(); u = padding.PKCS7(128).unpadder()
    return u.update(x.update(ct) + x.finalize()) + u.finalize()
dec(o["encKeyValidation_DO_NOT_EDIT"]); print("Bitwarden cifrado: ok,", len(json.loads(dec(o["data"]))["items"]), "itens")

for n in ("firefox.csv", "chrome.csv", "protonpass.csv"):
    rows = list(csv.DictReader((D / n).open(newline="", encoding="utf-8")))
    assert rows[0]["password"] == 's3nh@ "ção", <&>'; print(n + ": ok,", len(rows), "linhas")
