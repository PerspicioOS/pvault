#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Perspicio OS
"""Gera cofres KDBX 4 com o pykeepass, independente do PVault. Senha: "teste-çã 123"."""
import os, sys
from pykeepass import create_database, PyKeePass

HERE = os.path.dirname(os.path.abspath(__file__))
PASSWORD = "teste-çã 123"
KEY = os.path.join(HERE, "chave.keyx")

def build(name, keyfile=None, kdf=None, chacha=False):
    path = os.path.join(HERE, name)
    if os.path.exists(path):
        os.remove(path)
    kp = create_database(path, password=PASSWORD, keyfile=keyfile)
    work = kp.add_group(kp.root_group, "Trabalho")
    servers = kp.add_group(work, "Servidores")
    e = kp.add_entry(servers, "GitHub", "ana@exemplo.com", 's3nh@ "ção" <&>', url="https://github.com", notes="linha 1\nlinha 2", tags=["Favorite", "dev"])
    e.set_custom_property("Dica", "a mesma")
    e.set_custom_property("PIN", "0000", protect=True)
    e.otp = "otpauth://totp/GitHub:ana%40exemplo.com?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer=GitHub"
    e.save_history()
    e.password = "nova çã 😀"
    e.add_attachment(kp.add_binary(b"conteudo do anexo\x00\xff", protected=True), "anexo.bin")
    k = kp.add_entry(work, "KeePass 2", "bia", "x")
    k.set_custom_property("TimeOtp-Secret-Base32", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", protect=True)
    k.set_custom_property("TimeOtp-Length", "8")
    k.set_custom_property("TimeOtp-Algorithm", "HMAC-SHA-256")
    h = kp.add_entry(kp.root_group, "Contador", "", "")
    h.set_custom_property("HmacOtp-Secret-Base32", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", protect=True)
    h.set_custom_property("HmacOtp-Counter", "1")
    kp.add_entry(kp.root_group, "Só nota", "", "", notes="texto secreto")
    kp.trash_entry(kp.add_entry(kp.root_group, "Apagada", "u", "p"))
    header = kp.kdbx.header.value.dynamic_header
    if kdf:
        params = header.kdf_parameters.data.dict
        params["$UUID"].value = kdf
        params["I"].value, params["M"].value, params["P"].value = 2, 8 * 1024 * 1024, 2
    if chacha:
        header.cipher_id.data = "chacha20"
        header.encryption_iv.data = os.urandom(12)
    kp.kdbx.header.pop('data', None)   # obriga a remontar o cabeçalho alterado
    kp.save()
    PyKeePass(path, password=PASSWORD, keyfile=keyfile)

open(KEY, "w").write("""<?xml version="1.0" encoding="utf-8"?>
<KeyFile>
	<Meta><Version>2.0</Version></Meta>
	<Key>
		<Data Hash="FE2949B8">
			A7007945 D07D54BA 28DF6434 1B4500FC
			9750DFB1 D36ADA2D 9C32DC19 4C7AB01B
		</Data>
	</Key>
</KeyFile>
""")
ARGON2D = bytes.fromhex("ef636ddf8c29444b91f7a9a403e30a0c")
ARGON2ID = bytes.fromhex("9e298b1956db4773b23dfc3ec6f0a1e6")
build("argon2d-aes.kdbx", kdf=ARGON2D)
build("argon2id-chacha20.kdbx", kdf=ARGON2ID, chacha=True)
build("com-chave.kdbx", keyfile=KEY, kdf=ARGON2D)
