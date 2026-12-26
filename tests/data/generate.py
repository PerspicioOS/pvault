#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Perspicio OS
"""Gera os arquivos de teste cifrados com bibliotecas independentes das usadas pelo PVault.

Serve para que os testes de importação não confiram o PVault contra ele mesmo. Os segredos são
fictícios. Precisa de: pip install cryptography argon2-cffi pynacl
Senha de todos os arquivos: "teste-çã 123"
"""
import base64, hashlib, hmac, json, os, uuid, zipfile
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from nacl import bindings as nacl

HERE = os.path.dirname(os.path.abspath(__file__))
PASSWORD = "teste-çã 123".encode()
b64 = lambda b: base64.b64encode(b).decode()

def save(name, data):
    with open(os.path.join(HERE, name), "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())

# ---------- contas de exemplo ----------
ACCOUNTS = [
    dict(type="totp", issuer="GitHub", name="ana@exemplo.com", secret="JBSWY3DPEHPK3PXP", algo="SHA1", digits=6, period=30),
    dict(type="totp", issuer="Serviço Ação", name="ana+2fa", secret="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", algo="SHA256", digits=8, period=60),
    dict(type="hotp", issuer="Banco", name="123", secret="GEZDGNBVGY3TQOJQ", algo="SHA1", digits=6, counter=7),
    dict(type="steam", issuer="Steam", name="jogador", secret="JRZCL47CMXVOQMNP", algo="SHA1", digits=5, period=30),
]

# ---------- Aegis ----------
GROUP = "0b1c2d3e-0000-4000-8000-000000000001"
db = {"version": 3, "groups": [{"uuid": GROUP, "name": "Trabalho"}], "entries": [
    {"type": a["type"], "uuid": str(uuid.uuid4()), "name": a["name"], "issuer": a["issuer"], "note": "nota do Aegis" if i == 0 else "",
     "favorite": i == 1, "icon": None, "groups": [GROUP] if i == 0 else [],
     "info": {"secret": a["secret"], "algo": a["algo"], "digits": a["digits"], **({"counter": a["counter"]} if a["type"] == "hotp" else {"period": a["period"]})}}
    for i, a in enumerate(ACCOUNTS)] + [
    {"type": "motp", "uuid": str(uuid.uuid4()), "name": "x", "issuer": "mOTP", "note": "", "favorite": False, "icon": None, "groups": [],
     "info": {"secret": "JBSWY3DPEHPK3PXP", "algo": "MD5", "digits": 6, "period": 10, "pin": "1234"}}]}
save("aegis.json", json.dumps({"version": 1, "header": {"slots": None, "params": None}, "db": db}, ensure_ascii=False, indent=1))
master, salt, n1, n2 = os.urandom(32), os.urandom(32), os.urandom(12), os.urandom(12)
k = Scrypt(salt=salt, length=32, n=32768, r=8, p=1).derive(PASSWORD)
w = AESGCM(k).encrypt(n1, master, None)
c = AESGCM(master).encrypt(n2, json.dumps(db, ensure_ascii=False).encode(), None)
save("aegis-cifrado.json", json.dumps({"version": 1, "header": {
    "slots": [{"type": 1, "uuid": str(uuid.uuid4()), "key": w[:32].hex(), "key_params": {"nonce": n1.hex(), "tag": w[32:].hex()},
               "n": 32768, "r": 8, "p": 1, "salt": salt.hex(), "repaired": True}],
    "params": {"nonce": n2.hex(), "tag": c[-16:].hex()}}, "db": b64(c[:-16])}))

# ---------- 2FAS ----------
services = [{"name": a["issuer"], "secret": a["secret"], "updatedAt": 1702934567518,
             "otp": {"label": a["name"], "account": a["name"], "issuer": a["issuer"], "digits": a["digits"], "algorithm": a["algo"],
                     "tokenType": a["type"].upper(), "source": "Link", **({"counter": a["counter"]} if a["type"] == "hotp" else {"period": a["period"]})},
             "order": {"position": i}, **({"groupId": GROUP} if i == 0 else {})} for i, a in enumerate(ACCOUNTS)]
groups = [{"id": GROUP, "name": "Trabalho", "isExpanded": True, "updatedAt": 0}]
base = {"groups": groups, "updatedAt": 1702934617316, "schemaVersion": 4, "appVersionCode": 5000012, "appVersionName": "5.1.0", "appOrigin": "android"}
save("2fas.2fas", json.dumps({"services": services, **base}, ensure_ascii=False))
salt, iv = os.urandom(256), os.urandom(12)
k = PBKDF2HMAC(hashes.SHA256(), 32, salt, 10000).derive(PASSWORD)
c = AESGCM(k).encrypt(iv, json.dumps(services, ensure_ascii=False).encode(), None)
save("2fas-cifrado.2fas", json.dumps({"services": [], **base, "servicesEncrypted": f"{b64(c)}:{b64(salt)}:{b64(iv)}", "reference": "x"}))

# ---------- otpauth, Ente e Proton Authenticator ----------
from urllib.parse import quote
def uri(a):
    s = f"otpauth://{a['type']}/{quote(a['issuer'])}:{quote(a['name'])}?secret={a['secret']}&issuer={quote(a['issuer'])}&algorithm={a['algo']}&digits={a['digits']}"
    return s + (f"&counter={a['counter']}" if a["type"] == "hotp" else f"&period={a['period']}")
show = lambda **k: "&codeDisplay=" + quote(json.dumps(k))
lines = [uri(ACCOUNTS[0]) + show(pinned=True, trashed=False, tags=["Trabalho"], note="nota do Ente"), uri(ACCOUNTS[1]), uri(ACCOUNTS[2]), uri(ACCOUNTS[3]),
         uri(dict(ACCOUNTS[0], name="apagada")) + show(pinned=False, trashed=True)]
save("ente.txt", "\n".join(lines))
salt, mem, ops = os.urandom(16), 64 * 1024 * 1024, 3
k = nacl.crypto_pwhash_alg(32, PASSWORD, salt, ops, mem, nacl.crypto_pwhash_ALG_ARGON2ID13)
st = nacl.crypto_secretstream_xchacha20poly1305_state()
header = nacl.crypto_secretstream_xchacha20poly1305_init_push(st, k)
c = nacl.crypto_secretstream_xchacha20poly1305_push(st, "\n".join(lines).encode(), None, nacl.crypto_secretstream_xchacha20poly1305_TAG_FINAL)
save("ente-cifrado.json", json.dumps({"version": 1, "kdfParams": {"memLimit": mem, "opsLimit": ops, "salt": b64(salt)}, "encryptedData": b64(c), "encryptionNonce": b64(header)}))
pa = {"version": 1, "entries": [{"id": str(uuid.uuid4()), "content": {"uri": uri(a) if a["type"] == "totp" else "steam://" + a["secret"], "entry_type": "Totp" if a["type"] == "totp" else "Steam", "name": a["name"]},
                                 "note": "nota do Proton" if i == 0 else None} for i, a in enumerate(ACCOUNTS) if a["type"] != "hotp"]}
save("proton-authenticator.json", json.dumps(pa, ensure_ascii=False))
salt, nonce = os.urandom(16), os.urandom(12)
k = hash_secret_raw(PASSWORD, salt, 2, 19 * 1024, 1, 32, Type.ID)
c = AESGCM(k).encrypt(nonce, json.dumps(pa, ensure_ascii=False).encode(), b"proton.authenticator.export.v1")
save("proton-authenticator-cifrado.json", json.dumps({"version": 1, "salt": b64(salt), "content": b64(nonce + c)}))

# ---------- Bitwarden ----------
F1, F2 = str(uuid.uuid4()), str(uuid.uuid4())
def item(type_, name, **k):
    return {"passwordHistory": None, "revisionDate": "2026-01-30T14:09:33.753Z", "creationDate": "2025-01-30T11:23:54.416Z", "deletedDate": None, "id": str(uuid.uuid4()),
            "organizationId": None, "folderId": None, "type": type_, "reprompt": 0, "name": name, "notes": None, "favorite": False, "collectionIds": None, **k}
bw = {"encrypted": False, "folders": [{"id": F1, "name": "Trabalho/Servidores"}, {"id": F2, "name": "Pessoal"}], "items": [
    item(1, "GitHub", folderId=F1, favorite=True, notes="linha 1\nlinha 2", login={"uris": [{"match": None, "uri": "https://github.com"}, {"match": None, "uri": "https://gist.github.com"}],
         "username": "ana@exemplo.com", "password": "s3nh@ \"ção\", <&>", "totp": "JBSWY3DPEHPK3PXP", "fido2Credentials": [{"credentialId": "x"}]},
         fields=[{"name": "Dica", "value": "a mesma", "type": 0, "linkedId": None}, {"name": "PIN", "value": "0000", "type": 1, "linkedId": None}, {"name": "Ligado", "value": None, "type": 3, "linkedId": 100}]),
    item(1, "Steam", folderId=F2, login={"uris": None, "username": "jogador", "password": "x", "totp": "steam://JRZCL47CMXVOQMNP"}),
    item(1, "2FA estranho", login={"username": "u", "password": "p", "totp": "não é base32!"}),
    item(2, "Nota", notes="texto secreto", secureNote={"type": 0}),
    item(3, "Cartão", card={"cardholderName": "ANA", "brand": "Visa", "number": "4242424242424242", "expMonth": "4", "expYear": "2030", "code": "123"}),
    item(1, "Apagado", deletedDate="2026-02-01T00:00:00Z", login={"username": "u", "password": "p"})]}
save("bitwarden.json", json.dumps(bw, ensure_ascii=False, indent=2))
save("bitwarden.csv", '﻿folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n'
     'Trabalho/Servidores,1,login,GitHub,"linha 1\nlinha 2",Dica: a mesma,0,"https://github.com,https://gist.github.com",ana@exemplo.com,"s3nh@ ""ção"", <&>",JBSWY3DPEHPK3PXP\n'
     ',,note,Nota,texto secreto,,0,,,,\n')
def bitwarden(kdf):
    salt = b64(os.urandom(16))
    if kdf == 0:
        out = {"kdfType": 0, "kdfIterations": 600000}
        m = PBKDF2HMAC(hashes.SHA256(), 32, salt.encode(), 600000).derive(PASSWORD)
    else:
        out = {"kdfType": 1, "kdfIterations": 3, "kdfMemory": 64, "kdfParallelism": 4}
        m = hash_secret_raw(PASSWORD, hashlib.sha256(salt.encode()).digest(), 3, 64 * 1024, 4, 32, Type.ID)
    enc, mac = (HKDFExpand(hashes.SHA256(), 32, i).derive(m) for i in (b"enc", b"mac"))
    def es(plain):
        iv, p = os.urandom(16), padding.PKCS7(128).padder()
        e = Cipher(algorithms.AES(enc), modes.CBC(iv)).encryptor()
        ct = e.update(p.update(plain) + p.finalize()) + e.finalize()
        return "2." + "|".join(map(b64, (iv, ct, hmac.new(mac, iv + ct, "sha256").digest())))
    return json.dumps({"encrypted": True, "passwordProtected": True, "salt": salt, **out, "encKeyValidation_DO_NOT_EDIT": es(str(uuid.uuid4()).encode()), "data": es(json.dumps(bw).encode())}, indent=2)
save("bitwarden-pbkdf2.json", bitwarden(0))
save("bitwarden-argon2.json", bitwarden(1))
save("bitwarden-conta.json", json.dumps({"encrypted": True, "encKeyValidation_DO_NOT_EDIT": "2.a|b|c", "folders": [], "items": []}))

# ---------- Proton Pass ----------
def pitem(type_, name, content, **k):
    note = k.pop("note", ""); extra = k.pop("extra", [])
    return {"itemId": b64(os.urandom(8)), "shareId": "s", "data": {"metadata": {"name": name, "note": note, "itemUuid": "0"}, "extraFields": extra, "type": type_, "content": content},
            "state": 1, "aliasEmail": None, "contentFormatVersion": 7, "createTime": 1724231555, "modifyTime": 1724231600, "pinned": False, **k}
pp = {"encrypted": False, "userId": "u", "version": "1.35.0", "vaults": {
    "v1": {"name": "Pessoal", "description": "", "display": {}, "folders": [{"folderId": "f1", "parentFolderId": None, "name": "Lojas"}], "items": [
        pitem("login", "Loja", {"itemEmail": "ana@exemplo.com", "itemUsername": "ana", "password": "çé\"',", "autofillUrls": [{"url": "https://loja.exemplo", "mode": 1}], "urls": [],
              "totpUri": "otpauth://totp/Loja:ana?secret=JBSWY3DPEHPK3PXP&issuer=Loja&algorithm=SHA1&digits=6&period=30", "passkeys": [{"keyId": "k"}]},
              note="nota", folderId="f1", pinned=True, extra=[{"fieldName": "PIN", "type": "hidden", "data": {"content": "0000"}}]),
        pitem("note", "Lembrete", {}, note="texto secreto"),
        pitem("alias", "Apelido", {}, aliasEmail="x@passmail.net"),
        pitem("creditCard", "Cartão", {"cardholderName": "ANA", "cardType": 0, "number": "4242424242424242", "verificationNumber": "123", "expirationDate": "2030-02", "pin": "1234"}),
        pitem("login", "Lixo", {"password": "p"}, state=2)]},
    "v2": {"name": "Antigo", "description": "", "display": {}, "items": [pitem("login", "Antes da 1.18", {"username": "velho@exemplo.com", "password": "p", "urls": ["https://a.exemplo", "https://b.exemplo"], "totpUri": "", "passkeys": []})]}}}
with zipfile.ZipFile(os.path.join(HERE, "proton-pass.zip"), "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("Proton Pass/data.json", json.dumps(pp, ensure_ascii=False))
with zipfile.ZipFile(os.path.join(HERE, "proton-pass-pgp.zip"), "w") as z:
    z.writestr("Proton Pass/data.pgp", "-----BEGIN PGP MESSAGE-----\n")
save("proton-pass.csv", 'type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\r\n'
     'login,Loja,"https://loja.exemplo, https://b.exemplo",ana@exemplo.com,ana,"çé""\',",nota,otpauth://totp/Loja:ana?secret=JBSWY3DPEHPK3PXP,1724231555,1724231600,Pessoal\r\n'
     'note,Lembrete,,,,,texto secreto,,1724231555,1724231600,Pessoal\r\n'
     'creditCard,Cartão,,,,,"{""cardholderName"":""ANA"",""cardType"":0,""number"":""4242424242424242"",""verificationNumber"":""123"",""note"":""n""}",,1724231555,1724231600,Pessoal\r\n')

# ---------- Navegadores ----------
save("firefox.csv", '"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"\r\n'
     '"https://www.exemplo.com","ana","a""b,c",,"https://www.exemplo.com","{4b1a7a6e-0000-4000-8000-000000000000}","1700000000000","1700000000000","1700000100000"\r\n'
     '"chrome://FirefoxAccounts","x","{}","Firefox Accounts credentials",,"{4b1a7a6e-0000-4000-8000-000000000001}","1","1","1"\r\n')
save("chrome.csv", 'name,url,username,password,note\nexemplo.com,https://exemplo.com/entrar,ana,"a""b,c","nota\ncom duas linhas"\nsem.nota,https://sem.nota/,bia,çãé,\n')
