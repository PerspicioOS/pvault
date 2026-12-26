// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "secret.h"

#include <QByteArray>
#include <memory>

// Funções criptográficas usadas pelo PVault. Nenhuma primitiva é implementada aqui: são chamadas
// à OpenSSL (AES, ChaCha20, SHA-2, HMAC, PBKDF2, scrypt, HKDF), à libargon2 (Argon2, a
// implementação de referência) e à libsodium (aleatoriedade, Salsa20, secretstream, memória).
// Toda falha da biblioteca vira PError; dados que não autenticam nunca são devolvidos.
namespace Crypto {

enum class Hash { Sha1, Sha256, Sha512 };

QByteArray digest(Hash hash, const QByteArray &data);
QByteArray hmac(Hash hash, const QByteArray &key, const QByteArray &data);
bool constantTimeEquals(const QByteArray &a, const QByteArray &b);

QByteArray aesCbcEncrypt(const QByteArray &key, const QByteArray &iv, const QByteArray &plain); // PKCS#7
QByteArray aesCbcDecrypt(const QByteArray &key, const QByteArray &iv, const QByteArray &cipher);
// O resultado (e a entrada para decifrar) é o texto cifrado seguido da etiqueta de 16 bytes
QByteArray aesGcmEncrypt(const QByteArray &key, const QByteArray &nonce, const QByteArray &plain, const QByteArray &aad = {});
QByteArray aesGcmDecrypt(const QByteArray &key, const QByteArray &nonce, const QByteArray &cipherAndTag, const QByteArray &aad = {});

// Fluxo contínuo: cada chamada segue de onde a anterior parou (é o que o KDBX exige)
class StreamCipher
{
public:
    enum Kind { ChaCha20, Salsa20 };
    StreamCipher(Kind kind, const QByteArray &key, const QByteArray &nonce);
    ~StreamCipher();
    QByteArray process(const QByteArray &data);

private:
    struct Private;
    std::unique_ptr<Private> d;
};

enum class Argon2Type { D, Id };
struct Argon2Params {
    Argon2Type type = Argon2Type::Id;
    quint32 version = 0x13;
    quint32 iterations = 3;
    quint32 memoryKiB = 65536;
    quint32 parallelism = 2;
    QByteArray salt;
    QByteArray secret;
    QByteArray associatedData;
};
// Limites para arquivos de origem desconhecida, em dois níveis:
//   comum        até 1 GiB, metade da memória livre e cerca de um minuto de cálculo;
//   excepcional  acima disso: PError(Demanding), a não ser dentro de um DemandingScope, que só é
//                aberto depois de a pessoa confirmar;
//   nunca        mais de 4 GiB, de 75% da memória do computador ou de algumas dezenas de minutos.
void checkArgon2Limits(quint64 iterations, quint64 memoryKiB, quint64 parallelism);
void checkScryptLimits(quint64 n, quint32 r, quint32 p);
void checkAesKdfLimits(quint64 rounds);
class DemandingScope // vale para a linha de execução atual
{
public:
    explicit DemandingScope(bool allow);
    ~DemandingScope();
private:
    bool m_previous;
};
SecureKey argon2(const QByteArray &password, const Argon2Params &params, int size = 32);
// Iterações para que a derivação leve cerca de targetMs neste computador (mínimo 3)
quint32 calibrateArgon2(quint32 memoryKiB, quint32 parallelism, int targetMs);

SecureKey aesKdf(const QByteArray &key32, const QByteArray &seed, quint64 rounds);
SecureKey pbkdf2Sha256(const QByteArray &password, const QByteArray &salt, quint32 iterations, int size = 32);
SecureKey scrypt(const QByteArray &password, const QByteArray &salt, quint64 n, quint32 r, quint32 p, int size = 32);
QByteArray hkdfExpandSha256(const QByteArray &prk, const QByteArray &info, int size);

// XChaCha20-Poly1305 secretstream numa única mensagem final (formato do Ente Auth)
QByteArray secretstreamEncrypt(const QByteArray &key, const QByteArray &plain, QByteArray *header);
QByteArray secretstreamDecrypt(const QByteArray &key, const QByteArray &header, const QByteArray &cipher);

}
