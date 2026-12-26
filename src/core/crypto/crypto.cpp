// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "crypto.h"
#include <QScopeGuard>
#include "../error.h"

#include <QElapsedTimer>
#include <QFile>
#include <argon2.h>
#include <climits>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <sodium.h>
#include <unistd.h>
#include <utility>

using namespace Qt::StringLiterals;

namespace {

const unsigned char *uc(const QByteArray &b) { return reinterpret_cast<const unsigned char *>(b.constData()); }
unsigned char *uc(QByteArray &b) { return reinterpret_cast<unsigned char *>(b.data()); }

[[noreturn]] void fail()
{
    throw PError(PError::Generic, u"A biblioteca criptográfica do sistema recusou a operação."_s);
}
void check(bool ok) { if (!ok) fail(); }

struct CtxFree {
    void operator()(EVP_CIPHER_CTX *c) const { EVP_CIPHER_CTX_free(c); }
    void operator()(EVP_KDF *k) const { EVP_KDF_free(k); }
    void operator()(EVP_KDF_CTX *k) const { EVP_KDF_CTX_free(k); }
    void operator()(EVP_MAC *m) const { EVP_MAC_free(m); }
};
using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, CtxFree>;

const EVP_MD *md(Crypto::Hash h)
{
    switch (h) {
    case Crypto::Hash::Sha1: return EVP_sha1();
    case Crypto::Hash::Sha512: return EVP_sha512();
    default: return EVP_sha256();
    }
}

int len(const QByteArray &b)
{
    check(b.size() <= INT_MAX - 64);
    return int(b.size());
}

}

namespace Crypto {

QByteArray digest(Hash hash, const QByteArray &data)
{
    QByteArray out(EVP_MD_get_size(md(hash)), Qt::Uninitialized);
    unsigned int n = 0;
    check(EVP_Digest(data.constData(), std::size_t(data.size()), uc(out), &n, md(hash), nullptr) == 1 && int(n) == out.size());
    return out;
}

QByteArray hmac(Hash hash, const QByteArray &key, const QByteArray &data)
{
    QByteArray out(EVP_MD_get_size(md(hash)), Qt::Uninitialized);
    std::size_t n = 0;
    check(EVP_Q_mac(nullptr, "HMAC", nullptr, EVP_MD_get0_name(md(hash)), nullptr, key.constData(), std::size_t(key.size()),
                    uc(data), std::size_t(data.size()), uc(out), std::size_t(out.size()), &n) != nullptr
          && qsizetype(n) == out.size());
    return out;
}

bool constantTimeEquals(const QByteArray &a, const QByteArray &b)
{
    return a.size() == b.size() && sodium_memcmp(a.constData(), b.constData(), std::size_t(a.size())) == 0;
}

QByteArray aesCbcEncrypt(const QByteArray &key, const QByteArray &iv, const QByteArray &plain)
{
    check(key.size() == 32 && iv.size() == 16);
    CipherCtx c(EVP_CIPHER_CTX_new());
    QByteArray out(plain.size() + 16, Qt::Uninitialized);
    int n = 0, last = 0;
    check(c && EVP_EncryptInit_ex2(c.get(), EVP_aes_256_cbc(), uc(key), uc(iv), nullptr) == 1
          && EVP_EncryptUpdate(c.get(), uc(out), &n, uc(plain), len(plain)) == 1
          && EVP_EncryptFinal_ex(c.get(), uc(out) + n, &last) == 1);
    out.resize(n + last);
    return out;
}

QByteArray aesCbcDecrypt(const QByteArray &key, const QByteArray &iv, const QByteArray &cipher)
{
    check(key.size() == 32 && iv.size() == 16);
    CipherCtx c(EVP_CIPHER_CTX_new());
    QByteArray out(cipher.size() + 16, Qt::Uninitialized);
    auto cleanup = qScopeGuard([&] { wipe(out); });
    int n = 0, last = 0;
    check(c && EVP_DecryptInit_ex2(c.get(), EVP_aes_256_cbc(), uc(key), uc(iv), nullptr) == 1
          && EVP_DecryptUpdate(c.get(), uc(out), &n, uc(cipher), len(cipher)) == 1);
    if (EVP_DecryptFinal_ex(c.get(), uc(out) + n, &last) != 1) {
        wipe(out);
        throw PError(PError::Corrupted, u"Os dados cifrados estão danificados."_s);
    }
    out.resize(n + last);
    cleanup.dismiss();
    return out;
}

QByteArray aesGcmEncrypt(const QByteArray &key, const QByteArray &nonce, const QByteArray &plain, const QByteArray &aad)
{
    check(key.size() == 32 && nonce.size() == 12);
    CipherCtx c(EVP_CIPHER_CTX_new());
    QByteArray out(plain.size() + 16, Qt::Uninitialized);
    int n = 0, last = 0;
    check(c && EVP_EncryptInit_ex2(c.get(), EVP_aes_256_gcm(), uc(key), uc(nonce), nullptr) == 1);
    if (!aad.isEmpty())
        check(EVP_EncryptUpdate(c.get(), nullptr, &n, uc(aad), len(aad)) == 1);
    n = 0;
    check(EVP_EncryptUpdate(c.get(), uc(out), &n, uc(plain), len(plain)) == 1
          && EVP_EncryptFinal_ex(c.get(), uc(out) + n, &last) == 1
          && n + last == plain.size()
          && EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_GET_TAG, 16, uc(out) + plain.size()) == 1);
    return out;
}

QByteArray aesGcmDecrypt(const QByteArray &key, const QByteArray &nonce, const QByteArray &data, const QByteArray &aad)
{
    check(key.size() == 32);
    if (nonce.size() != 12 || data.size() < 16)
        throw PError(PError::Invalid, u"Os dados cifrados têm um tamanho inválido."_s);
    const QByteArray cipher = data.first(data.size() - 16);
    QByteArray tag = data.last(16);
    CipherCtx c(EVP_CIPHER_CTX_new());
    QByteArray out(cipher.size() + 16, Qt::Uninitialized);
    auto cleanup = qScopeGuard([&] { wipe(out); });
    int n = 0, last = 0;
    check(c && EVP_DecryptInit_ex2(c.get(), EVP_aes_256_gcm(), uc(key), uc(nonce), nullptr) == 1);
    if (!aad.isEmpty())
        check(EVP_DecryptUpdate(c.get(), nullptr, &n, uc(aad), len(aad)) == 1);
    n = 0;
    check(EVP_DecryptUpdate(c.get(), uc(out), &n, uc(cipher), len(cipher)) == 1
          && EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_TAG, 16, tag.data()) == 1);
    if (EVP_DecryptFinal_ex(c.get(), uc(out) + n, &last) != 1) {
        wipe(out);
        throw PError(PError::WrongKey, u"Senha incorreta ou arquivo danificado."_s);
    }
    out.resize(n + last);
    cleanup.dismiss();
    return out;
}

struct StreamCipher::Private {
    Kind kind;
    CipherCtx chacha;
    SecureKey key;
    QByteArray nonce;
    quint64 position = 0;
};

StreamCipher::StreamCipher(Kind kind, const QByteArray &key, const QByteArray &nonce) : d(new Private)
{
    d->kind = kind;
    check(key.size() == 32);
    if (kind == ChaCha20) {
        check(nonce.size() == 12);
        // A OpenSSL recebe o contador (4 bytes, começando em zero) junto do nonce da RFC 8439
        const QByteArray iv = QByteArray(4, '\0') + nonce;
        d->chacha.reset(EVP_CIPHER_CTX_new());
        check(d->chacha && EVP_EncryptInit_ex2(d->chacha.get(), EVP_chacha20(), uc(key), uc(iv), nullptr) == 1);
    } else {
        check(nonce.size() == crypto_stream_salsa20_NONCEBYTES);
        d->key = SecureKey(key.constData(), 32);
        d->nonce = nonce;
    }
}

StreamCipher::~StreamCipher() = default;

QByteArray StreamCipher::process(const QByteArray &data)
{
    if (data.isEmpty())
        return {};
    if (d->kind == ChaCha20) {
        QByteArray out(data.size(), Qt::Uninitialized);
        int n = 0;
        check(EVP_EncryptUpdate(d->chacha.get(), uc(out), &n, uc(data), len(data)) == 1 && n == data.size());
        return out;
    }
    const int skip = int(d->position % 64);
    QByteArray buffer = QByteArray(skip, '\0') + data;
    check(crypto_stream_salsa20_xor_ic(uc(buffer), uc(buffer), quint64(buffer.size()), uc(d->nonce), d->position / 64, d->key.data()) == 0);
    d->position += quint64(data.size());
    const QByteArray out = buffer.mid(skip);
    if (skip)
        wipe(buffer);
    return out;
}

namespace {
thread_local bool t_demanding = false;

[[noreturn]] void invalidParameters()
{
    throw PError(PError::Invalid, u"Os parâmetros da derivação de chave deste arquivo são inválidos."_s);
}
[[noreturn]] void excessive()
{
    throw PError(PError::Unsupported, u"Este arquivo exige mais memória ou tempo de processamento do que é seguro usar neste computador."_s);
}
void demanding(const QString &what)
{
    if (!t_demanding)
        throw PError(PError::Demanding, u"Este arquivo exige %1 para abrir. Pode levar vários minutos e deixar o computador lento, e não dá para interromper no meio."_s.arg(what));
}
quint64 availableKiB()
{
    QFile f(u"/proc/meminfo"_s);
    if (f.open(QIODevice::ReadOnly))
        for (const QByteArray &line : f.readAll().split('\n'))
            if (line.startsWith("MemAvailable:"))
                return line.mid(13).trimmed().split(' ').first().toULongLong();
    return quint64(::sysconf(_SC_AVPHYS_PAGES)) * quint64(::sysconf(_SC_PAGESIZE)) / 1024;
}
void checkMemory(quint64 kib)
{
    const quint64 ram = quint64(::sysconf(_SC_PHYS_PAGES)) * quint64(::sysconf(_SC_PAGESIZE)) / 1024;
    if (kib > qMin<quint64>(4ull << 20, ram / 4 * 3))
        excessive();
    if (kib > qMin<quint64>(1ull << 20, availableKiB() / 2))
        demanding(u"%1 MiB de memória"_s.arg(kib >> 10));
}
}

DemandingScope::DemandingScope(bool allow) : m_previous(std::exchange(t_demanding, allow)) {}
DemandingScope::~DemandingScope() { t_demanding = m_previous; }

void checkArgon2Limits(quint64 iterations, quint64 memoryKiB, quint64 parallelism)
{
    if (parallelism < 1 || parallelism > 64 || iterations < 1 || iterations > (1u << 24) || memoryKiB < 8 * parallelism)
        invalidParameters();
    checkMemory(memoryKiB);
    // "Trabalho" = memória preenchida ao todo; um computador comum preenche 1 a 2 GiB por segundo
    const quint64 work = iterations * memoryKiB;
    if (work > (1ull << 31))
        excessive();
    if (work > (64ull << 20))
        demanding(u"muito processamento"_s);
}

void checkScryptLimits(quint64 n, quint32 r, quint32 p)
{
    if (n < 2 || (n & (n - 1)) != 0 || n > (1u << 24) || r < 1 || r > 64 || p < 1 || p > 64)
        invalidParameters();
    checkMemory(n * r / 8);
    const quint64 work = n * r / 8 * p;
    if (work > (256ull << 20))
        excessive();
    if (work > (8ull << 20))
        demanding(u"muito processamento"_s);
}

void checkAesKdfLimits(quint64 rounds)
{
    if (rounds < 1)
        invalidParameters();
    if (rounds > 100'000'000'000ull)
        excessive();
    if (rounds > 2'000'000'000ull)
        demanding(u"muito processamento"_s);
}

SecureKey argon2(const QByteArray &password, const Argon2Params &p, int size)
{
    checkArgon2Limits(p.iterations, p.memoryKiB, p.parallelism);
    SecureKey out{std::size_t(size)};
    QByteArray pwd(password.constData(), password.size());
    const auto clearPwd = qScopeGuard([&] { wipe(pwd); }); // cópia própria: a libargon2 a zera
    argon2_context ctx{};
    ctx.out = out.data();
    ctx.outlen = quint32(size);
    ctx.pwd = uc(pwd);
    ctx.pwdlen = quint32(pwd.size());
    ctx.salt = const_cast<unsigned char *>(uc(p.salt));
    ctx.saltlen = quint32(p.salt.size());
    ctx.secret = p.secret.isEmpty() ? nullptr : const_cast<unsigned char *>(uc(p.secret));
    ctx.secretlen = quint32(p.secret.size());
    ctx.ad = p.associatedData.isEmpty() ? nullptr : const_cast<unsigned char *>(uc(p.associatedData));
    ctx.adlen = quint32(p.associatedData.size());
    ctx.t_cost = p.iterations;
    ctx.m_cost = p.memoryKiB;
    ctx.lanes = p.parallelism;
    ctx.threads = p.parallelism;
    ctx.version = p.version;
    ctx.flags = ARGON2_FLAG_CLEAR_PASSWORD;
    const int rc = argon2_ctx(&ctx, p.type == Argon2Type::D ? Argon2_d : Argon2_id);
    if (rc == ARGON2_MEMORY_ALLOCATION_ERROR)
        throw PError(PError::Generic, u"Não há memória livre suficiente para abrir este cofre."_s);
    if (rc != ARGON2_OK)
        invalidParameters();
    return out;
}

quint32 calibrateArgon2(quint32 memoryKiB, quint32 parallelism, int targetMs)
{
    Argon2Params p;
    p.memoryKiB = memoryKiB;
    p.parallelism = parallelism;
    p.iterations = 3;
    p.salt = randomBytes(32);
    QElapsedTimer timer;
    timer.start();
    argon2(QByteArray(32, 'x'), p);
    const qint64 ms = qMax<qint64>(1, timer.elapsed());
    return quint32(qBound<qint64>(qint64(3), 3 * targetMs / ms, qint64(100)));
}

SecureKey aesKdf(const QByteArray &key32, const QByteArray &seed, quint64 rounds)
{
    if (key32.size() != 32 || seed.size() != 32)
        invalidParameters();
    checkAesKdfLimits(rounds);
    // N cifragens seguidas do mesmo bloco = último bloco do CBC de zeros com o bloco como IV.
    // Assim a repetição fica dentro da OpenSSL, com a aceleração do processador.
    SecureKey state(key32.constData(), 32);
    constexpr quint64 kBlocks = 4096;
    const QByteArray zeros(int(kBlocks) * 16, '\0');
    SecureKey buffer(kBlocks * 16);
    for (int half = 0; half < 2; ++half) {
        unsigned char *block = state.data() + half * 16;
        CipherCtx c(EVP_CIPHER_CTX_new());
        check(c && EVP_EncryptInit_ex2(c.get(), EVP_aes_256_cbc(), uc(seed), block, nullptr) == 1);
        EVP_CIPHER_CTX_set_padding(c.get(), 0);
        for (quint64 left = rounds; left > 0;) {
            const quint64 n = qMin(left, kBlocks);
            int written = 0;
            check(EVP_EncryptUpdate(c.get(), buffer.data(), &written, uc(zeros), int(n * 16)) == 1 && written == int(n * 16));
            left -= n;
            if (left == 0)
                std::copy_n(buffer.data() + (n - 1) * 16, 16, block);
        }
    }
    QByteArray out = digest(Hash::Sha256, state.view());
    return SecureKey::take(out);
}

SecureKey pbkdf2Sha256(const QByteArray &password, const QByteArray &salt, quint32 iterations, int size)
{
    if (iterations < 1 || iterations > 10'000'000)
        invalidParameters();
    SecureKey out{std::size_t(size)};
    check(PKCS5_PBKDF2_HMAC(password.constData(), len(password), uc(salt), len(salt), int(iterations), EVP_sha256(), size, out.data()) == 1);
    return out;
}

SecureKey scrypt(const QByteArray &password, const QByteArray &salt, quint64 n, quint32 r, quint32 p, int size)
{
    checkScryptLimits(n, r, p);
    SecureKey out{std::size_t(size)};
    check(EVP_PBE_scrypt(password.constData(), std::size_t(password.size()), uc(salt), std::size_t(salt.size()),
                         n, r, p, 128ull * r * (n + p + 2) + (1u << 20), out.data(), std::size_t(size)) == 1);
    return out;
}

QByteArray hkdfExpandSha256(const QByteArray &prk, const QByteArray &info, int size)
{
    std::unique_ptr<EVP_KDF, CtxFree> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
    check(bool(kdf));
    std::unique_ptr<EVP_KDF_CTX, CtxFree> ctx(EVP_KDF_CTX_new(kdf.get()));
    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    char name[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, name, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<char *>(prk.constData()), std::size_t(prk.size())),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<char *>(info.constData()), std::size_t(info.size())),
        OSSL_PARAM_construct_end()};
    QByteArray out(size, Qt::Uninitialized);
    auto cleanup = qScopeGuard([&] { wipe(out); });
    check(ctx && EVP_KDF_derive(ctx.get(), uc(out), std::size_t(size), params) == 1);
    cleanup.dismiss();
    return out;
}

QByteArray secretstreamEncrypt(const QByteArray &key, const QByteArray &plain, QByteArray *header)
{
    check(key.size() == crypto_secretstream_xchacha20poly1305_KEYBYTES);
    crypto_secretstream_xchacha20poly1305_state st;
    header->resize(crypto_secretstream_xchacha20poly1305_HEADERBYTES);
    QByteArray out(plain.size() + crypto_secretstream_xchacha20poly1305_ABYTES, Qt::Uninitialized);
    const bool ok = crypto_secretstream_xchacha20poly1305_init_push(&st, uc(*header), uc(key)) == 0
        && crypto_secretstream_xchacha20poly1305_push(&st, uc(out), nullptr, uc(plain), quint64(plain.size()), nullptr, 0,
                                                      crypto_secretstream_xchacha20poly1305_TAG_FINAL) == 0;
    sodium_memzero(&st, sizeof st);
    check(ok);
    return out;
}

QByteArray secretstreamDecrypt(const QByteArray &key, const QByteArray &header, const QByteArray &cipher)
{
    check(key.size() == crypto_secretstream_xchacha20poly1305_KEYBYTES);
    if (header.size() != crypto_secretstream_xchacha20poly1305_HEADERBYTES
        || cipher.size() < qsizetype(crypto_secretstream_xchacha20poly1305_ABYTES))
        throw PError(PError::Invalid, u"Os dados cifrados têm um tamanho inválido."_s);
    crypto_secretstream_xchacha20poly1305_state st;
    QByteArray out(cipher.size() - crypto_secretstream_xchacha20poly1305_ABYTES, Qt::Uninitialized);
    unsigned char tag = 0;
    const bool ok = crypto_secretstream_xchacha20poly1305_init_pull(&st, uc(header), uc(key)) == 0
        && crypto_secretstream_xchacha20poly1305_pull(&st, uc(out), nullptr, &tag, uc(cipher), quint64(cipher.size()), nullptr, 0) == 0
        && tag == crypto_secretstream_xchacha20poly1305_TAG_FINAL;
    sodium_memzero(&st, sizeof st);
    if (!ok) {
        wipe(out);
        throw PError(PError::WrongKey, u"Senha incorreta ou arquivo danificado."_s);
    }
    return out;
}

}
