// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include <QScopeGuard>
#include "importer.h"
#include "core/error.h"
#include "core/otp/qrcode.h"
#include "core/safefile.h"
#include "session.h"

#include <QBuffer>
#include <QClipboard>
#include <QCoreApplication>
#include <QFileInfo>
#include <QGuiApplication>
#include <QImageReader>
#include <QMimeData>
#include <QThreadPool>
#include <QTimer>

using namespace Qt::StringLiterals;

namespace {
constexpr int kMaxImages = 20;
}

Importer::Importer(Session *passwords, Session *auth, QObject *parent) : QObject(parent), m_passwords(passwords), m_auth(auth) {}

void Importer::reset()
{
    ++m_generation;
    wipe(m_source.data);
    m_source = {};
    m_result = {};
    m_stage = u"idle"_s;
    m_fileName.clear();
    m_error.clear();
    m_logins = m_notes = m_codes = m_loginsWithOtp = 0;
    m_busy = false;
    emit changed();
}

void Importer::setStage(const QString &stage)
{
    m_stage = stage;
    emit changed();
}

// Lê, reconhece e interpreta em outra linha de execução. Um cancelamento descarta a resposta.
void Importer::load(const QString &failure, std::function<void(Loaded &)> work)
{
    m_busy = true;
    emit changed();
    // Arquivos comuns levam milissegundos: a janelinha de espera só aparece se demorar
    QTimer::singleShot(400, this, [this, generation = m_generation] {
        if (m_generation == generation && m_busy && m_stage == "idle"_L1)
            setStage(u"reading"_s);
    });
    QThreadPool::globalInstance()->start([self = QPointer(this), generation = m_generation, failure, work = std::move(work)] {
        auto out = std::make_shared<Loaded>();
        try {
            work(*out);
        } catch (const PError &e) {
            out->code = e.code();
            out->error = e.message();
        } catch (const std::bad_alloc &) {
            out->code = PError::Generic;
            out->error = u"Não há memória livre suficiente para esta operação."_s;
        }
        QMetaObject::invokeMethod(qApp, [self, generation, failure, out] {
            if (!self || self->m_generation != generation)
                return;
            if (out->code >= 0) {
                self->reset();
                emit self->failed(failure, out->error);
                return;
            }
            self->m_busy = false;
            self->m_source = out->source;
            self->m_fileName = out->fileName;
            if (out->source.needsPassword) self->setStage(u"password"_s);
            else self->ready(out->result);
        }, Qt::QueuedConnection);
    });
}

void Importer::readIfOpen(Loaded &out)
{
    if (!out.source.needsPassword)
        out.result = Transfer::read(out.source);
}

void Importer::loadFiles(const QStringList &paths)
{
    reset();
    if (paths.isEmpty())
        return;
    load(tr("Não foi possível importar"), [paths](Loaded &out) {
        if (paths.size() > kMaxImages)
            throw PError(PError::Invalid, u"São arquivos demais de uma vez. Escolha até %1 imagens."_s.arg(kMaxImages));
        out.fileName = QFileInfo(paths.first()).fileName();
        QStringList texts;
        int images = 0;
        for (const QString &path : paths) {
            QByteArray start = SafeFile::readStart(path, 64 * 1024);
            const auto cleanStart = qScopeGuard([&] { wipe(start); });
            QBuffer buffer(&start);
            buffer.open(QIODevice::ReadOnly);
            const QByteArray format = QImageReader::imageFormat(&buffer);
            if (format.isEmpty() || format == "svg" || format == "svgz") // SVG é texto: não serve de QR
                continue;
            ++images;
            texts += QrCode::read(QrCode::loadImage(path));
        }
        if (images == paths.size()) {
            out.source = Transfer::fromQrTexts(texts);
        } else {
            if (paths.size() > 1)
                throw PError(PError::Invalid, u"Importe um arquivo por vez. Só imagens com QR Code podem ser escolhidas em conjunto."_s);
            auto bytes = VaultFile::readAll(paths.first(), Kdbx::kMaxFileSize);
            const auto clearInput = qScopeGuard([&] { wipe(bytes); });
            out.source = Transfer::detect(bytes);
        }
        readIfOpen(out);
    });
}

void Importer::loadClipboard()
{
    reset();
    const QString failure = tr("Nada para ler na área de transferência");
    const QMimeData *mime = QGuiApplication::clipboard()->mimeData();
    // Os bytes como vieram: tamanho e dimensões são conferidos antes de decodificar
    for (const QString &type : {u"image/png"_s, u"image/jpeg"_s, u"image/webp"_s, u"image/bmp"_s}) {
        if (!mime || !mime->hasFormat(type))
            continue;
        const QByteArray data = mime->data(type);
        if (data.isEmpty())
            continue;
        load(failure, [data](Loaded &out) {
            out.source = Transfer::fromQrTexts(QrCode::read(QrCode::loadImage(data)));
            readIfOpen(out);
        });
        return;
    }
    // Outros programas sempre oferecem a imagem num dos formatos acima. Sem nenhum "image/…", só
    // resta uma imagem já decodificada, posta ali pelo próprio programa.
    const QStringList formats = mime ? mime->formats() : QStringList();
    if (mime && mime->hasImage() && formats.filter(u"image/"_s).isEmpty()) {
        const QImage image = qvariant_cast<QImage>(mime->imageData());
        load(failure, [image](Loaded &out) {
            out.source = Transfer::fromQrTexts(QrCode::read(image));
            readIfOpen(out);
        });
        return;
    }
    const QString text = mime ? mime->text() : QString();
    load(failure, [text](Loaded &out) {
        const QString t = text.size() > (1 << 20) ? QString() : text.trimmed();
        if (!t.startsWith("otpauth"_L1, Qt::CaseInsensitive) && !t.startsWith("steam://"_L1, Qt::CaseInsensitive))
            throw PError(PError::Invalid, u"Copie a imagem do QR Code (por exemplo, com o PShot) ou um endereço otpauth e tente de novo."_s);
        out.source = Transfer::detect(t.toUtf8());
        readIfOpen(out);
    });
}

void Importer::decrypt(const QString &password, const QString &keyFile, bool confirmed)
{
    if (m_busy || m_stage != "password"_L1)
        return;
    m_error.clear();
    m_busy = true;
    emit changed();
    QThreadPool::globalInstance()->start([self = QPointer(this), generation = m_generation, source = m_source,
                                          secret = std::make_shared<const Passphrase>(password), keyFile, confirmed] {
        auto out = std::make_shared<Loaded>();
        try {
            const Crypto::DemandingScope scope(confirmed);
            QByteArray key = keyFile.isEmpty() ? QByteArray() : VaultFile::readAll(keyFile, 10 << 20);
            const auto clearKey = qScopeGuard([&] { wipe(key); });
            out->result = Transfer::read(source, *secret, key);
        } catch (const PError &e) {
            out->code = e.code();
            out->error = e.message();
        } catch (const std::bad_alloc &) {
            out->code = PError::Generic;
            out->error = u"Não há memória livre suficiente para esta operação."_s;
        }
        QMetaObject::invokeMethod(qApp, [self, generation, out] {
            if (!self || self->m_generation != generation)
                return;
            self->m_busy = false;
            if (out->code < 0) {
                self->ready(out->result);
                return;
            }
            const bool ask = out->code == PError::Demanding;
            self->m_error = ask ? QString() : out->error;
            emit self->changed();
            if (ask)
                emit self->demanding(out->error);
        }, Qt::QueuedConnection);
    });
}

void Importer::ready(const Transfer::Result &result)
{
    wipe(m_source.data);
    m_result = result;
    for (Record &r : m_result.records) {
        // Entradas de um KDBX de autenticação: têm 2FA e nenhuma senha
        if (r.kind == Record::Login && r.otp && r.password.isEmpty())
            r.kind = Record::Otp;
        if (r.kind == Record::Otp) ++m_codes;
        else if (r.kind == Record::Note) ++m_notes;
        else {
            ++m_logins;
            m_loginsWithOtp += r.otp.has_value();
        }
    }
    m_stage = u"ready"_s;
    emit changed();
}

void Importer::commit(bool moveOtpToAuth)
{
    if (m_stage != "ready"_L1 || m_busy)
        return;
    QList<Record> passwords, codes;
    for (const Record &r : std::as_const(m_result.records)) {
        if (r.kind == Record::Otp) {
            codes += r;
            continue;
        }
        Record p = r;
        if (moveOtpToAuth && r.otp) {
            Record c;
            c.kind = Record::Otp;
            c.title = r.title;
            c.username = r.username;
            c.group = r.group;
            c.otp = r.otp;
            codes += c;
            p.otp.reset();
        }
        passwords += p;
    }
    if ((!passwords.isEmpty() && !m_passwords->unlocked()) || (!codes.isEmpty() && !m_auth->unlocked()))
        return;
    // Os dois cofres mudam juntos ou nenhum muda. Se algo falhar, a janelinha continua aberta e dá
    // para tentar de novo: itens que já existem são ignorados, nunca duplicados.
    struct Count { int added = 0, repeated = 0; };
    auto one = std::make_shared<Count>(), two = std::make_shared<Count>();
    const auto import = [](const QList<Record> &list, std::shared_ptr<Count> count) {
        return [list, count](Vault &v) { *count = {}; count->added = v.import(list, &count->repeated); };
    };
    const bool toAuth = passwords.isEmpty();
    const auto done = [self = QPointer(this), generation = m_generation, one, two, toAuth](bool ok) {
        if (!self)
            return;
        if (ok) {
            const int added = one->added + two->added, repeated = one->repeated + two->repeated;
            QString message = added == 1 ? tr("1 item importado") : tr("%1 itens importados").arg(added);
            if (repeated)
                message += repeated == 1 ? tr(" · 1 já existia") : tr(" · %1 já existiam").arg(repeated);
            if (self->m_generation == generation)
                self->reset();
            emit self->finished(message, toAuth);
        } else if (self->m_generation == generation) {
            self->m_busy = false;
            emit self->changed();
        }
    };
    m_busy = true;
    emit changed();
    if (!codes.isEmpty() && !passwords.isEmpty())
        Session::changeBoth(m_auth, import(codes, one), m_passwords, import(passwords, two), tr("Não foi possível importar"), done);
    else if (Session *s = toAuth ? m_auth : m_passwords; !s->change(import(toAuth ? codes : passwords, one), true, done))
        done(false);
}
