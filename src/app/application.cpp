// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include <QScopeGuard>
#include "application.h"
#include "core/error.h"
#include "core/generator.h"
#include "core/otp/qrcode.h"
#include "core/safefile.h"
#include "core/transfer/transfer.h"
#include "qrprovider.h"
#include "settings.h"

#include <QDeadlineTimer>
#include <QDesktopServices>
#include <QEventLoop>
#include <QFileInfo>
#include <QQuickWindow>
#include <QStandardPaths>
#include <QThreadPool>
#include <QTimer>
#include <QUrlQuery>
#include <utility>
#include <malloc.h>

using namespace Qt::StringLiterals;

namespace {
App *g_instance = nullptr;

QUrl webUrl(const QString &text) { return QUrl(text.contains("://"_L1) ? text : u"https://"_s + text, QUrl::StrictMode); }

bool hasCredentials(const QUrl &url)
{
    if (!url.isValid())
        return false;
    if (!url.userInfo().isEmpty())
        return true;
    static const QSet<QString> names = {u"password"_s, u"passwd"_s, u"pass"_s, u"pwd"_s, u"senha"_s, u"secret"_s, u"client_secret"_s, u"token"_s,
        u"access_token"_s, u"refresh_token"_s, u"id_token"_s, u"auth_token"_s, u"authtoken"_s, u"api_key"_s, u"apikey"_s, u"access_key"_s,
        u"sessionid"_s, u"session_id"_s, u"jwt"_s, u"credential"_s, u"credentials"_s, u"private_token"_s};
    for (const QString &part : {url.query(), url.fragment()}) {
        const QUrlQuery query(part.mid(part.indexOf(u'?') + 1)); // também "#/pagina?token=…"
        for (const auto &[name, value] : query.queryItems(QUrl::FullyDecoded))
            if (!value.isEmpty() && names.contains(QString(name).replace(u'-', u'_').toLower()))
                return true;
    }
    return false;
}
}

App::App(const QString &dataDir, QrProvider *qr, QObject *parent)
    : QObject(parent)
    , m_passwords(new Session(u"passwords"_s, dataDir + u"/senhas.kdbx"_s, dataDir + u"/backups/senhas"_s, this))
    , m_auth(new Session(u"auth"_s, dataDir + u"/autenticacao.kdbx"_s, dataDir + u"/backups/autenticacao"_s, this))
    , m_importer(new Importer(m_passwords, m_auth, this))
    , m_qr(qr)
{
    g_instance = this;
    m_passwords->setOther(m_auth);
    m_auth->setOther(m_passwords);
    for (Session *s : {m_passwords, m_auth}) {
        connect(s, &Session::stateChanged, this, &App::updateLock);
        connect(s, &Session::notify, this, &App::notify);
        connect(s, &Session::failed, this, &App::failed);
        Session *other = s == m_passwords ? m_auth : m_passwords;
        connect(s, &Session::passwordAccepted, other, [other](std::shared_ptr<const Passphrase> password) {
            // Opção desligada por padrão. Senhas diferentes: o outro cofre continua fechado, sem aviso.
            if (other->state() == "locked"_L1)
                other->unlockQuietly(password);
        });
    }
    m_privateData = SafeFile::makePrivate(dataDir);
    connect(&m_autoLock, &AutoLock::problemsChanged, this, &App::warn);
    connect(&m_autoLock, &AutoLock::suspendedUnlocked, this, [this] {
        emit notify(tr("O computador suspendeu antes de o cofre terminar de bloquear"));
    });
    connect(m_importer, &Importer::failed, this, &App::failed);
    connect(&m_autoLock, &AutoLock::lockRequested, this, &App::lockAll);
    connect(Settings::instance(), &Settings::changed, this, &App::updateLock);
    updateLock();
}

App::~App() { g_instance = nullptr; }

void App::setHardened(bool ok)
{
    m_hardened = ok;
    warn();
}

QStringList App::warnings() const
{
    QStringList out = m_autoLock.problems();
    if (!m_hardened)
        out += tr("O sistema recusou a proteção da memória do PVault. Outros programas do seu usuário, ou um relatório de falha, poderiam ler o que está aberto.");
    if (!m_privateData)
        out += tr("A pasta dos cofres pode ser lida por outros usuários deste computador, e não foi possível fechá-la.");
    for (const Session *s : {m_passwords, m_auth})
        if (s->exposed())
            out += tr("O disco onde está %1 não aceita restringir o acesso: outros usuários podem copiar o arquivo (ele continua cifrado).").arg(s->displayPath());
    return out;
}

void App::warn()
{
    emit warningsChanged();
    // Um aviso por abertura do programa, e só com algo a proteger; o detalhe fica nas Configurações
    if (!m_warned && !warnings().isEmpty() && (m_passwords->unlocked() || m_auth->unlocked())) {
        m_warned = true;
        emit notify(tr("Há uma proteção inativa. Veja em Configurações › Segurança"));
    }
}

bool App::finish()
{
    // Uma mudança já confirmada na tela não pode se perder porque a janela fechou
    QDeadlineTimer limit(30000);
    // Com a pergunta sobre um conflito aberta não há o que esperar: fechar é não responder
    const auto saving = [](const Session *s) { return s->saving() && !s->asking(); };
    while ((saving(m_passwords) || saving(m_auth) || m_importer->busy() || m_exporting) && !limit.hasExpired()) {
        if (m_importer->stage() != "ready"_L1)
            m_importer->reset(); // só estava lendo
        QEventLoop loop;
        QTimer::singleShot(20, &loop, &QEventLoop::quit);
        loop.exec(QEventLoop::ExcludeUserInputEvents);
    }
    lockAll();
    return QThreadPool::globalInstance()->waitForDone(3000);
}

App *App::create(QQmlEngine *, QJSEngine *)
{
    QJSEngine::setObjectOwnership(g_instance, QJSEngine::CppOwnership);
    return g_instance;
}

QString App::version() const { return QStringLiteral(PVAULT_VERSION); }
QString App::downloads() const
{
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::DownloadLocation);
    return QFileInfo(dir).isDir() ? dir : QStandardPaths::writableLocation(QStandardPaths::HomeLocation);
}

void App::updateLock()
{
    const Settings *s = Settings::instance();
    m_autoLock.setIdleSeconds(s->lockMinutes() * 60);
    m_autoLock.setOnSuspend(s->lockOnSuspend());
    m_autoLock.setOnScreenLock(s->lockOnScreenLock());
    m_autoLock.setActive(m_passwords->unlocked() || m_auth->unlocked());
    warn();
}

void App::setMainWindow(QQuickWindow *window)
{
    m_window = window;
    connect(window, &QWindow::visibilityChanged, this, [this](QWindow::Visibility v) {
        if (v == QWindow::Minimized && Settings::instance()->lockOnMinimize())
            lockAll();
    });
}

void App::raise()
{
    if (!m_window)
        return;
    if (m_window->visibility() == QWindow::Minimized)
        m_window->showNormal();
    m_window->raise();
    m_window->requestActivate();
}

void App::lockAll()
{
    const bool any = m_passwords->unlocked() || m_auth->unlocked();
    m_importer->reset();
    clearQr();
    m_clipboard.clear();
    discardExport();
    m_passwords->lock();
    m_auth->lock();
    if (!any)
        return;
    // Descarta os textos que passaram pela interface e devolve a memória ao sistema
    QMetaObject::invokeMethod(this, [this] {
        if (m_engine)
            m_engine->collectGarbage();
        malloc_trim(0);
    }, Qt::QueuedConnection);
}

void App::copySecret(const QString &text, const QString &what)
{
    if (text.isEmpty())
        return;
    const int s = Settings::instance()->clipboardSeconds();
    m_clipboard.copySecret(text, s);
    emit notify(tr("%1 · some da área de transferência em %2 s").arg(what).arg(s));
}

void App::copyText(const QString &text, const QString &what)
{
    if (text.isEmpty())
        return;
    if (hasCredentials(webUrl(text))) // o endereço leva uma senha junto: vale como segredo
        return copySecret(text, what);
    m_clipboard.copyText(text);
    emit notify(what);
}

bool App::openUrl(const QString &text)
{
    const QUrl url = webUrl(text);
    // Um cofre importado não pode disparar outros esquemas (file:, programas…)
    if (!url.isValid() || url.host().isEmpty() || (url.scheme() != "https"_L1 && url.scheme() != "http"_L1)) {
        emit notify(tr("Só endereços da web podem ser abertos"));
        return false;
    }
    if (hasCredentials(url)) {
        // No navegador ficariam no histórico, em favoritos sincronizados e em registros do site
        QUrl clean = url;
        clean.setUserInfo({});
        clean.setQuery(QString());
        clean.setFragment(QString());
        emit urlHasCredentials(url.host(), QString::fromUtf8(clean.toEncoded()));
        return false;
    }
    return QDesktopServices::openUrl(url);
}

QString App::generate(int length, bool upper, bool lower, bool digits, bool symbols, bool avoid) const
{
    return PasswordRules{length, upper, lower, digits, symbols, avoid}.generate();
}
int App::entropy(int length, bool upper, bool lower, bool digits, bool symbols, bool avoid) const
{
    return int(PasswordRules{length, upper, lower, digits, symbols, avoid}.entropyBits());
}
int App::passwordScore(const QString &password) const { return ::passwordScore(password); }

void App::moveOtpToAuth(const QString &uid)
{
    if (!m_passwords->unlocked() || !m_auth->unlocked() || !m_passwords->vault()->contains(uid))
        return;
    const Record source = m_passwords->vault()->record(uid);
    if (!source.otp)
        return;
    Record r;
    r.title = source.title;
    r.username = source.username;
    r.otp = source.otp;
    // Só apaga da origem depois de gravado no destino, e desfaz o destino se a origem falhar
    Session::changeBoth(m_auth, [r](Vault &v) { v.import({r}); }, m_passwords, [uid](Vault &v) { v.clearOtp(uid); },
                        tr("O código não foi movido"), [this](bool ok) { if (ok) emit notify(tr("Código movido para o Autenticador")); });
}

QString App::accountQr(const QString &uid)
{
    clearQr();
    if (!m_auth->unlocked() || !m_auth->vault()->contains(uid))
        return {};
    const auto a = m_auth->vault()->otp(uid);
    return a ? m_qr->add(OtpAuth::toUri(*a)) : QString();
}

void App::clearQr() { m_qr->clear(); }

QVariantList App::exportFormats(const QString &kind) const
{
    QVariantList out;
    for (const auto &f : Transfer::exportFormats(kind != "auth"_L1))
        out += QVariantMap{{u"value"_s, f.id}, {u"text"_s, f.label}, {u"suffix"_s, f.suffix}, {u"fileName"_s, f.fileName + u'.' + f.suffix}, {u"encrypted"_s, f.encrypted}};
    return out;
}

void App::setExporting(bool on)
{
    m_exporting = on;
    emit exportingChanged();
}

void App::prepareExport(const QString &kind, const QString &format, const QString &master, const QString &file)
{
    m_prepared = {kind, format, std::make_shared<const Passphrase>(master), std::make_shared<const Passphrase>(file)};
}

void App::exportPrepared(const QString &path)
{
    const auto p = std::exchange(m_prepared, {});
    if (p.master)
        startExport(p.kind, p.format, path, p.master, p.file);
}

void App::exportTo(const QString &kind, const QString &format, const QString &path, const Passphrase &master, const Passphrase &file)
{
    startExport(kind, format, path, std::make_shared<const Passphrase>(master), std::make_shared<const Passphrase>(file));
}

void App::startExport(const QString &kind, const QString &format, const QString &path, std::shared_ptr<const Passphrase> master, std::shared_ptr<const Passphrase> file)
{
    Session *s = session(kind);
    if (m_exporting || !s->unlocked())
        return;
    // Exportar por cima do próprio cofre o destruiria
    for (const Session *v : {m_passwords, m_auth}) {
        if (SafeFile::sameFile(v->path(), path)) {
            emit failed(tr("Escolha outro arquivo"), tr("Este é o arquivo de um dos seus cofres."));
            return;
        }
    }
    setExporting(true);
    const bool started = s->checkPassword(master, [=, this](bool ok) {
        if (!ok || !s->unlocked()) {
            setExporting(false);
            if (!ok) emit exportRefused(tr("Senha do cofre incorreta."));
            return;
        }
        QThreadPool::globalInstance()->start([self = QPointer(this), vault = s->snapshot(), format, path, file]() mutable {
            QStringList warnings;
            QString error;
            try {
                QByteArray data = Transfer::write(format, vault->records(), *file, &warnings);
                const auto cleanup = qScopeGuard([&] { wipe(data); });
                // Um atalho com esse nome é trocado pelo arquivo; nunca se escreve no destino dele
                SafeFile::write(path, data, SafeFile::Expected::any(), SafeFile::Links::Replace);
                wipe(data);
                if (!SafeFile::isPrivate(path))
                    warnings += tr("O disco escolhido não aceita restringir o acesso: outras pessoas que usem este disco podem abrir o arquivo.");
            } catch (const PError &e) {
                error = e.message();
            } catch (const std::bad_alloc &) {
                error = u"Não há memória livre suficiente para esta operação."_s;
            }
            vault.reset();
            QMetaObject::invokeMethod(qApp, [self, path, warnings, error] {
                if (!self)
                    return;
                self->setExporting(false);
                if (error.isEmpty()) emit self->exported(tr("Exportado para %1").arg(QFileInfo(path).fileName()), warnings);
                else emit self->failed(tr("Não foi possível exportar"), error);
            }, Qt::QueuedConnection);
        });
    });
    if (!started) // a conferência nem começou (ex.: arquivo-chave ausente); a mensagem já apareceu
        setExporting(false);
}

void App::googleQr(const QString &master)
{
    if (m_exporting || !m_auth->unlocked())
        return;
    setExporting(true);
    const bool started = m_auth->checkPassword(std::make_shared<const Passphrase>(master), [this](bool ok) {
        if (!ok || !m_auth->unlocked()) {
            setExporting(false);
            if (!ok) emit exportRefused(tr("Senha do cofre incorreta."));
            return;
        }
        QThreadPool::globalInstance()->start([self = QPointer(this), vault = m_auth->snapshot()]() mutable {
            QList<OtpAccount> accounts;
            int skipped = 0;
            for (const Record &r : vault->records()) {
                if (!r.otp) continue;
                if (GoogleMigration::canExport(*r.otp)) accounts += *r.otp;
                else ++skipped;
            }
            vault.reset();
            QStringList uris = GoogleMigration::toUris(accounts);
            QMetaObject::invokeMethod(qApp, [self, uris, skipped] {
                if (!self)
                    return;
                self->setExporting(false);
                self->clearQr();
                if (!self->m_auth->unlocked()) // bloqueou enquanto isso
                    return;
                QStringList images;
                for (const QString &uri : uris)
                    images += self->m_qr->add(uri);
                emit self->googleQrReady(images, skipped);
            }, Qt::QueuedConnection);
        });
    });
    if (!started)
        setExporting(false);
}
