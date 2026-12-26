// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
// Bloqueio, área de transferência, independência dos cofres e a janela real (sem tela).
#include "app/application.h"
#include "app/glyphprovider.h"
#include "app/models.h"
#include "app/qrprovider.h"
#include "app/settings.h"
#include "common.h"
#include "core/otp/qrcode.h"

#include <QClipboard>
#include <QDBusMessage>
#include <QDirIterator>
#include <QFileInfo>
#include <QGuiApplication>
#include <QMimeData>
#include <QQmlApplicationEngine>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QSignalSpy>
#include <fcntl.h>
#include <unistd.h>

static QStringList g_messages; // tudo o que o programa escreveria no log
static QtMessageHandler g_previous = nullptr;
static void capture(QtMsgType type, const QMessageLogContext &context, const QString &text)
{
    g_messages += text;
    if (g_previous) g_previous(type, context, text);
}

// Um systemd-logind de mentira, num barramento só do teste
class FakeLogin : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.freedesktop.login1.Manager")
public:
    int pipeRead = -1;
    bool released() const // a outra ponta foi fechada: o PVault soltou o inibidor
    {
        char c;
        return pipeRead >= 0 && ::read(pipeRead, &c, 1) == 0;
    }
public slots:
    QDBusUnixFileDescriptor Inhibit(const QString &what, const QString &, const QString &, const QString &mode)
    {
        if (what != u"sleep"_s || mode != u"delay"_s) qFatal("inibidor inesperado");
        int fd[2];
        if (::pipe2(fd, O_CLOEXEC | O_NONBLOCK) != 0) qFatal("pipe");
        pipeRead = fd[0];
        QDBusUnixFileDescriptor out(fd[1]);
        ::close(fd[1]);
        return out;
    }
signals:
    void PrepareForSleep(bool start);
};

class TestApp : public QObject
{
    Q_OBJECT
    QTemporaryDir m_dir;
    std::unique_ptr<Settings> m_settings;
    QrProvider m_qr;
    int m_n = 0;

    std::unique_ptr<App> app()
    {
        m_settings.reset();
        QFile::remove(m_dir.filePath(u"config/Perspicio/PVault.conf"_s));
        m_settings = std::make_unique<Settings>(nullptr);
        const QString dir = m_dir.filePath(u"d%1"_s.arg(++m_n));
        QDir().mkpath(dir);
        return std::make_unique<App>(dir, &m_qr, nullptr);
    }
    static void open(Session *s, const QString &password)
    {
        if (s->state() == u"none"_s) s->create(password, true); else s->unlock(password);
        QTRY_VERIFY_WITH_TIMEOUT(!s->busy(), 30000);
    }
    QByteArray everythingOnDisk() const
    {
        QByteArray all;
        QDirIterator it(m_dir.path(), QDir::Files | QDir::Hidden, QDirIterator::Subdirectories);
        while (it.hasNext()) all += VaultFile::readAll(it.next(), 1 << 28);
        return all;
    }

private slots:
    void initTestCase()
    {
        initCrypto();
        QStandardPaths::setTestModeEnabled(false);
        qputenv("XDG_CONFIG_HOME", m_dir.filePath(u"config"_s).toUtf8());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, m_dir.filePath(u"config"_s));
        g_previous = qInstallMessageHandler(capture);
    }

    // ---------- bloqueio ----------
    void idleLock()
    {
        AutoLock lock(QDBusConnection(u"nenhum"_s), QDBusConnection(u"nenhum"_s));
        qint64 now = 1000;
        lock.clock = [&] { return now; };
        QSignalSpy spy(&lock, &AutoLock::lockRequested);
        lock.setIdleSeconds(1);
        QTest::qWait(1200);
        QCOMPARE(spy.count(), 0); // nada aberto, nada a fazer
        lock.setActive(true);
        QTest::qWait(1200);
        QCOMPARE(spy.count(), 0); // o relógio não andou
        now += 5;
        QTRY_COMPARE_WITH_TIMEOUT(spy.count(), 1, 3000);
        // Voltou de uma suspensão longa: o primeiro toque bloqueia em vez de renovar o prazo
        lock.setIdleSeconds(300);
        lock.activity();
        now += 3600;
        QWindow w;
        QTest::mouseMove(&w, {5, 5});
        QKeyEvent key(QEvent::KeyPress, Qt::Key_A, Qt::NoModifier);
        QCoreApplication::sendEvent(&w, &key);
        QVERIFY(spy.count() >= 2);
        const auto before = spy.count();
        QCoreApplication::sendEvent(&w, &key);
        QCOMPARE(spy.count(), before);
        lock.setIdleSeconds(0); // "nunca"
        now += 100000;
        QTest::qWait(1200);
        QCOMPARE(spy.count(), before);
    }
    void suspendAndScreenLock()
    {
        if (QStandardPaths::findExecutable(u"dbus-daemon"_s).isEmpty()) QSKIP("dbus-daemon não instalado");
        QProcess daemon;
        daemon.start(u"dbus-daemon"_s, {u"--session"_s, u"--nofork"_s, u"--print-address"_s});
        QVERIFY(daemon.waitForReadyRead(5000));
        const QString address = QString::fromUtf8(daemon.readLine()).trimmed();
        auto server = QDBusConnection::connectToBus(address, u"servidor"_s), client = QDBusConnection::connectToBus(address, u"cliente"_s);
        FakeLogin login;
        QVERIFY(server.registerService(u"org.freedesktop.login1"_s));
        QVERIFY(server.registerService(u"org.freedesktop.ScreenSaver"_s));
        QVERIFY(server.registerObject(u"/org/freedesktop/login1"_s, &login, QDBusConnection::ExportAllSlots | QDBusConnection::ExportAllSignals));
        {
            AutoLock lock(client, client);
            QSignalSpy spy(&lock, &AutoLock::lockRequested);
            QTest::qWait(100);
            QVERIFY(!lock.holdsInhibitor()); // com tudo bloqueado, a suspensão não espera
            lock.setActive(true);
            QTRY_VERIFY(lock.holdsInhibitor());
            QVERIFY(!login.released());
            emit login.PrepareForSleep(true);
            QTRY_COMPARE(spy.count(), 1);
            QTRY_VERIFY(login.released()); // solta só depois de bloquear
            emit login.PrepareForSleep(false);
            QTRY_VERIFY(lock.holdsInhibitor());

            const auto screen = [&](bool on) {
                auto m = QDBusMessage::createSignal(u"/ScreenSaver"_s, u"org.freedesktop.ScreenSaver"_s, u"ActiveChanged"_s);
                m << on;
                server.send(m);
            };
            screen(false);
            screen(true);
            QTRY_COMPARE(spy.count(), 2);
            server.send(QDBusMessage::createSignal(u"/org/freedesktop/login1/session/_32"_s, u"org.freedesktop.login1.Session"_s, u"Lock"_s));
            QTRY_COMPARE(spy.count(), 3);
            lock.setOnScreenLock(false);
            lock.setOnSuspend(false);
            QVERIFY(!lock.holdsInhibitor());
            screen(true);
            emit login.PrepareForSleep(true);
            QTest::qWait(300);
            QCOMPARE(spy.count(), 3);
        }
        QDBusConnection::disconnectFromBus(u"servidor"_s);
        QDBusConnection::disconnectFromBus(u"cliente"_s);
        daemon.kill();
        daemon.waitForFinished();
    }

    // ---------- área de transferência ----------
    void clipboardExpires()
    {
        QClipboard *c = QGuiApplication::clipboard();
        Clipboard clip;
        clip.copySecret(u"s3nh@ ção"_s, 1);
        QCOMPARE(c->text(), u"s3nh@ ção"_s);
        QCOMPARE(c->mimeData()->data(u"x-kde-passwordManagerHint"_s), QByteArray("secret"));
        QTRY_VERIFY_WITH_TIMEOUT(c->text().isEmpty(), 3000);
        QVERIFY(!clip.holdsSecret());
        clip.copySecret(u"outra"_s, 60);
        c->setText(u"da pessoa"_s);
        clip.clear();
        QCOMPARE(c->text(), u"da pessoa"_s); // não apaga o que não é nosso
        clip.copySecret(u"na saída"_s, 60);
        clip.clear();
        QVERIFY(c->text().isEmpty());
    }

    // ---------- cofres ----------
    void vaultsAreIndependent()
    {
        auto a = app();
        QCOMPARE(a->passwords()->state(), u"none"_s);
        open(a->passwords(), u"senha A"_s);
        open(a->auth(), u"senha B"_s);
        QVERIFY(a->passwords()->unlocked() && a->auth()->unlocked());
        QVERIFY(a->passwords()->path() != a->auth()->path());
        a->passwords()->lock();
        QVERIFY(!a->passwords()->unlocked() && a->auth()->unlocked());
        QVERIFY(!a->passwords()->vault() && a->passwords()->entries().isEmpty());
        a->lockAll();
        QVERIFY(!a->auth()->unlocked());
        open(a->auth(), u"senha A"_s);
        QVERIFY(!a->auth()->unlocked() && !a->auth()->error().isEmpty()); // a senha de um não abre o outro
        open(a->passwords(), u"senha A"_s);
        QVERIFY(a->passwords()->unlocked());
        QTest::qWait(100);
        QVERIFY(!a->auth()->unlocked() && !a->auth()->busy()); // separado por padrão
        QSignalSpy failed(a.get(), &App::failed);
        QVERIFY(!a->auth()->useFile(a->passwords()->path()));  // nunca o mesmo arquivo
        QCOMPARE(failed.count(), 1);
    }
    void unlockTogetherIsOptional()
    {
        auto a = app();
        open(a->passwords(), u"igual"_s);
        open(a->auth(), u"igual"_s);
        a->lockAll();
        m_settings->setUnlockTogether(true);
        open(a->passwords(), u"igual"_s);
        QTRY_VERIFY_WITH_TIMEOUT(a->auth()->unlocked(), 30000);
    }
    void lockDuringUnlock() // suspender enquanto a chave é derivada
    {
        auto a = app();
        open(a->passwords(), u"x"_s);
        a->lockAll();
        a->passwords()->unlock(u"x"_s);
        a->lockAll();
        QTRY_VERIFY_WITH_TIMEOUT(!a->passwords()->busy(), 30000);
        QVERIFY(!a->passwords()->unlocked());
    }
    void importSplitsAndExportAsksPassword()
    {
        auto a = app();
        open(a->passwords(), u"A"_s);
        Importer *i = a->importer();
        i->loadFiles({QStringLiteral(TEST_DATA "/bitwarden.json")});
        QTRY_COMPARE(i->stage(), u"ready"_s);
        QVERIFY(i->logins() == 3 && i->notes() == 2 && i->loginsWithOtp() == 2 && i->openFile());
        i->commit(true); // o cofre de autenticação não está aberto: nada entra pela metade
        QCOMPARE(a->passwords()->entries().size(), 0);
        open(a->auth(), u"B"_s);
        i->loadFiles({QStringLiteral(TEST_DATA "/bitwarden.json")});
        QTRY_COMPARE(i->stage(), u"ready"_s);
        i->commit(true);
        QTRY_COMPARE(a->passwords()->entries().size(), 5);
        QCOMPARE(a->auth()->entries().size(), 2);
        for (const auto &e : a->passwords()->entries()) QVERIFY(!e.hasOtp);

        i->loadFiles({QStringLiteral(TEST_DATA "/aegis-cifrado.json")});
        QTRY_COMPARE(i->stage(), u"password"_s);
        i->decrypt(u"errada"_s);
        QTRY_VERIFY(!i->busy());
        QVERIFY(!i->error().isEmpty() && i->stage() == u"password"_s);
        i->decrypt(kPassword);
        QTRY_COMPARE(i->stage(), u"ready"_s);
        i->commit(false);
        QTRY_COMPARE(a->auth()->entries().size(), 5); // o Steam já existia igual; o GitHub do Aegis tem uma nota própria e entra

        const QString out = m_dir.filePath(u"saida.csv"_s);
        QSignalSpy refused(a.get(), &App::exportRefused), done(a.get(), &App::exported);
        a->exportTo(u"passwords"_s, u"chrome"_s, out, u"errada"_s, {});
        QTRY_COMPARE_WITH_TIMEOUT(refused.count(), 1, 30000);
        QVERIFY(!QFileInfo::exists(out));
        a->exportTo(u"passwords"_s, u"chrome"_s, out, u"A"_s, {});
        QTRY_COMPARE_WITH_TIMEOUT(done.count(), 1, 30000);
        QCOMPARE(int(QFileInfo(out).permissions() & 0x0077), 0);
        QFile::remove(out);
        a->exportTo(u"passwords"_s, u"kdbx"_s, a->auth()->path(), u"A"_s, u"x"_s); // nunca por cima de um cofre
        QTest::qWait(50);
        QVERIFY(!a->exporting());
        QSignalSpy qr(a.get(), &App::googleQrReady);
        a->googleQr(u"B"_s);
        QTRY_COMPARE_WITH_TIMEOUT(qr.count(), 1, 30000);
        const QStringList images = qr.first().first().toStringList();
        QCOMPARE(images.size(), 1);
        QVERIFY(!images.first().contains(u"otpauth"_s));
        QSize size;
        const QStringList texts = QrCode::read(m_qr.requestImage(images.first().section(u'/', -1), &size, {}));
        QVERIFY(texts.size() == 1 && GoogleMigration::isMigrationUri(texts.first()));
        a->lockAll();
        QVERIFY(QrCode::read(m_qr.requestImage(images.first().section(u'/', -1), &size, {})).isEmpty());
    }
    void hotpCounterIsSaved()
    {
        auto a = app();
        open(a->auth(), u"B"_s);
        QVERIFY(a->auth()->saveOtp({{u"issuer"_s, u"Banco"_s}, {u"secret"_s, u"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"_s}, {u"type"_s, 1}, {u"digits"_s, 6}, {u"period"_s, 30}, {u"counter"_s, u"0"_s}}));
        QTRY_COMPARE(a->auth()->entries().size(), 1);
        OtpModel m;
        m.setSession(a->auth());
        const QString uid = a->auth()->entries().first().uid;
        QVERIFY(m.code(uid).isEmpty());
        m.nextCounter(uid);
        QTRY_COMPARE(m.code(uid), u"755224"_s); // RFC 4226
        m.nextCounter(uid);
        QTRY_COMPARE(m.code(uid), u"287082"_s);
        a->lockAll();
        QCOMPARE(m.count(), 0);
        open(a->auth(), u"B"_s);
        QCOMPARE(a->auth()->vault()->otp(uid)->counter, quint64(2));
        QSignalSpy failed(a.get(), &App::failed);
        QVERIFY(!a->auth()->saveOtp({{u"issuer"_s, u"X"_s}, {u"secret"_s, u"não é"_s}}));
        QCOMPARE(failed.count(), 1);
    }
    void search()
    {
        auto a = app();
        open(a->passwords(), u"A"_s);
        a->passwords()->save({{u"title"_s, u"Ação Social"_s}, {u"username"_s, u"ana"_s}, {u"password"_s, u"segredo"_s}, {u"favorite"_s, true}});
        a->passwords()->save({{u"title"_s, u"Banco"_s}, {u"username"_s, u"bia"_s}, {u"note"_s, false}});
        EntryModel m;
        m.setSession(a->passwords());
        QTRY_COMPARE(m.count(), 2);
        m.setSearch(u"acao ANA"_s);
        QCOMPARE(m.count(), 1);
        m.setSearch(u"segredo"_s); // a senha não é pesquisável nem aparece no modelo
        QCOMPARE(m.count(), 0);
        m.setSearch({});
        m.setSection(u"favorites"_s);
        QCOMPARE(m.count(), 1);
    }
    void onlyWebAddressesOpen()
    {
        auto a = app();
        for (const QString &u : {u"file:///etc/passwd"_s, u"javascript://x"_s, u"smb://x/y"_s, u"pvault"_s + u"://x"_s, QString()})
            QVERIFY(!a->openUrl(u));
    }

    // ---------- a janela ----------
    void window()
    {
        auto a = app();
        const QString master = u"MestraUnica77"_s, secret = u"SegredoUnico88"_s, title = u"TituloUnico99"_s;
        QQuickStyle::setStyle(u"Basic"_s);
        QQmlApplicationEngine qml;
        auto *qr = new QrProvider;
        qml.addImageProvider(u"glyph"_s, new GlyphProvider);
        qml.addImageProvider(u"qr"_s, qr);
        a->setEngine(&qml);
        g_messages.clear();
        qml.loadFromModule("PVault", "Main");
        if (qml.rootObjects().isEmpty()) {
            if (g_messages.join(u' ').contains(u"Perspicio.UI"_s) && g_messages.join(u' ').contains(u"not installed"_s)) QSKIP("Perspicio.UI não instalada");
            QFAIL("a janela não abriu");
        }
        auto *w = qobject_cast<QQuickWindow *>(qml.rootObjects().constFirst());
        QVERIFY(QTest::qWaitForWindowExposed(w));
        const auto item = [&](const char *name) -> QQuickItem * {
            const auto all = w->findChildren<QQuickItem *>(QLatin1StringView(name));
            for (QQuickItem *i : all) if (i->isVisible()) return i;
            // Conteúdo dos diálogos fica na camada por cima da janela
            const auto walk = [&](const auto &self, QQuickItem *p) -> QQuickItem * {
                if (p->objectName() == QLatin1StringView(name) && p->isVisible()) return p;
                for (QQuickItem *c : p->childItems()) if (auto *f = self(self, c)) return f;
                return nullptr;
            };
            return walk(walk, w->contentItem());
        };
        const auto type = [&](const char *name, const QString &text) {
            QTRY_VERIFY2(item(name), name);
            item(name)->forceActiveFocus();
            for (const QChar c : text) QTest::keyClick(w, c.toLatin1());
        };
        const auto click = [&](const char *name) {
            QTRY_VERIFY2(item(name), name);
            QTest::qWait(150); // o leiaute de um item que acabou de aparecer assenta no quadro seguinte
            QTRY_VERIFY2(item(name), name);
            QQuickItem *i = item(name);
            QTest::mouseClick(w, Qt::LeftButton, {}, i->mapToScene(QPointF(i->width() / 2, i->height() / 2)).toPoint());
        };
        type("vaultPassword", master);
        type("vaultPasswordRepeat", master);
        click("vaultSubmit");
        QTRY_VERIFY_WITH_TIMEOUT(a->passwords()->unlocked(), 30000);
        click("addButton");
        type("entryTitle", title);
        type("entryUser", u"ana"_s);
        type("entryPassword", secret);
        QTest::qWait(300); // a janelinha termina de abrir
        click("entrySave");
        QTRY_COMPARE(a->passwords()->entries().size(), 1);
        QCOMPARE(a->passwords()->password(a->passwords()->entries().first().uid), secret);
        QTRY_VERIFY(!item("entrySave"));
        QTRY_VERIFY(item("copyPassword")); // o item novo já aparece aberto
        click("copyPassword");
        QTRY_COMPARE(QGuiApplication::clipboard()->text(), secret);
        // Bloquear com um diálogo aberto fecha tudo e limpa a área de transferência
        click("addButton");
        type("entryTitle", u"rascunho"_s);
        a->lockAll();
        QTRY_VERIFY(!item("entrySave") && !item("entryList"));
        QTRY_VERIFY(item("vaultPassword"));
        QCOMPARE(item("vaultPassword")->property("text").toString(), QString());
        QVERIFY(QGuiApplication::clipboard()->text().isEmpty());
        // Senha errada pela janela
        type("vaultPassword", u"errada"_s);
        click("vaultSubmit");
        QTRY_COMPARE_WITH_TIMEOUT(a->passwords()->error(), u"Senha incorreta."_s, 30000);

        for (const QString &s : {master, secret, title}) {
            for (const QString &m : std::as_const(g_messages)) QVERIFY2(!m.contains(s), "segredo no log");
            const QByteArray disk = everythingOnDisk();
            QVERIFY2(!disk.contains(s.toUtf8()), "segredo em arquivo aberto");
            QVERIFY2(!disk.contains(QByteArray(reinterpret_cast<const char *>(s.utf16()), s.size() * 2)), "segredo em arquivo aberto");
        }
        for (const QString &m : std::as_const(g_messages))
            QVERIFY2(!m.contains(u"TypeError"_s) && !m.contains(u"ReferenceError"_s) && !m.contains(u"Binding loop"_s), qPrintable(m));
    }
};
QTEST_MAIN(TestApp)
#include "tst_app.moc"
