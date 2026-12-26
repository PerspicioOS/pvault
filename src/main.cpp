// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include <QCommandLineParser>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QGuiApplication>
#include <QIcon>
#include <QLibraryInfo>
#include <QLocale>
#include <QQmlApplicationEngine>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QStandardPaths>
#include <QTextStream>
#include <QThread>
#include <QTranslator>

#include <sys/stat.h>
#include <unistd.h>

#include "app/application.h"
#include "app/glyphprovider.h"
#include "app/hardening.h"
#include "app/qrprovider.h"
#include "app/settings.h"
#include "app/singleinstance.h"
#include "core/crypto/secret.h"

using namespace Qt::StringLiterals;

int main(int argc, char *argv[])
{
    // Antes de qualquer segredo: sem despejo de memória em falhas e sem leitura por outros
    // processos do mesmo usuário
    const bool hardened = Hardening::apply();
    ::umask(0077);
    initCrypto();

    QString path;
    {
        // Linha de comando sem interface: --help e --version funcionam sem tela
        QCoreApplication core(argc, argv);
        core.setApplicationName(u"PVault"_s);
        core.setApplicationVersion(QStringLiteral(PVAULT_VERSION));
        QCommandLineParser parser;
        parser.setApplicationDescription(u"PVault - senhas, códigos de verificação e notas seguras do Perspicio OS"_s);
        const QCommandLineOption help = parser.addHelpOption();
        const QCommandLineOption version = parser.addVersionOption();
        parser.addPositionalArgument(u"arquivo"_s, u"Cofre KeePass (.kdbx) para usar ou arquivo para importar."_s, u"[arquivo]"_s);
        if (!parser.parse(core.arguments())) {
            QTextStream(stderr) << parser.errorText() << "\nUse pvault --help para ver as opções.\n";
            return 2;
        }
        if (parser.isSet(help))
            parser.showHelp(0);
        if (parser.isSet(version))
            parser.showVersion();
        if (::geteuid() == 0) {
            QTextStream(stderr) << "O PVault não deve ser aberto como administrador (root).\n";
            return 1;
        }
        if (!parser.positionalArguments().isEmpty()) {
            path = QFileInfo(parser.positionalArguments().first()).absoluteFilePath();
            if (!QFileInfo(path).isFile()) {
                QTextStream(stderr) << "pvault: «" << path << "» não existe.\n";
                return 1;
            }
        }
        if (SingleInstance::sendToRunning(path))
            return 0;
    }

    QGuiApplication app(argc, argv);
    app.setApplicationName(u"PVault"_s);
    app.setOrganizationName(u"Perspicio"_s);
    app.setApplicationDisplayName(u"PVault"_s);
    app.setApplicationVersion(QStringLiteral(PVAULT_VERSION));
    QGuiApplication::setDesktopFileName(u"pvault"_s);
    app.setWindowIcon(QIcon::fromTheme(u"pvault"_s, QIcon(u":/pvault/icons/pvault.svg"_s)));
    // Textos do próprio Qt (menus de contexto) no idioma do sistema
    QTranslator qtTranslator;
    if (qtTranslator.load(QLocale(), u"qtbase"_s, u"_"_s, QLibraryInfo::path(QLibraryInfo::TranslationsPath)))
        app.installTranslator(&qtTranslator);
    QQuickStyle::setStyle(u"Basic"_s);

    Settings settings(nullptr);
    auto *qr = new QrProvider; // o motor QML passa a ser o dono
    const QString data = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) + u"/pvault"_s;
    QDir().mkpath(data);
    App vault(data, qr, nullptr);
    vault.setHardened(hardened && Hardening::active()); // de novo: o Qt já carregou os plugins
    QQmlApplicationEngine qml; // depois do App: some antes dele ao sair
    qml.addImageProvider(u"glyph"_s, new GlyphProvider);
    qml.addImageProvider(u"qr"_s, qr);
    vault.setEngine(&qml);

    SingleInstance instance;
    if (!instance.listen()) {
        // Dois abertos quase juntos: o outro venceu e pode ainda estar começando a atender
        for (int i = 0; i < 10; ++i) {
            if (SingleInstance::sendToRunning(path))
                return 0;
            QThread::msleep(150);
        }
    }
    QObject::connect(&instance, &SingleInstance::requested, &app, [&](const QString &file) {
        vault.raise();
        if (!file.isEmpty())
            emit vault.openRequested(file);
    });

    qml.loadFromModule("PVault", "Main");
    if (qml.rootObjects().isEmpty())
        return 1;
    auto *window = qobject_cast<QQuickWindow *>(qml.rootObjects().constFirst());
    vault.setMainWindow(window);
    QObject::connect(window, &QQuickWindow::frameSwapped, &app, [&] {
        if (qEnvironmentVariableIsSet("PVAULT_BENCH"))
            QTextStream(stdout) << "PROBE " << QDateTime::currentMSecsSinceEpoch() << Qt::endl;
        if (!path.isEmpty())
            emit vault.openRequested(path);
    }, Qt::ConnectionType(Qt::QueuedConnection | Qt::SingleShotConnection));

    const int code = app.exec();
    if (!vault.finish()) { // zera as chaves e limpa a área de transferência
        // Uma derivação muito pesada não pode ser interrompida: sai sem esperar por ela. As trocas de
        // arquivo são atômicas, e o núcleo devolve a memória
        settings.sync();
        ::_exit(code);
    }
    return code;
}
