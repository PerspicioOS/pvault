// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "core/crypto/crypto.h"
#include "core/error.h"
#include "core/vaultfile.h"

#include <QFile>
#include <QDir>
#include <QProcess>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>

using namespace Qt::StringLiterals;
// Antes de qualquer Q(Core|Gui)Application, inclusive em execução direta.
// Cada binário cria seu próprio perfil. Não confia em HOME, XDG ou TMPDIR herdados.
class TestProfile
{
    QTemporaryDir root{QStringLiteral("/tmp/pvault-test-XXXXXX")};
public:
    TestProfile()
    {
        if (!root.isValid())
            qFatal("Não foi possível criar o perfil de teste");
        for (const char *name : {"HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR",
                                 "XDG_CACHE_HOME", "XDG_STATE_HOME", "TMPDIR"}) {
            const auto path = root.filePath(QString::fromLatin1(name));
            if (!QDir().mkdir(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner)
                || !qputenv(name, QFile::encodeName(path)))
                qFatal("Falha ao isolar o perfil de teste");
        }
    }
};
inline TestProfile isolatedTestProfile;

inline const QString kPassword = u"teste-çã 123"_s;

inline QByteArray data(const QString &name)
{
    QFile f(QStringLiteral(TEST_DATA "/") + name);
    if (!f.open(QIODevice::ReadOnly))
        qFatal("arquivo de teste ausente: %s", qPrintable(name));
    return f.readAll();
}

// Derivação rápida: os testes conferem o formato, não a resistência da senha
inline Kdbx::Kdf fastKdf()
{
    static const Kdbx::Kdf base = Kdbx::Kdf::standard();
    Kdbx::Kdf k = base;
    k.iterations = 1;
    k.memoryBytes = 1 << 20;
    k.renewSalt();
    return k;
}

template<typename F> int errorCode(F &&f)
{
    try {
        f();
    } catch (const PError &e) {
        return e.code();
    }
    return -1;
}

