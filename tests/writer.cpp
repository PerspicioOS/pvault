// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
// Outro processo gravando no mesmo cofre (usado por tst_security):
//   writer <cofre> <backups> <nome> <quantas>   grava como o PVault; repete quando há conflito
//   writer --foreign <cofre> <quantas>          troca o arquivo sem usar a trava, como outro programa
#include "common.h"

#include <cstdio>
#include <unistd.h>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const QStringList a = app.arguments();
    initCrypto();
    if (a.value(1) == u"--foreign"_s) {
        for (int i = 0; i < a.value(3).toInt(); ++i) {
            QByteArray bytes = VaultFile::readAll(a.at(2), 1 << 26);
            const QString other = a.at(2) + u".outro"_s;
            QFile f(other);
            if (!f.open(QIODevice::WriteOnly)) return 1;
            f.write(bytes);
            f.close();
            if (::rename(QFile::encodeName(other).constData(), QFile::encodeName(a.at(2)).constData()) != 0) return 1;
            ::usleep(1500);
        }
        return 0;
    }
    int done = 0;
    for (int i = 0; i < a.value(4).toInt(); ++i) {
        for (int attempt = 0; attempt < 5000; ++attempt) {
            try {
                VaultFile::open(a.at(1), a.at(2), kPassword, {})->apply([&](Vault &v) {
                    Record r;
                    r.title = a.at(3) + u'-' + QString::number(i);
                    v.add(r);
                });
                std::printf("%s-%d\n", qPrintable(a.at(3)), i); // só depois de gravado
                std::fflush(stdout);
                ++done;
                break;
            } catch (const PError &e) {
                if (e.code() != PError::Conflict && e.code() != PError::Io)
                    return 2; // um cofre que não abre nunca pode aparecer
                ::usleep(300);
            }
        }
    }
    return done == a.value(4).toInt() ? 0 : 3;
}
