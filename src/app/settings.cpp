// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "settings.h"
#include <QFileInfo>
#include "core/safefile.h"

namespace {
Settings *g_instance = nullptr;
}

Settings::Settings(QObject *parent)
    : QObject(parent)
    , m_s(QStringLiteral("Perspicio"), QStringLiteral("PVault"))
{
    g_instance = this;
    if (QFileInfo::exists(m_s.fileName()) && !SafeFile::makePrivate(m_s.fileName()))
        qWarning("Não foi possível restringir as permissões das preferências.");
}

Settings::~Settings() { g_instance = nullptr; }
Settings *Settings::instance() { return g_instance; }

Settings *Settings::create(QQmlEngine *, QJSEngine *)
{
    QJSEngine::setObjectOwnership(g_instance, QJSEngine::CppOwnership);
    return g_instance;
}

QString Settings::theme() const
{
    const QString v = m_s.value("window/theme").toString();
    return v == QLatin1String("light") || v == QLatin1String("dark") ? v : QStringLiteral("system");
}

void Settings::set(const char *key, const QVariant &value)
{
    if (m_s.value(key) == value)
        return;
    m_s.setValue(key, value);
    emit changed();
}
