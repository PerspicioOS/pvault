// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include <QObject>
#include <QQmlEngine>
#include <QSettings>

// Preferências, em ~/.config/Perspicio/PVault.conf ($XDG_CONFIG_HOME respeitado).
// Só preferências e caminhos: nada aqui é segredo.
class Settings : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON

    Q_PROPERTY(QString theme READ theme WRITE setTheme NOTIFY changed)             // system, light, dark
    Q_PROPERTY(int opacity READ opacity WRITE setOpacity NOTIFY changed)          // 74..100 (%)
    Q_PROPERTY(bool blur READ blur WRITE setBlur NOTIFY changed)
    Q_PROPERTY(int lockMinutes READ lockMinutes WRITE setLockMinutes NOTIFY changed) // 0: nunca
    Q_PROPERTY(bool lockOnSuspend READ lockOnSuspend WRITE setLockOnSuspend NOTIFY changed)
    Q_PROPERTY(bool lockOnScreenLock READ lockOnScreenLock WRITE setLockOnScreenLock NOTIFY changed)
    Q_PROPERTY(bool lockOnMinimize READ lockOnMinimize WRITE setLockOnMinimize NOTIFY changed)
    Q_PROPERTY(int clipboardSeconds READ clipboardSeconds WRITE setClipboardSeconds NOTIFY changed)
    Q_PROPERTY(bool unlockTogether READ unlockTogether WRITE setUnlockTogether NOTIFY changed)

public:
    // Sem argumento padrão de propósito: assim o QML usa create() e a mesma instância do C++
    explicit Settings(QObject *parent);
    ~Settings() override;
    static Settings *instance();
    static Settings *create(QQmlEngine *, QJSEngine *);

    QString theme() const;
    void setTheme(const QString &v) { set("window/theme", v); }
    int opacity() const { return qBound(74, m_s.value("window/opacity", 74).toInt(), 100); }
    void setOpacity(int v) { set("window/opacity", qBound(74, v, 100)); }
    bool blur() const { return m_s.value("window/blur", true).toBool(); }
    void setBlur(bool v) { set("window/blur", v); }
    int lockMinutes() const { return qBound(0, m_s.value("security/lockMinutes", 5).toInt(), 24 * 60); }
    void setLockMinutes(int v) { set("security/lockMinutes", v); }
    bool lockOnSuspend() const { return m_s.value("security/lockOnSuspend", true).toBool(); }
    void setLockOnSuspend(bool v) { set("security/lockOnSuspend", v); }
    bool lockOnScreenLock() const { return m_s.value("security/lockOnScreenLock", true).toBool(); }
    void setLockOnScreenLock(bool v) { set("security/lockOnScreenLock", v); }
    bool lockOnMinimize() const { return m_s.value("security/lockOnMinimize", false).toBool(); }
    void setLockOnMinimize(bool v) { set("security/lockOnMinimize", v); }
    int clipboardSeconds() const { return qBound(5, m_s.value("security/clipboardSeconds", 20).toInt(), 300); }
    void setClipboardSeconds(int v) { set("security/clipboardSeconds", v); }
    bool unlockTogether() const { return m_s.value("security/unlockTogether", false).toBool(); }
    void setUnlockTogether(bool v) { set("security/unlockTogether", v); }

    void sync() { m_s.sync(); }
    QString text(const QString &key) const { return m_s.value(key).toString(); }
    void setText(const QString &key, const QString &value) { m_s.setValue(key, value); }

signals:
    void changed();

private:
    void set(const char *key, const QVariant &value);
    QSettings m_s;
};
