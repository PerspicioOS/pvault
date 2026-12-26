// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import PVault
import Perspicio.UI

// Configurações, no mesmo padrão da PStore e do PMedia. Tudo é salvo na hora.
GlassWindow {
    id: settings
    property string page: "security"
    readonly property var titles: ({ security: qsTr("Segurança"), vaults: qsTr("Cofres e backups"), appearance: qsTr("Aparência") })
    signal passwordRequested(Session session)
    signal backupsRequested(Session session)
    signal openRequested(Session session)

    width: 820
    height: 580
    minimumWidth: 660
    minimumHeight: 440
    title: qsTr("Configurações do PVault")
    frameColor: Qt.rgba(Theme.windowBg.r, Theme.windowBg.g, Theme.windowBg.b,
                        Theme.blur && Settings.blur ? Settings.opacity / 100 : Math.max(0.95, Settings.opacity / 100))

    Shortcut { sequence: "Escape"; onActivated: settings.close() }

    component Heading: Text {
        Layout.fillWidth: true
        Layout.topMargin: 14
        Layout.bottomMargin: 2
        color: Theme.subtext
        font.pixelSize: Theme.fontCaption
        font.weight: Font.DemiBold
        Accessible.role: Accessible.Heading
    }
    component Line: Separator { Layout.fillWidth: true }

    RowLayout {
        anchors.fill: parent
        spacing: 0
        Sidebar {
            title: qsTr("Configurações")
            cornerRadius: settings.innerCornerRadius
            Layout.preferredWidth: Theme.sidebarWidth
            Layout.fillHeight: true
            component PageItem: SidebarItem {
                id: item
                property string key
                property string glyph
                text: settings.titles[key]
                iconSource: "image://glyph/" + glyph + "/" + Theme.text.toString().slice(-6)
                current: settings.page === item.key
                onClicked: settings.page = item.key
            }
            PageItem { key: "security"; glyph: "shield" }
            PageItem { key: "vaults"; glyph: "key" }
            PageItem { key: "appearance"; glyph: "theme" }
        }
        ColumnLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 0
            TitleBar {
                leftMargin: 18
                Text { Layout.fillWidth: true; text: settings.titles[settings.page]; color: Theme.text; font.pixelSize: Theme.fontTitle; font.weight: Font.DemiBold; Accessible.role: Accessible.Heading }
            }
            Flickable {
                id: flick
                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                contentHeight: (settings.page === "appearance" ? appearance : settings.page === "vaults" ? vaults : security).implicitHeight + 28
                boundsBehavior: Flickable.StopAtBounds
                ScrollIndicator.vertical: ScrollIndicator {}

                ColumnLayout {
                    id: security
                    visible: settings.page === "security"
                    x: 22
                    width: flick.width - 44
                    spacing: 0
                    Heading { visible: App.warnings.length > 0; text: qsTr("PROTEÇÕES INATIVAS") }
                    Repeater {
                        model: App.warnings
                        DialogText { required property string modelData; Layout.fillWidth: true; Layout.bottomMargin: 6; danger: true; text: modelData }
                    }
                    Heading { text: qsTr("BLOQUEIO AUTOMÁTICO") }
                    SettingRow {
                        text: qsTr("Bloquear sem uso por")
                        description: qsTr("Fecha os dois cofres quando o PVault fica sem uso.")
                        OptionSelector {
                            options: [1, 2, 5, 10, 15, 30, 60].map(m => ({ value: m, text: m === 1 ? qsTr("1 minuto") : m === 60 ? qsTr("1 hora") : qsTr("%1 minutos").arg(m) })).concat([{ value: 0, text: qsTr("Nunca") }])
                            value: Settings.lockMinutes
                            onActivated: v => Settings.lockMinutes = v
                        }
                    }
                    Line {}
                    SettingRow { text: qsTr("Bloquear ao suspender o computador"); SettingSwitch { checked: Settings.lockOnSuspend; Accessible.name: qsTr("Bloquear ao suspender"); onToggled: c => Settings.lockOnSuspend = c } }
                    Line {}
                    SettingRow { text: qsTr("Bloquear junto com a tela"); SettingSwitch { checked: Settings.lockOnScreenLock; Accessible.name: qsTr("Bloquear junto com a tela"); onToggled: c => Settings.lockOnScreenLock = c } }
                    Line {}
                    SettingRow { text: qsTr("Bloquear ao minimizar"); SettingSwitch { checked: Settings.lockOnMinimize; Accessible.name: qsTr("Bloquear ao minimizar"); onToggled: c => Settings.lockOnMinimize = c } }
                    Heading { text: qsTr("ÁREA DE TRANSFERÊNCIA") }
                    SettingRow {
                        text: qsTr("Apagar senhas e códigos copiados após")
                        OptionSelector {
                            options: [10, 20, 30, 60, 120].map(s => ({ value: s, text: qsTr("%1 segundos").arg(s) }))
                            value: Settings.clipboardSeconds
                            onActivated: v => Settings.clipboardSeconds = v
                        }
                    }
                    Heading { text: qsTr("DESBLOQUEIO") }
                    SettingRow {
                        text: qsTr("Tentar a mesma senha nos dois cofres")
                        description: qsTr("Desligado, cada cofre pede a própria senha. Senhas e códigos 2FA abertos juntos protegem menos: quem descobrir uma senha chega aos dois.")
                        SettingSwitch { checked: Settings.unlockTogether; Accessible.name: qsTr("Tentar a mesma senha nos dois cofres"); onToggled: c => Settings.unlockTogether = c }
                    }
                }

                ColumnLayout {
                    id: vaults
                    visible: settings.page === "vaults"
                    x: 22
                    width: flick.width - 44
                    spacing: 0
                    component VaultBlock: ColumnLayout {
                        id: block
                        property Session session
                        property string name
                        Layout.fillWidth: true
                        spacing: 0
                        Heading { text: block.name }
                        SettingRow {
                            text: block.session.state === "none" ? qsTr("Ainda não criado") : block.session.displayPath
                            description: block.session.unlocked ? block.session.protection : block.session.state === "locked" ? qsTr("Bloqueado") : ""
                            ActionButton { available: !block.session.busy; text: qsTr("Usar outro arquivo…"); onClicked: settings.openRequested(block.session) }
                        }
                        Line {}
                        SettingRow {
                            text: qsTr("Senha do cofre")
                            description: block.session.unlocked ? "" : qsTr("Desbloqueie o cofre para trocar a senha.")
                            ActionButton { available: block.session.unlocked && !block.session.busy; text: qsTr("Trocar…"); onClicked: settings.passwordRequested(block.session) }
                        }
                        Line {}
                        SettingRow {
                            text: qsTr("Backups cifrados")
                            description: qsTr("Uma cópia da versão anterior a cada vez que o cofre é aberto e alterado, e antes de importar. Ficam as 10 mais recentes, neste computador.")
                            ActionButton { available: !block.session.busy; text: qsTr("Ver…"); onClicked: settings.backupsRequested(block.session) }
                        }
                    }
                    VaultBlock { session: App.passwords; name: qsTr("SENHAS E NOTAS") }
                    VaultBlock { session: App.auth; name: qsTr("AUTENTICAÇÃO") }
                }

                ColumnLayout {
                    id: appearance
                    visible: settings.page === "appearance"
                    x: 22
                    width: flick.width - 44
                    spacing: 0
                    Heading { text: qsTr("JANELA") }
                    SettingRow {
                        text: qsTr("Tema")
                        description: qsTr("Claro, escuro ou igual ao sistema.")
                        OptionSelector {
                            options: [{ value: "system", text: qsTr("Igual ao sistema") }, { value: "light", text: qsTr("Claro") }, { value: "dark", text: qsTr("Escuro") }]
                            value: Settings.theme
                            onActivated: v => Settings.theme = v
                        }
                    }
                    Line {}
                    SettingRow {
                        text: qsTr("Transparência do fundo")
                        description: qsTr("Opacidade da janela. Mínimo de 74%.")
                        Row {
                            spacing: 10
                            GlassSlider {
                                anchors.verticalCenter: parent.verticalCenter
                                width: 160
                                from: 74; to: 100; stepSize: 1
                                value: Settings.opacity
                                onMoved: Settings.opacity = Math.round(value)
                                Accessible.name: qsTr("Opacidade do fundo")
                            }
                            Text { anchors.verticalCenter: parent.verticalCenter; width: 44; text: Settings.opacity + "%"; color: Theme.text; font.pixelSize: Theme.fontBody }
                        }
                    }
                    Line {}
                    SettingRow {
                        text: qsTr("Desfoque do fundo")
                        description: qsTr("Feito pelo KDE Plasma. Desligado, o fundo fica mais firme (95%).")
                        SettingSwitch { checked: Settings.blur; Accessible.name: qsTr("Desfoque do fundo"); onToggled: c => Settings.blur = c }
                    }
                }
            }
        }
    }
}
