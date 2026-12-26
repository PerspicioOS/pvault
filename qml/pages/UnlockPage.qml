// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
import QtQuick
import QtQuick.Layouts
import PVault
import Perspicio.UI

// Criar, desbloquear ou recuperar um dos cofres
Item {
    id: page
    required property Session session
    readonly property bool isAuth: session.kind === "auth"
    readonly property bool creating: session.state === "none"
    signal openExistingRequested()
    signal keyFileRequested()
    signal backupsRequested()
    signal weakRequested(var action)
    signal demandingRequested(string message, var action)

    function focusField() { password.forceActiveFocus() }
    onVisibleChanged: { password.clear(); repeat.clear(); if (visible) Qt.callLater(focusField) }
    Component.onCompleted: if (visible) Qt.callLater(focusField)

    function submit() {
        if (session.busy || password.text === "") return
        if (creating) {
            if (password.text !== repeat.text) return
            session.create(password.text)
        } else {
            session.unlock(password.text)
        }
    }
    Connections {
        target: page.session
        function onWeakPassword() { if (page.creating && page.visible) page.weakRequested(() => { if (password.text === repeat.text) page.session.create(password.text, true) }) }
        function onDemanding(message) { if (!page.creating && page.visible) page.demandingRequested(message, () => page.session.unlock(password.text, true)) }
        function onStateChanged() { password.clear(); repeat.clear() }
        function onErrorChanged() { if (page.session.error !== "" && page.visible) { password.selectAll(); page.focusField() } }
    }

    ColumnLayout {
        anchors.centerIn: parent
        width: Math.min(page.width - 60, 360)
        spacing: 12

        Glyph {
            Layout.alignment: Qt.AlignHCenter
            name: page.isAuth ? "code" : "key"
            size: 56
            color: Theme.accent
        }
        Text {
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            text: page.creating ? (page.isAuth ? qsTr("Criar o cofre de autenticação") : qsTr("Criar o cofre de senhas"))
                                : (page.isAuth ? qsTr("Autenticador bloqueado") : qsTr("Senhas bloqueadas"))
            color: Theme.text
            font.pixelSize: Theme.fontHeader
            font.weight: Font.DemiBold
            wrapMode: Text.Wrap
            Accessible.role: Accessible.Heading
        }
        Text {
            Layout.fillWidth: true
            Layout.bottomMargin: 6
            horizontalAlignment: Text.AlignHCenter
            text: page.creating
                ? (page.isAuth ? qsTr("Ele guarda os códigos de verificação em duas etapas, separado das senhas. Use uma senha diferente da do outro cofre.")
                               : qsTr("Ele guarda suas senhas e notas num arquivo cifrado neste computador. Se você esquecer a senha do cofre, ninguém poderá recuperá-la."))
                : page.session.displayPath
            color: Theme.subtext
            font.pixelSize: Theme.fontSmall
            wrapMode: Text.Wrap
        }
        SecretField {
            id: password
            objectName: "vaultPassword"
            Layout.fillWidth: true
            enabled: !page.session.busy
            placeholderText: page.creating ? qsTr("Nova senha do cofre") : qsTr("Senha do cofre")
            onAccepted: page.creating && repeat.text === "" ? repeat.forceActiveFocus() : page.submit()
        }
        StrengthBar { visible: page.creating && password.text !== ""; password: page.creating ? password.text : "" }
        SecretField {
            id: repeat
            objectName: "vaultPasswordRepeat"
            Layout.fillWidth: true
            visible: page.creating
            enabled: !page.session.busy
            placeholderText: qsTr("Repita a senha")
            onAccepted: page.submit()
        }
        Row {
            visible: !page.creating && page.session.keyFile !== ""
            spacing: 6
            Text { anchors.verticalCenter: parent.verticalCenter; text: qsTr("Arquivo-chave: %1").arg(page.session.keyFile); color: Theme.subtext; font.pixelSize: Theme.fontSmall }
            IconButton { icon: "close"; accessibleName: qsTr("Não usar arquivo-chave"); onClicked: page.session.setKeyFile("") }
        }
        Text {
            Layout.fillWidth: true
            visible: text !== ""
            horizontalAlignment: Text.AlignHCenter
            text: page.creating && repeat.text !== "" && password.text !== repeat.text && !repeat.activeFocus ? qsTr("As duas senhas são diferentes.") : page.session.error
            color: Theme.danger
            font.pixelSize: Theme.fontSmall
            wrapMode: Text.Wrap
            Accessible.role: Accessible.AlertMessage
            Accessible.name: text
        }
        ActionButton {
            objectName: "vaultSubmit"
            Layout.fillWidth: true
            Layout.topMargin: 4
            primary: true
            available: !page.session.busy && password.text !== "" && (!page.creating || password.text === repeat.text)
            text: page.session.busy ? qsTr("Aguarde…") : page.creating ? qsTr("Criar cofre") : qsTr("Desbloquear")
            onClicked: page.submit()
        }
        PillButton {
            Layout.fillWidth: true
            visible: page.session.damaged
            text: qsTr("Restaurar um backup…")
            onClicked: page.backupsRequested()
        }
    }

    IconButton {
        id: more
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.bottom
        anchors.bottomMargin: 18
        icon: "more"
        accessibleName: qsTr("Mais opções deste cofre")
        onClicked: menu.popup(more, (more.width - Theme.menuWidth) / 2, -menu.implicitHeight - 4)
        GlassMenu {
            id: menu
            GlassMenuItem { text: qsTr("Abrir um cofre KeePass…"); onTriggered: page.openExistingRequested() }
            GlassMenuItem { visible: !page.session.usesDefault; text: qsTr("Voltar ao cofre padrão"); onTriggered: page.session.useDefault() }
            GlassMenuItem { visible: !page.creating; text: qsTr("Usar arquivo-chave…"); onTriggered: page.keyFileRequested() }
            GlassMenuItem { text: qsTr("Restaurar um backup…"); onTriggered: page.backupsRequested() }
        }
    }
}
