// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import PVault
import Perspicio.UI

// Trocar a senha de um dos cofres
GlassDialog {
    id: dlg
    property Session session: App.passwords
    property string error
    signal weakRequested(var action)
    function openFor(s) { session = s; error = ""; open() }

    width: 400
    closePolicy: session.busy ? Popup.NoAutoClose : Popup.CloseOnEscape
    Connections {
        target: dlg.session
        enabled: dlg.visible
        function onSaved() { dlg.close() }
        function onFailed(title, message) { dlg.error = message }
        function onWeakPassword() { dlg.weakRequested(() => { if (dlg.contentItem.item) dlg.contentItem.item.send(true) }) }
        function onStateChanged() { if (!dlg.session.unlocked) dlg.close() }
    }
    contentItem: Loader {
        active: dlg.visible
        sourceComponent: ColumnLayout {
            id: ui
            readonly property bool ok: !dlg.session.busy && current.text !== "" && next.text !== "" && next.text === again.text
            function send(confirmed) { if (ok) { dlg.error = ""; dlg.session.changePassword(current.text, next.text, oldOnes.checked, confirmed) } }
            function submit() { send(false) }
            spacing: 10
            DialogTitle { text: dlg.session.kind === "auth" ? qsTr("Senha do cofre de autenticação") : qsTr("Senha do cofre de senhas") }
            SecretField { id: current; Layout.fillWidth: true; placeholderText: qsTr("Senha atual"); Component.onCompleted: forceActiveFocus() }
            SecretField { id: next; Layout.fillWidth: true; placeholderText: qsTr("Nova senha") }
            StrengthBar { password: next.text }
            SecretField { id: again; Layout.fillWidth: true; placeholderText: qsTr("Repita a nova senha"); onAccepted: ui.submit() }
            DialogText { text: qsTr("Os backups já guardados continuam abrindo com a senha antiga. Se ela pode ter sido descoberta, apague-os também.") }
            SettingSwitch { id: oldOnes; Layout.fillWidth: true; Layout.preferredHeight: 26; text: qsTr("Apagar os backups com a senha antiga") }
            DialogText { danger: true; text: again.text !== "" && next.text !== again.text && !again.activeFocus ? qsTr("As duas senhas são diferentes.") : dlg.error }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                Layout.topMargin: 4
                spacing: 8
                ActionButton { available: !dlg.session.busy; text: qsTr("Cancelar"); onClicked: dlg.close() }
                ActionButton { primary: true; available: ui.ok; text: dlg.session.busy ? qsTr("Aguarde…") : qsTr("Trocar senha"); onClicked: ui.submit() }
            }
        }
    }
}
