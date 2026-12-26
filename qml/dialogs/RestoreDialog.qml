// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import PVault
import Perspicio.UI

// Restaurar um backup: só acontece depois de ele abrir por inteiro com a senha que tinha
GlassDialog {
    id: dlg
    property Session session: App.passwords
    property string file
    property string when
    property string error
    signal demandingRequested(string message, var action)
    function openFor(s, path, text) { session = s; file = path; when = text; error = ""; open() }

    width: 400
    closePolicy: session.busy ? Popup.NoAutoClose : Popup.CloseOnEscape
    Connections {
        target: dlg.session
        enabled: dlg.visible
        function onRestored() { dlg.close() }
        function onFailed(title, message) { dlg.error = message }
        function onDemanding(message) { dlg.demandingRequested(message, () => { if (dlg.contentItem.item) dlg.contentItem.item.send(true) }) }
    }
    contentItem: Loader {
        active: dlg.visible
        sourceComponent: ColumnLayout {
            id: ui
            function send(confirmed) { if (!dlg.session.busy && password.text !== "") { dlg.error = ""; dlg.session.restoreBackup(dlg.file, password.text, confirmed) } }
            spacing: 10
            DialogTitle { text: qsTr("Restaurar backup") }
            DialogText { text: qsTr("O cofre volta ao estado de %1. Digite a senha que ele tinha nessa data. Se o backup estiver danificado ou a senha não abrir, nada muda.").arg(dlg.when) }
            SecretField { id: password; objectName: "restorePassword"; Layout.fillWidth: true; enabled: !dlg.session.busy; placeholderText: qsTr("Senha do backup"); onAccepted: ui.send(false); Component.onCompleted: forceActiveFocus() }
            DialogText { danger: true; text: dlg.error }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                Layout.topMargin: 4
                spacing: 8
                ActionButton { available: !dlg.session.busy; text: qsTr("Cancelar"); onClicked: dlg.close() }
                ActionButton { objectName: "restoreConfirm"; primary: true; available: !dlg.session.busy && password.text !== ""; text: dlg.session.busy ? qsTr("Aguarde…") : qsTr("Restaurar"); onClicked: ui.send(false) }
            }
        }
    }
}
