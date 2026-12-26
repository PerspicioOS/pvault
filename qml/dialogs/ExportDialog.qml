// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import PVault
import Perspicio.UI

// Exportar exige a senha do cofre de novo, mesmo com ele aberto
GlassDialog {
    id: dlg
    property string kind: "passwords"
    property string error
    signal fileRequested(string suffix, string fileName)
    signal googleShown(var images, int skipped)

    function openFor(k) { kind = k; error = ""; open() }
    function fileChosen(path) { App.exportPrepared(path) }

    width: Math.min(parent ? parent.width - 48 : 440, 440)
    closePolicy: Popup.CloseOnEscape
    onClosed: App.discardExport()
    Connections {
        target: App
        enabled: dlg.visible
        function onExportRefused(message) { dlg.error = message }
        function onExported() { dlg.close() }
        function onGoogleQrReady(images, skipped) { dlg.close(); dlg.googleShown(images, skipped) }
    }

    contentItem: Loader {
        active: dlg.visible
        sourceComponent: ColumnLayout {
            id: ui
            readonly property bool google: format.value === "google"
            readonly property var chosen: format.options.find(f => f.value === format.value) ?? ({})
            readonly property bool ok: !App.exporting && master.text !== "" && (!chosen.encrypted || (file1.text !== "" && file1.text === file2.text))
            function submit() {
                if (!ok) return
                dlg.error = ""
                if (google) { App.googleQr(master.text); return }
                App.prepareExport(dlg.kind, format.value, master.text, chosen.encrypted ? file1.text : "")
                dlg.fileRequested(chosen.suffix, chosen.fileName)
            }
            spacing: 12

            DialogTitle { text: dlg.kind === "auth" ? qsTr("Exportar códigos 2FA") : qsTr("Exportar senhas e notas") }
            RowLayout {
                Layout.fillWidth: true
                visible: App.passwords.unlocked && App.auth.unlocked
                Text { Layout.fillWidth: true; text: qsTr("Cofre"); color: Theme.subtext; font.pixelSize: Theme.fontSmall }
                OptionSelector { options: [{ value: "passwords", text: qsTr("Senhas e notas") }, { value: "auth", text: qsTr("Autenticação") }]; value: dlg.kind; onActivated: v => { dlg.kind = v; format.value = "kdbx" } }
            }
            RowLayout {
                Layout.fillWidth: true
                Text { Layout.fillWidth: true; text: qsTr("Formato"); color: Theme.subtext; font.pixelSize: Theme.fontSmall }
                OptionSelector {
                    id: format
                    options: App.exportFormats(dlg.kind).concat(dlg.kind === "auth" ? [{ value: "google", text: qsTr("Google Authenticator (QR)"), encrypted: false }] : [])
                    value: "kdbx"
                    onActivated: v => value = v
                }
            }
            DialogText {
                danger: !ui.chosen.encrypted
                text: ui.google ? qsTr("Os QR Codes que vão aparecer contêm as chaves. Confira se ninguém está vendo ou gravando a tela.")
                    : ui.chosen.encrypted ? qsTr("O arquivo sai cifrado com uma senha que você escolhe agora.")
                    : qsTr("Atenção: este arquivo sai SEM cifra. Quem abrir o arquivo lê tudo. Use só para passar para outro aplicativo e apague em seguida.")
            }
            SecretField { id: file1; visible: ui.chosen.encrypted === true; Layout.fillWidth: true; placeholderText: qsTr("Senha para o arquivo exportado") }
            StrengthBar { visible: ui.chosen.encrypted === true && file1.text !== ""; password: file1.text }
            SecretField { id: file2; visible: ui.chosen.encrypted === true; Layout.fillWidth: true; placeholderText: qsTr("Repita a senha do arquivo") }
            Separator { Layout.fillWidth: true }
            SecretField { id: master; objectName: "exportMaster"; Layout.fillWidth: true; placeholderText: dlg.kind === "auth" ? qsTr("Senha do cofre de autenticação") : qsTr("Senha do cofre de senhas"); onAccepted: ui.submit() }
            DialogText { danger: true; text: dlg.error }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                spacing: 8
                PillButton { text: qsTr("Cancelar"); onClicked: dlg.close() }
                ActionButton { objectName: "exportConfirm"; primary: true; available: ui.ok; text: App.exporting ? qsTr("Aguarde…") : ui.google ? qsTr("Mostrar QR Codes") : qsTr("Escolher local…"); onClicked: ui.submit() }
            }
        }
    }
}
