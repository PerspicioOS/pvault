// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import PVault
import Perspicio.UI

// Adicionar ou editar uma conta do Autenticador
GlassDialog {
    id: dlg
    property string uid
    signal imageRequested()
    signal clipboardRequested()
    signal doubted(string message, var action)
    function create() { uid = ""; open() }
    function edit(id) { uid = id; open() }

    Connections {
        target: App.auth
        enabled: dlg.visible
        function onSaved() { dlg.close() }
        function onOtpDoubt(message) { dlg.doubted(message, () => { if (dlg.contentItem.item) dlg.contentItem.item.send(true) }) }
    }

    width: Math.min(parent ? parent.width - 48 : 440, 440)
    closePolicy: Popup.CloseOnEscape
    contentItem: Loader {
        active: dlg.visible
        sourceComponent: ColumnLayout {
            id: form
            readonly property var entry: dlg.uid !== "" ? App.auth.entry(dlg.uid) : ({})
            property bool advanced: dlg.uid !== ""
            function submit() { send(false) }
            function send(confirmed) {
                if (App.auth.saving) return
                App.auth.saveOtp({ confirmed: confirmed, uid: dlg.uid, issuer: issuer.text, account: account.text, secret: secret.text, type: type.value, algorithm: algorithm.value,
                                       digits: digits.value, period: parseInt(period.text) || 30, counter: counter.text, groupUid: form.entry.groupUid ?? "" })
            }
            spacing: 10
            Component.onCompleted: issuer.forceActiveFocus()

            DialogTitle { text: dlg.uid === "" ? qsTr("Adicionar conta") : qsTr("Editar conta") }
            RowLayout {
                visible: dlg.uid === ""
                Layout.fillWidth: true
                spacing: 8
                PillButton { Layout.fillWidth: true; text: qsTr("QR Code de uma imagem…"); onClicked: { dlg.close(); dlg.imageRequested() } }
                PillButton { Layout.fillWidth: true; text: qsTr("QR Code copiado"); onClicked: { dlg.close(); dlg.clipboardRequested() } }
            }
            DialogText { visible: dlg.uid === ""; text: qsTr("Dica: capture o QR Code com o PShot, escolha Copiar e use “QR Code copiado”. Ou digite os dados abaixo.") }
            GlassTextField { id: issuer; objectName: "otpIssuer"; Layout.fillWidth: true; placeholderText: qsTr("Serviço (ex.: GitHub)"); text: form.entry.title ?? ""; onAccepted: form.submit() }
            GlassTextField { id: account; objectName: "otpAccount"; Layout.fillWidth: true; placeholderText: qsTr("Conta (ex.: seu e-mail)"); text: form.entry.username ?? ""; onAccepted: form.submit() }
            SecretField { id: secret; objectName: "otpSecret"; Layout.fillWidth: true; placeholderText: dlg.uid === "" ? qsTr("Chave secreta ou endereço otpauth") : qsTr("Nova chave secreta (vazio: manter)"); onAccepted: form.submit() }

            PillButton { visible: !form.advanced; text: qsTr("Opções avançadas"); onClicked: form.advanced = true }
            GridLayout {
                visible: form.advanced
                Layout.fillWidth: true
                columns: 2
                rowSpacing: 6
                component Label: Text { Layout.fillWidth: true; color: Theme.subtext; font.pixelSize: Theme.fontSmall }
                Label { text: qsTr("Tipo") }
                OptionSelector {
                    id: type
                    Layout.alignment: Qt.AlignRight
                    options: [{ value: 0, text: qsTr("Por tempo (TOTP)") }, { value: 1, text: qsTr("Por contador (HOTP)") }, { value: 2, text: "Steam" }]
                    value: form.entry.otpType ?? 0
                    onActivated: v => value = v
                }
                Label { visible: type.value !== 2; text: qsTr("Algoritmo") }
                OptionSelector {
                    id: algorithm
                    visible: type.value !== 2
                    Layout.alignment: Qt.AlignRight
                    options: [{ value: 0, text: qsTr("SHA-1 (comum)") }, { value: 1, text: "SHA-256" }, { value: 2, text: "SHA-512" }]
                    value: form.entry.otpAlgorithm ?? 0
                    onActivated: v => value = v
                }
                Label { visible: type.value !== 2; text: qsTr("Dígitos") }
                OptionSelector {
                    id: digits
                    visible: type.value !== 2
                    Layout.alignment: Qt.AlignRight
                    options: [6, 7, 8].concat([6, 7, 8].includes(value) ? [] : [value]).map(n => ({ value: n, text: String(n) }))
                    value: form.entry.otpDigits ?? 6
                    onActivated: v => value = v
                }
                Label { visible: type.value !== 1; text: qsTr("Troca a cada (segundos)") }
                GlassTextField { id: period; visible: type.value !== 1; Layout.alignment: Qt.AlignRight; Layout.preferredWidth: 90; text: String(form.entry.otpPeriod ?? 30); validator: IntValidator { bottom: 1; top: 86400 } }
                Label { visible: type.value === 1; text: qsTr("Próximo contador") }
                GlassTextField { id: counter; visible: type.value === 1; Layout.alignment: Qt.AlignRight; Layout.preferredWidth: 140; text: form.entry.otpCounter ?? "0"; validator: RegularExpressionValidator { regularExpression: /[0-9]{1,18}/ } }
            }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                Layout.topMargin: 4
                spacing: 8
                PillButton { text: qsTr("Cancelar"); onClicked: dlg.close() }
                ActionButton { objectName: "otpSave"; available: !App.auth.saving; text: qsTr("Salvar"); primary: true; onClicked: form.submit() }
            }
        }
    }
}
