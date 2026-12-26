// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import PVault
import Perspicio.UI

// Senha do arquivo (quando cifrado) e resumo do que vai entrar. Nada é gravado antes de "Importar".
GlassDialog {
    id: dlg
    readonly property Importer importer: App.importer
    property string keyFile
    signal keyFileRequested()
    function submit(confirmed) { if (contentItem.item) contentItem.item.decrypt(confirmed) }

    width: Math.min(parent ? parent.width - 48 : 440, 440)
    closePolicy: Popup.CloseOnEscape
    onClosed: { keyFile = ""; importer.reset() }
    Connections {
        target: dlg.importer
        function onChanged() { if (dlg.importer.stage !== "idle") dlg.open(); else dlg.close() }
    }

    contentItem: Loader {
        active: dlg.visible
        sourceComponent: ColumnLayout {
            id: ui
            readonly property bool reading: dlg.importer.stage === "reading"
            readonly property bool wantsPassword: dlg.importer.stage === "password"
            onWantsPasswordChanged: if (!wantsPassword && password) password.clear()
            readonly property bool toPasswords: dlg.importer.logins + dlg.importer.notes > 0
            readonly property bool toAuth: dlg.importer.codes > 0 || (dlg.importer.loginsWithOtp > 0 && separate.checked)
            readonly property bool blocked: (toPasswords && !App.passwords.unlocked) || (toAuth && !App.auth.unlocked)
            function decrypt(confirmed) { if (wantsPassword && (password.text !== "" || dlg.keyFile !== "")) dlg.importer.decrypt(password.text, dlg.keyFile, confirmed) }
            function plural(n, one, many) { return n === 1 ? one : many.arg(n) }
            spacing: 12

            DialogTitle { text: dlg.importer.label !== "" ? qsTr("Importar de %1").arg(dlg.importer.label) : qsTr("Importar") }
            DialogText { text: dlg.importer.fileName; elide: Text.ElideMiddle; wrapMode: Text.NoWrap }

            SecretField {
                id: password
                objectName: "importPassword"
                Layout.fillWidth: true
                visible: ui.wantsPassword
                enabled: !dlg.importer.busy
                placeholderText: qsTr("Senha deste arquivo")
                onAccepted: ui.decrypt(false)
                Component.onCompleted: if (ui.wantsPassword) forceActiveFocus()
            }
            RowLayout {
                visible: ui.wantsPassword && dlg.importer.acceptsKeyFile
                Layout.fillWidth: true
                DialogText { text: dlg.keyFile === "" ? qsTr("Sem arquivo-chave") : qsTr("Arquivo-chave: %1").arg(dlg.keyFile.split("/").pop()); elide: Text.ElideMiddle }
                PillButton { text: qsTr("Escolher…"); onClicked: dlg.keyFileRequested() }
            }
            DialogText { visible: ui.reading; text: qsTr("Lendo o arquivo…") }
            DialogText { text: dlg.importer.error; danger: true }

            ColumnLayout {
                visible: !ui.wantsPassword && !ui.reading
                Layout.fillWidth: true
                spacing: 6
                component Count: Text { visible: text !== ""; color: Theme.text; font.pixelSize: Theme.fontBody }
                Count { text: dlg.importer.logins > 0 ? ui.plural(dlg.importer.logins, qsTr("1 senha"), qsTr("%1 senhas")) + " → " + qsTr("cofre de senhas") : "" }
                Count { text: dlg.importer.notes > 0 ? ui.plural(dlg.importer.notes, qsTr("1 nota segura"), qsTr("%1 notas seguras")) + " → " + qsTr("cofre de senhas") : "" }
                Count { text: dlg.importer.codes > 0 ? ui.plural(dlg.importer.codes, qsTr("1 conta 2FA"), qsTr("%1 contas 2FA")) + " → " + qsTr("cofre de autenticação") : "" }
                SettingRow {
                    visible: dlg.importer.loginsWithOtp > 0
                    text: qsTr("Separar os códigos 2FA")
                    description: ui.plural(dlg.importer.loginsWithOtp, qsTr("1 senha tem código 2FA junto."), qsTr("%1 senhas têm código 2FA junto.")) + " " + qsTr("Ligado, os códigos vão para o cofre de autenticação.")
                    SettingSwitch { id: separate; checked: App.auth.state !== "none"; Accessible.name: qsTr("Separar os códigos 2FA") }
                }
                Repeater {
                    model: dlg.importer.warnings
                    DialogText { required property string modelData; text: "• " + modelData }
                }
                DialogText { danger: true; text: !ui.blocked ? "" : ui.toPasswords && !App.passwords.unlocked ? qsTr("Desbloqueie ou crie o cofre de senhas antes de importar.") : qsTr("Desbloqueie ou crie o cofre de autenticação antes de importar.") }
                DialogText { visible: dlg.importer.openFile && !ui.blocked; text: qsTr("O arquivo de origem não está cifrado. Depois de conferir a importação, apague-o e esvazie a lixeira do computador.") }
            }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                Layout.topMargin: 4
                spacing: 8
                PillButton { text: qsTr("Cancelar"); onClicked: dlg.close() }
                ActionButton {
                    objectName: "importConfirm"
                    primary: true
                    available: !dlg.importer.busy && !ui.reading && (ui.wantsPassword ? password.text !== "" || dlg.keyFile !== "" : !ui.blocked && (ui.toPasswords || ui.toAuth))
                    text: dlg.importer.busy ? qsTr("Aguarde…") : ui.wantsPassword ? qsTr("Continuar") : qsTr("Importar")
                    onClicked: ui.wantsPassword ? ui.decrypt(false) : dlg.importer.commit(separate.checked && dlg.importer.loginsWithOtp > 0)
                }
            }
        }
    }
}
