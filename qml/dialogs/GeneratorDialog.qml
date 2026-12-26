// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Layouts
import PVault
import Perspicio.UI

// Gerador de senhas. Sozinho, copia; a partir de um item, preenche o campo.
GlassDialog {
    id: dlg
    property bool forEntry: false
    signal chosen(string password)
    function openWith(entry) { forEntry = entry; open() }

    width: 420
    contentItem: Loader {
        active: dlg.visible
        sourceComponent: ColumnLayout {
            id: ui
            property string password
            function renew() { password = App.generate(length.value, upper.checked, lower.checked, digits.checked, symbols.checked, clear.checked) }
            readonly property int bits: App.entropy(length.value, upper.checked, lower.checked, digits.checked, symbols.checked, clear.checked)
            spacing: 10
            Component.onCompleted: renew()

            DialogTitle { text: qsTr("Gerador de senhas") }
            Rectangle {
                Layout.fillWidth: true
                implicitHeight: Math.max(58, shown.implicitHeight + 24)
                radius: Theme.fieldRadius
                color: Theme.fieldBg
                Text {
                    id: shown
                    objectName: "generatedPassword"
                    anchors.left: parent.left
                    anchors.right: again.left
                    anchors.leftMargin: 14
                    anchors.rightMargin: 6
                    anchors.verticalCenter: parent.verticalCenter
                    text: ui.password
                    color: Theme.text
                    font.family: "monospace"
                    font.pixelSize: Theme.fontLarge
                    wrapMode: Text.WrapAnywhere
                    textFormat: Text.PlainText
                }
                IconButton { id: again; anchors.right: parent.right; anchors.rightMargin: 8; anchors.verticalCenter: parent.verticalCenter; icon: "refresh"; accessibleName: qsTr("Gerar outra"); onClicked: ui.renew() }
            }
            DialogText { text: qsTr("%1 bits de entropia · %2").arg(ui.bits).arg(ui.bits < 60 ? qsTr("fraca") : ui.bits < 80 ? qsTr("boa") : qsTr("forte")); danger: ui.bits < 60 }
            RowLayout {
                Layout.fillWidth: true
                spacing: 12
                Text { text: qsTr("Tamanho"); color: Theme.text; font.pixelSize: Theme.fontBody }
                GlassSlider { id: length; Layout.fillWidth: true; from: 8; to: 64; stepSize: 1; value: 20; Accessible.name: qsTr("Tamanho da senha"); onMoved: ui.renew() }
                Text { Layout.preferredWidth: 24; horizontalAlignment: Text.AlignRight; text: length.value; color: Theme.text; font.pixelSize: Theme.fontBody }
            }
            component Choice: SettingSwitch {
                Layout.fillWidth: true
                Layout.preferredHeight: 26
                // Ao menos um grupo de letras fica ligado
                onToggled: { if (!upper.checked && !lower.checked && !digits.checked && !symbols.checked) lower.checked = true; ui.renew() }
            }
            Choice { id: upper; checked: true; text: qsTr("Letras maiúsculas") }
            Choice { id: lower; checked: true; text: qsTr("Letras minúsculas") }
            Choice { id: digits; checked: true; text: qsTr("Números") }
            Choice { id: symbols; checked: true; text: qsTr("Símbolos") }
            Choice { id: clear; text: qsTr("Evitar parecidos (I, l, 1, O, 0)") }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                Layout.topMargin: 4
                spacing: 8
                PillButton { text: qsTr("Fechar"); onClicked: dlg.close() }
                PillButton {
                    text: dlg.forEntry ? qsTr("Usar esta senha") : qsTr("Copiar")
                    primary: true
                    onClicked: {
                        if (dlg.forEntry) { const p = ui.password; dlg.close(); dlg.chosen(p) }
                        else App.copySecret(ui.password, qsTr("Senha copiada"))
                    }
                }
            }
        }
    }
}
