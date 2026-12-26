// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import PVault
import Perspicio.UI

// Lista curta com uma ação por linha: backups de um cofre e contas 2FA removidas
GlassDialog {
    id: dlg
    property string title
    property string message
    property string emptyText
    property string actionText
    property var rows: []              // [{ id, text, detail }]
    signal chosen(string id, string text)

    width: Math.min(parent ? parent.width - 48 : 460, 460)
    contentItem: ColumnLayout {
        spacing: 12
        DialogTitle { text: dlg.title }
        DialogText { text: dlg.message }
        DialogText { visible: dlg.rows.length === 0; text: dlg.emptyText }
        ListView {
            Layout.fillWidth: true
            Layout.preferredHeight: Math.min(contentHeight, 300)
            visible: dlg.rows.length > 0
            clip: true
            spacing: 6
            model: dlg.rows
            boundsBehavior: Flickable.StopAtBounds
            ScrollBar.vertical: ScrollBar {}
            delegate: Rectangle {
                id: row
                required property var modelData
                width: ListView.view.width
                height: 52
                radius: Theme.itemRadius
                color: Theme.fieldBg
                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 14
                    anchors.rightMargin: 8
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 1
                        Text { Layout.fillWidth: true; text: row.modelData.text; color: Theme.text; font.pixelSize: Theme.fontBody; elide: Text.ElideRight; textFormat: Text.PlainText }
                        Text { Layout.fillWidth: true; visible: text !== ""; text: row.modelData.detail ?? ""; color: Theme.subtext; font.pixelSize: Theme.fontCaption; elide: Text.ElideRight; textFormat: Text.PlainText }
                    }
                    PillButton { text: dlg.actionText; onClicked: dlg.chosen(row.modelData.id, row.modelData.text) }
                }
            }
        }
        PillButton { Layout.alignment: Qt.AlignRight; text: qsTr("Fechar"); onClicked: dlg.close() }
    }
}
