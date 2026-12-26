// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
import QtQuick
import QtQuick.Layouts
import Perspicio.UI

// Uma informação do item: rótulo, valor e botões à direita
Item {
    id: row
    property string label
    property string value
    property bool monospace: false
    default property alias actions: area.data

    Layout.fillWidth: true
    implicitHeight: Math.max(54, texts.implicitHeight + 16)

    Column {
        id: texts
        anchors.left: parent.left
        anchors.leftMargin: 14
        anchors.right: area.left
        anchors.rightMargin: 8
        anchors.verticalCenter: parent.verticalCenter
        spacing: 2
        Text { id: caption; text: row.label; color: Theme.subtext; font.pixelSize: Theme.fontCaption; textFormat: Text.PlainText; width: parent.width; elide: Text.ElideRight }
        TextEdit {
            width: parent.width
            text: row.value
            color: Theme.text
            font.pixelSize: Theme.fontBody
            font.family: row.monospace ? "monospace" : caption.font.family
            textFormat: TextEdit.PlainText
            wrapMode: TextEdit.WrapAnywhere
            readOnly: true
            selectByMouse: true
            selectionColor: Theme.accent
            selectedTextColor: Theme.accentText
            activeFocusOnPress: true
            Accessible.name: row.label
        }
    }
    Row {
        id: area
        anchors.right: parent.right
        anchors.rightMargin: 8
        anchors.verticalCenter: parent.verticalCenter
        spacing: 2
    }
}
