// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
import QtQuick
import QtQuick.Controls.Basic
import Perspicio.UI

// Texto de várias linhas com a aparência do GlassTextField (não existe na Perspicio UI 0.1.4)
Rectangle {
    id: box
    property alias text: area.text
    property alias placeholderText: area.placeholderText
    property alias area: area

    implicitHeight: 110
    radius: Theme.fieldRadius
    color: Theme.fieldBg
    border.width: 2
    border.color: area.activeFocus ? Theme.accent : "transparent"

    ScrollView {
        anchors.fill: parent
        anchors.margins: 4
        contentWidth: availableWidth
        TextArea {
            id: area
            color: Theme.text
            placeholderTextColor: Theme.subtext
            font.pixelSize: Theme.fontBody
            wrapMode: TextArea.Wrap
            textFormat: TextEdit.PlainText
            selectByMouse: true
            leftPadding: 10
            background: null
            Accessible.name: placeholderText
            // Tab passa para o próximo campo, como nos outros
            KeyNavigation.priority: KeyNavigation.BeforeItem
            Keys.onTabPressed: nextItemInFocusChain(true).forceActiveFocus()
            Keys.onBacktabPressed: nextItemInFocusChain(false).forceActiveFocus()
        }
    }
}
