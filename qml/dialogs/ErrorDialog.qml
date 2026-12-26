// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
import QtQuick
import QtQuick.Layouts
import Perspicio.UI
import PVault

GlassDialog {
    id: dlg
    property string title
    property string message
    function show(titleText, messageText) { title = titleText; message = messageText; open() }

    contentItem: ColumnLayout {
        spacing: 12
        DialogTitle { text: dlg.title; wrapMode: Text.Wrap }
        DialogText { text: dlg.message; font.pixelSize: Theme.fontBody }
        PillButton { Layout.alignment: Qt.AlignRight; Layout.topMargin: 6; text: qsTr("Fechar"); primary: true; onClicked: dlg.close() }
    }
}
