// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Layouts
import PVault
import Perspicio.UI

// Mostra um ou vários QR Codes. As imagens existem só na memória, enquanto a janelinha está aberta.
GlassDialog {
    id: dlg
    property string title
    property string message
    property var images: []
    property int index: 0
    function openWith(titleText, messageText, list) { title = titleText; message = messageText; images = list; index = 0; open() }

    width: 360
    onClosed: { images = []; App.clearQr() }
    contentItem: ColumnLayout {
        spacing: 12
        DialogTitle { text: dlg.title }
        Rectangle {
            Layout.alignment: Qt.AlignHCenter
            implicitWidth: 300; implicitHeight: 300
            radius: Theme.menuRadius
            color: "white"
            Image {
                anchors.fill: parent
                anchors.margins: 8
                cache: false
                asynchronous: true
                smooth: true
                mipmap: true
                fillMode: Image.PreserveAspectFit
                source: dlg.images[dlg.index] ?? ""
                Accessible.name: qsTr("QR Code")
            }
        }
        DialogText { text: dlg.message }
        RowLayout {
            Layout.fillWidth: true
            IconButton { visible: dlg.images.length > 1; available: dlg.index > 0; icon: "back"; accessibleName: qsTr("Anterior"); onClicked: dlg.index-- }
            Text { Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter; text: dlg.images.length > 1 ? qsTr("%1 de %2").arg(dlg.index + 1).arg(dlg.images.length) : ""; color: Theme.subtext; font.pixelSize: Theme.fontSmall }
            PillButton { text: dlg.index + 1 < dlg.images.length ? qsTr("Próximo") : qsTr("Fechar"); primary: true; onClicked: dlg.index + 1 < dlg.images.length ? dlg.index++ : dlg.close() }
        }
    }
}
