// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import PVault
import Perspicio.UI

// Estimativa da força de uma senha digitada
Row {
    id: bar
    property string password
    readonly property int score: App.passwordScore(password)
    spacing: 4
    visible: password !== ""
    Accessible.role: Accessible.StaticText
    Accessible.name: qsTr("Força da senha: %1").arg(label.text)

    Repeater {
        model: 5
        Rectangle {
            id: step
            required property int index
            anchors.verticalCenter: parent.verticalCenter
            width: 34; height: 4; radius: 2
            color: step.index <= bar.score ? (bar.score < 2 ? Theme.danger : bar.score < 3 ? Theme.windowMinimize : Theme.windowMaximize) : Theme.fieldBg
        }
    }
    Text {
        id: label
        leftPadding: 6
        text: [qsTr("Muito fraca"), qsTr("Fraca"), qsTr("Razoável"), qsTr("Boa"), qsTr("Forte")][bar.score]
        color: Theme.subtext
        font.pixelSize: Theme.fontCaption
    }
}
