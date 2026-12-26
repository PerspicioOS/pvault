// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
import QtQuick
import Perspicio.UI

// Campo de senha: GlassTextField com o texto escondido e um botão para mostrar
GlassTextField {
    id: field
    property bool revealed: false
    property real extraRight: 0              // espaço para outro botão à direita

    echoMode: revealed ? TextInput.Normal : TextInput.Password
    passwordCharacter: "●"
    rightPadding: 44 + extraRight
    inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
    onVisibleChanged: if (!visible) revealed = false
    Component.onDestruction: clear()

    IconButton {
        anchors.right: parent.right
        anchors.rightMargin: 4
        anchors.verticalCenter: parent.verticalCenter
        activeFocusOnTab: false
        icon: field.revealed ? "eye-off" : "eye"
        accessibleName: field.revealed ? qsTr("Esconder senha") : qsTr("Mostrar senha")
        onClicked: field.revealed = !field.revealed
    }
}
