// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
import QtQuick
import QtQuick.Layouts
import Perspicio.UI

Text {
    property bool danger: false
    Layout.fillWidth: true
    visible: text !== ""
    color: danger ? Theme.danger : Theme.subtext
    font.pixelSize: Theme.fontSmall
    wrapMode: Text.Wrap
    textFormat: Text.PlainText
}
