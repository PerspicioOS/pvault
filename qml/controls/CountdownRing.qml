// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
import QtQuick
import Perspicio.UI

// Contagem regressiva do código: anel que esvazia e os segundos que faltam. Redesenha uma vez por
// segundo, sem animação contínua.
Item {
    id: ring
    property int seconds
    property int period: 30
    readonly property bool ending: seconds <= 5
    readonly property color arcColor: ending ? Theme.danger : Theme.accent

    implicitWidth: 34
    implicitHeight: 34
    Accessible.role: Accessible.ProgressBar
    Accessible.name: qsTr("Troca em %1 segundos").arg(seconds)

    onSecondsChanged: canvas.requestPaint()
    onArcColorChanged: canvas.requestPaint()
    Canvas {
        id: canvas
        anchors.fill: parent
        onPaint: {
            const c = getContext("2d")
            const r = width / 2 - 2, start = -Math.PI / 2
            c.reset()
            c.lineWidth = 2.5
            c.lineCap = "round"
            c.strokeStyle = Theme.border
            c.beginPath(); c.arc(width / 2, height / 2, r, 0, 2 * Math.PI); c.stroke()
            c.strokeStyle = ring.arcColor
            c.beginPath(); c.arc(width / 2, height / 2, r, start, start + 2 * Math.PI * Math.min(1, ring.seconds / ring.period)); c.stroke()
        }
        Connections { target: Theme; function onDarkChanged() { canvas.requestPaint() } }
    }
    Text {
        anchors.centerIn: parent
        text: ring.seconds
        color: ring.ending ? Theme.danger : Theme.subtext
        font.pixelSize: Theme.fontCaption
        font.features: ({ "tnum": 1 })
    }
}
