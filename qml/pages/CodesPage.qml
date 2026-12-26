// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import PVault
import Perspicio.UI

// Códigos do cofre de autenticação
Item {
    id: page
    property string search
    signal newRequested()
    signal editRequested(string uid)
    signal removeRequested(string uid, string name)
    signal qrRequested(string uid, string name)

    OtpModel {
        id: codes
        session: App.auth
        search: page.search
        active: page.visible && page.Window.visibility !== Window.Minimized && page.Window.visibility !== Window.Hidden
    }

    EmptyState {
        anchors.fill: parent
        visible: codes.count === 0
        iconSource: "image://glyph/code/" + Theme.subtext.toString().slice(-6)
        title: page.search !== "" ? qsTr("Nada encontrado") : qsTr("Nenhum código ainda")
        message: page.search !== "" ? "" : qsTr("Leia o QR Code que o site mostra ao ativar a verificação em duas etapas, ou importe do aplicativo que você já usa.")
        actionText: page.search !== "" ? "" : qsTr("Adicionar conta")
        onActionTriggered: page.newRequested()
    }

    ListView {
        id: list
        objectName: "codeList"
        anchors.fill: parent
        leftMargin: 18; rightMargin: 18; bottomMargin: 18
        clip: true
        spacing: 8
        model: codes
        visible: count > 0
        boundsBehavior: Flickable.StopAtBounds
        ScrollBar.vertical: ScrollBar {}

        delegate: Rectangle {
            id: card
            required property string uid
            required property string issuer
            required property string account
            required property string code
            required property int secondsLeft
            required property int period
            required property bool isCounter
            required property bool favorite
            required property string group
            width: ListView.view.width - 36
            height: 72
            radius: Theme.menuRadius
            color: hover.hovered ? Theme.hover : Theme.fieldBg
            Accessible.role: Accessible.ListItem
            Accessible.name: issuer + ", " + account + ", " + code

            function copy() {
                const c = codes.code(card.uid)
                if (c === "") codes.nextCounter(card.uid)
                App.copySecret(codes.code(card.uid), qsTr("Código copiado"))
            }

            // Fica atrás dos botões: clicar em qualquer parte livre do cartão copia o código
            Item {
                anchors.fill: parent
                anchors.rightMargin: actions.width + 14
                HoverHandler { id: hover; cursorShape: Qt.PointingHandCursor }
                TapHandler { onTapped: card.copy() }
            }
            RowLayout {
                anchors.left: parent.left
                anchors.right: actions.left
                anchors.leftMargin: 16
                anchors.rightMargin: 12
                anchors.verticalCenter: parent.verticalCenter
                spacing: 12
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 2
                    RowLayout {
                        spacing: 6
                        Text { Layout.maximumWidth: card.width * 0.4; text: card.issuer || card.account; color: Theme.text; font.pixelSize: Theme.fontBody; font.weight: Font.DemiBold; elide: Text.ElideRight; textFormat: Text.PlainText }
                        Glyph { visible: card.favorite; name: "star-on"; size: 14; color: Theme.accent }
                    }
                    Text { Layout.fillWidth: true; visible: text !== ""; text: [card.issuer ? card.account : "", card.group].filter(s => s !== "").join("  ·  "); color: Theme.subtext; font.pixelSize: Theme.fontCaption; elide: Text.ElideRight; textFormat: Text.PlainText }
                }
                Text {
                    text: card.code
                    color: Theme.text
                    font.pixelSize: 24
                    font.weight: Font.DemiBold
                    font.features: ({ "tnum": 1 })
                }
            }
            Row {
                id: actions
                anchors.right: parent.right
                anchors.rightMargin: 10
                anchors.verticalCenter: parent.verticalCenter
                spacing: 4
                CountdownRing { visible: !card.isCounter; seconds: card.secondsLeft; period: card.period }
                IconButton { visible: card.isCounter; icon: "refresh"; accessibleName: qsTr("Gerar o próximo código"); onClicked: codes.nextCounter(card.uid) }
                IconButton { icon: "copy"; accessibleName: qsTr("Copiar código de %1").arg(card.issuer); onClicked: card.copy() }
                IconButton {
                    id: more
                    icon: "more"
                    accessibleName: qsTr("Mais opções de %1").arg(card.issuer)
                    onClicked: menu.popup(more, more.width - Theme.menuWidth, more.height + 4)
                    GlassMenu {
                        id: menu
                        GlassMenuItem { text: card.favorite ? qsTr("Tirar dos favoritos") : qsTr("Marcar como favorito"); onTriggered: App.auth.setFavorite(card.uid, !card.favorite) }
                        GlassMenuItem { text: qsTr("Editar…"); onTriggered: page.editRequested(card.uid) }
                        GlassMenuItem { text: qsTr("Mostrar QR Code…"); onTriggered: page.qrRequested(card.uid, card.issuer || card.account) }
                        GlassMenuSeparator {}
                        GlassMenuItem { text: qsTr("Remover…"); onTriggered: page.removeRequested(card.uid, card.issuer || card.account) }
                    }
                }
            }
        }
    }
}
