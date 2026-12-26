// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import PVault
import Perspicio.UI

// Lista à esquerda e o item escolhido à direita
Item {
    id: page
    property string section: "all"
    property string search
    property string current                      // uid
    signal editRequested(string uid)
    signal newRequested()
    signal eraseRequested(string uid)

    function select(uid) { current = uid }
    onSectionChanged: current = ""

    EntryModel {
        id: entries
        session: App.passwords
        section: page.section
        search: page.search
        onCountChanged: if (page.current !== "" && indexOf(page.current) < 0) page.current = ""
    }

    EmptyState {
        anchors.fill: parent
        visible: entries.count === 0
        iconSource: "image://glyph/" + (page.search !== "" ? "document" : page.section === "trash" ? "trash" : page.section === "notes" ? "note" : page.section === "favorites" ? "star" : "key") + "/" + Theme.subtext.toString().slice(-6)
        title: page.search !== "" ? qsTr("Nada encontrado") : page.section === "trash" ? qsTr("A lixeira está vazia") : page.section === "notes" ? qsTr("Nenhuma nota segura") : page.section === "favorites" ? qsTr("Nenhum favorito") : qsTr("Nenhuma senha aqui")
        message: page.search !== "" || page.section === "trash" ? "" : page.section === "favorites" ? qsTr("Marque a estrela de um item para encontrá-lo aqui.") : qsTr("Adicione o primeiro item ou importe do seu gerenciador atual pelo menu ⋯.")
        actionText: page.search !== "" || page.section === "trash" || page.section === "favorites" ? "" : page.section === "notes" ? qsTr("Nova nota") : qsTr("Nova senha")
        onActionTriggered: page.newRequested()
    }

    RowLayout {
        anchors.fill: parent
        spacing: 0
        visible: entries.count > 0

        ListView {
            id: list
            objectName: "entryList"
            Layout.preferredWidth: Math.max(230, Math.min(320, page.width * 0.4))
            Layout.fillHeight: true
            leftMargin: 10; rightMargin: 10; bottomMargin: 10
            clip: true
            spacing: 2
            model: entries
            boundsBehavior: Flickable.StopAtBounds
            activeFocusOnTab: true
            currentIndex: entries.count > 0 ? entries.indexOf(page.current) : -1
            Accessible.role: Accessible.List
            Accessible.name: qsTr("Itens")
            ScrollBar.vertical: ScrollBar {}
            Keys.onDownPressed: if (currentIndex + 1 < count) page.current = entries.uidAt(currentIndex + 1)
            Keys.onUpPressed: if (currentIndex > 0) page.current = entries.uidAt(currentIndex - 1)
            onCurrentIndexChanged: if (currentIndex >= 0) positionViewAtIndex(currentIndex, ListView.Contain)

            delegate: Rectangle {
                id: item
                required property string uid
                required property string title
                required property string subtitle
                required property bool note
                required property bool favorite
                required property bool hasOtp
                width: ListView.view.width - 20
                height: 54
                radius: Theme.itemRadius
                color: page.current === uid ? Theme.selected : hover.hovered ? Theme.hover : "transparent"
                Accessible.role: Accessible.ListItem
                Accessible.name: title + ", " + subtitle
                Accessible.selected: page.current === uid
                Accessible.onPressAction: page.current = uid

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 10
                    anchors.rightMargin: 10
                    spacing: 10
                    Rectangle {
                        implicitWidth: 34; implicitHeight: 34; radius: Theme.itemRadius
                        color: Theme.fieldBg
                        Glyph { visible: item.note; anchors.centerIn: parent; name: "note"; size: 18; color: Theme.subtext }
                        Text { visible: !item.note; anchors.centerIn: parent; text: item.title.charAt(0).toUpperCase(); color: Theme.subtext; font.pixelSize: Theme.fontLarge; font.weight: Font.DemiBold; textFormat: Text.PlainText }
                    }
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 1
                        Text { Layout.fillWidth: true; text: item.title; color: Theme.text; font.pixelSize: Theme.fontBody; elide: Text.ElideRight; textFormat: Text.PlainText }
                        Text { Layout.fillWidth: true; visible: text !== ""; text: item.subtitle; color: Theme.subtext; font.pixelSize: Theme.fontCaption; elide: Text.ElideRight; textFormat: Text.PlainText }
                    }
                    Glyph { visible: item.hasOtp; name: "code"; size: 15; color: Theme.subtext }
                    Glyph { visible: item.favorite; name: "star-on"; size: 15; color: Theme.accent }
                }
                Rectangle {
                    anchors.fill: parent
                    radius: parent.radius
                    color: "transparent"
                    border.width: Theme.focusRingWidth
                    border.color: Theme.accent
                    visible: list.activeFocus && page.current === item.uid
                }
                HoverHandler { id: hover; cursorShape: Qt.PointingHandCursor }
                TapHandler {
                    onTapped: { list.forceActiveFocus(); page.current = item.uid }
                    onDoubleTapped: if (page.section !== "trash") page.editRequested(item.uid)
                }
            }
        }
        Rectangle { Layout.fillHeight: true; Layout.bottomMargin: 14; implicitWidth: 1; color: Theme.border }

        Item {
            Layout.fillWidth: true
            Layout.fillHeight: true
            EmptyState { anchors.fill: parent; visible: page.current === ""; message: qsTr("Escolha um item da lista") }
            Loader {
                anchors.fill: parent
                active: page.current !== ""
                sourceComponent: EntryDetails {
                    uid: page.current
                    onEditRequested: page.editRequested(uid)
                    onEraseRequested: page.eraseRequested(uid)
                }
            }
        }
    }
}
