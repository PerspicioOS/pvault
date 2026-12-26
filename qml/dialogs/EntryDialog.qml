// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import PVault
import Perspicio.UI

// Criar ou editar uma senha ou nota. Só fecha depois que o cofre foi gravado.
GlassDialog {
    id: dlg
    property string uid
    property bool note: false
    property string groupUid
    signal generateRequested()
    function useGenerated(text) { if (contentItem.item) contentItem.item.setPassword(text) }

    function create(isNote, group) { uid = ""; note = isNote; groupUid = group; open() }
    function edit(id) {
        const e = App.passwords.entry(id)
        uid = id; note = e.note === true; groupUid = e.groupUid ?? ""
        open()
    }

    Connections {
        target: App.passwords
        enabled: dlg.visible
        function onSaved() { dlg.close() }
    }

    width: Math.min(parent ? parent.width - 48 : 460, 460)
    closePolicy: Popup.CloseOnEscape          // um clique fora não descarta o que foi digitado
    // O conteúdo só existe com a janelinha aberta: ao fechar, os textos digitados vão junto
    contentItem: Loader {
        active: dlg.visible
        sourceComponent: ColumnLayout {
            id: form
            readonly property var entry: dlg.uid !== "" ? App.passwords.entry(dlg.uid) : ({})
            function setPassword(text) { password.text = text; password.revealed = true }
            function submit() {
                if (title.text.trim() === "") { title.forceActiveFocus(); return }
                if (App.passwords.saving) return
                App.passwords.save({ uid: dlg.uid, note: dlg.note, title: title.text, username: username.text, password: password.text, url: url.text, notes: notes.text, groupUid: category.value })
            }
            spacing: 10
            Component.onCompleted: { if (dlg.uid !== "") password.text = App.passwords.password(dlg.uid); title.forceActiveFocus() }

            DialogTitle { text: dlg.uid === "" ? (dlg.note ? qsTr("Nova nota segura") : qsTr("Nova senha")) : qsTr("Editar") }
            GlassTextField { id: title; objectName: "entryTitle"; Layout.fillWidth: true; placeholderText: qsTr("Título"); text: form.entry.title ?? ""; onAccepted: form.submit() }
            GlassTextField { id: username; objectName: "entryUser"; Layout.fillWidth: true; visible: !dlg.note; placeholderText: qsTr("Usuário ou e-mail"); text: form.entry.username ?? ""; onAccepted: form.submit(); inputMethodHints: Qt.ImhNoAutoUppercase }
            SecretField {
                id: password
                objectName: "entryPassword"
                Layout.fillWidth: true
                visible: !dlg.note
                placeholderText: qsTr("Senha")
                extraRight: 36
                onAccepted: form.submit()
                IconButton { anchors.right: parent.right; anchors.rightMargin: 40; anchors.verticalCenter: parent.verticalCenter; icon: "dice"; accessibleName: qsTr("Gerar uma senha"); onClicked: dlg.generateRequested() }
            }
            GlassTextField { id: url; objectName: "entryUrl"; Layout.fillWidth: true; visible: !dlg.note; placeholderText: qsTr("Endereço do site"); text: form.entry.url ?? ""; onAccepted: form.submit(); inputMethodHints: Qt.ImhUrlCharactersOnly }
            NotesArea { id: notes; Layout.fillWidth: true; implicitHeight: dlg.note ? 220 : 96; placeholderText: dlg.note ? qsTr("Escreva aqui") : qsTr("Observações"); text: form.entry.notes ?? "" }
            RowLayout {
                visible: category.options.length > 1
                Layout.fillWidth: true
                Text { Layout.fillWidth: true; text: qsTr("Categoria"); color: Theme.subtext; font.pixelSize: Theme.fontSmall }
                OptionSelector {
                    id: category
                    options: [{ value: "", text: qsTr("Sem categoria") }].concat(App.passwords.groups.map(g => ({ value: g.uid, text: g.path })))
                    value: dlg.groupUid
                    onActivated: v => value = v
                }
            }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                Layout.topMargin: 4
                spacing: 8
                PillButton { text: qsTr("Cancelar"); onClicked: dlg.close() }
                ActionButton { objectName: "entrySave"; available: !App.passwords.saving; text: qsTr("Salvar"); primary: true; onClicked: form.submit() }
            }
        }
    }
}
