// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Layouts
import PVault
import Perspicio.UI

// Um item do cofre de senhas. A senha só é lida do cofre quando a pessoa pede para ver ou copiar.
PageScroll {
    id: page
    property string uid
    readonly property Session vault: App.passwords
    readonly property var entry: vault.revision > 0 ? vault.entry(uid) : ({})   // relê a cada mudança do cofre
    property string shownPassword
    signal editRequested()
    signal eraseRequested()

    onUidChanged: { shownPassword = ""; contentY = 0 }
    onEntryChanged: shownPassword = ""

    component Card: Rectangle {
        default property alias rows: column.data
        width: parent.width
        height: column.implicitHeight
        radius: Theme.menuRadius
        color: Theme.fieldBg
        ColumnLayout { id: column; width: parent.width; spacing: 0 }
    }
    component Line: Separator { Layout.fillWidth: true; Layout.leftMargin: 14; Layout.rightMargin: 14 }

    RowLayout {
        width: parent.width
        height: 44
        spacing: 4
        Text {
            Layout.fillWidth: true
            text: page.entry.title || qsTr("Sem título")
            color: Theme.text
            font.pixelSize: Theme.fontHeader
            font.weight: Font.DemiBold
            elide: Text.ElideRight
            textFormat: Text.PlainText
            Accessible.role: Accessible.Heading
        }
        IconButton {
            visible: !page.entry.trashed
            icon: page.entry.favorite ? "star-on" : "star"
            iconColor: page.entry.favorite ? Theme.accent : Theme.text
            accessibleName: page.entry.favorite ? qsTr("Tirar dos favoritos") : qsTr("Marcar como favorito")
            onClicked: page.vault.setFavorite(page.uid, !page.entry.favorite)
        }
        IconButton { visible: !page.entry.trashed; icon: "edit"; accessibleName: qsTr("Editar"); onClicked: page.editRequested() }
        IconButton {
            id: more
            icon: "more"
            accessibleName: qsTr("Mais opções do item")
            onClicked: menu.popup(more, more.width - Theme.menuWidth, more.height + 4)
            GlassMenu {
                id: menu
                GlassMenuItem { visible: page.entry.hasOtp === true && !page.entry.trashed; enabled: App.auth.unlocked; text: qsTr("Mover 2FA para o Autenticador"); onTriggered: App.moveOtpToAuth(page.uid) }
                GlassMenuItem { visible: !page.entry.trashed; text: qsTr("Mover para a lixeira"); onTriggered: page.vault.moveToTrash(page.uid) }
                GlassMenuItem { visible: page.entry.trashed === true; text: qsTr("Restaurar"); onTriggered: page.vault.restore(page.uid) }
                GlassMenuItem { visible: page.entry.trashed === true; text: qsTr("Excluir para sempre…"); onTriggered: page.eraseRequested() }
            }
        }
    }

    Card {
        visible: !page.entry.note
        FieldRow {
            label: qsTr("Usuário")
            value: page.entry.username || "—"
            IconButton { visible: !!page.entry.username; icon: "copy"; accessibleName: qsTr("Copiar usuário"); onClicked: App.copyText(page.entry.username, qsTr("Usuário copiado")) }
        }
        Line {}
        FieldRow {
            label: qsTr("Senha")
            value: !page.entry.hasPassword ? "—" : page.shownPassword !== "" ? page.shownPassword : "●●●●●●●●●●"
            monospace: page.shownPassword !== ""
            IconButton {
                visible: page.entry.hasPassword === true
                icon: page.shownPassword !== "" ? "eye-off" : "eye"
                accessibleName: page.shownPassword !== "" ? qsTr("Esconder senha") : qsTr("Mostrar senha")
                onClicked: page.shownPassword = page.shownPassword !== "" ? "" : page.vault.password(page.uid)
            }
            IconButton { objectName: "copyPassword"; visible: page.entry.hasPassword === true; icon: "copy"; accessibleName: qsTr("Copiar senha"); onClicked: App.copySecret(page.vault.password(page.uid), qsTr("Senha copiada")) }
        }
        Line { visible: !!page.entry.url }
        FieldRow {
            visible: !!page.entry.url
            label: qsTr("Endereço")
            value: page.entry.url || ""
            IconButton { icon: "globe"; accessibleName: qsTr("Abrir no navegador"); onClicked: App.openUrl(page.entry.url) }
            IconButton { icon: "copy"; accessibleName: qsTr("Copiar endereço"); onClicked: App.copyText(page.entry.url, qsTr("Endereço copiado")) }
        }
        // 2FA que veio junto de um cofre KeePass
        Repeater {
            model: OtpModel { id: codes; session: page.entry.hasOtp ? App.passwords : null; only: page.uid; active: page.visible && page.entry.hasOtp === true }
            delegate: FieldRow {
                id: otp
                required property string code
                required property int secondsLeft
                required property int period
                required property bool isCounter
                label: qsTr("Código de verificação")
                value: otp.code
                monospace: true
                CountdownRing { visible: !otp.isCounter; seconds: otp.secondsLeft; period: otp.period }
                IconButton { visible: otp.isCounter; icon: "refresh"; accessibleName: qsTr("Gerar o próximo código"); onClicked: codes.nextCounter(page.uid) }
                IconButton { icon: "copy"; accessibleName: qsTr("Copiar código"); onClicked: App.copySecret(codes.code(page.uid), qsTr("Código copiado")) }
            }
        }
    }

    Card {
        visible: !!page.entry.notes
        FieldRow {
            label: page.entry.note ? qsTr("Nota") : qsTr("Observações")
            value: page.entry.notes || ""
            IconButton { icon: "copy"; accessibleName: qsTr("Copiar nota"); onClicked: App.copySecret(page.entry.notes, qsTr("Nota copiada")) }
        }
    }

    Card {
        visible: (page.entry.fields ?? []).length > 0
        Repeater {
            model: page.entry.fields ?? []
            delegate: FieldRow {
                id: field
                required property var modelData
                required property int index
                property bool shown: false
                label: field.modelData.name
                value: !field.modelData.secret ? field.modelData.value : field.shown ? page.vault.fieldValue(page.uid, field.index) : "●●●●●●"
                IconButton { visible: field.modelData.secret; icon: field.shown ? "eye-off" : "eye"; accessibleName: field.shown ? qsTr("Esconder") : qsTr("Mostrar"); onClicked: field.shown = !field.shown }
                IconButton { icon: "copy"; accessibleName: qsTr("Copiar %1").arg(field.modelData.name); onClicked: App.copySecret(page.vault.fieldValue(page.uid, field.index), qsTr("%1 copiado").arg(field.modelData.name)) }
            }
        }
    }

    Text {
        width: parent.width
        leftPadding: 14
        text: [page.entry.group, page.entry.modified ? qsTr("alterado em %1").arg(page.entry.modified) : "",
               page.entry.attachments === 1 ? qsTr("1 anexo (preservado; abra no KeePassXC)") : page.entry.attachments > 1 ? qsTr("%1 anexos (preservados; abra no KeePassXC)").arg(page.entry.attachments) : ""].filter(s => !!s).join("  ·  ")
        color: Theme.subtext
        font.pixelSize: Theme.fontCaption
        wrapMode: Text.Wrap
        textFormat: Text.PlainText
    }
}
