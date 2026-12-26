// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import PVault
import Perspicio.UI

GlassWindow {
    id: win

    property string page: "all"                  // all, favorites, notes, trash, codes ou o UUID de uma categoria
    readonly property bool onCodes: page === "codes"
    readonly property Session session: onCodes ? App.auth : App.passwords
    readonly property var groups: App.passwords.groups
    readonly property bool modalOpen: entryDialog.opened || otpDialog.opened || generator.opened || importer.opened || exporter.opened || qr.opened
        || password.opened || restore.opened || backups.opened || removedCodes.opened || error.opened || confirm.opened || groupName.opened || conflict.opened || opened.opened || picker.opened || about.opened
    readonly property real glassAlpha: Theme.blur && Settings.blur ? Settings.opacity / 100 : Math.max(0.95, Settings.opacity / 100)
    readonly property string pageTitle: ({ all: qsTr("Todas as senhas"), favorites: qsTr("Favoritos"), notes: qsTr("Notas seguras"), trash: qsTr("Lixeira"), codes: qsTr("Autenticador") })[page]
        ?? (groups.find(g => g.uid === page) ?? { path: "" }).path

    visible: true
    width: 1000
    height: 660
    minimumWidth: 760
    minimumHeight: 520
    title: "PVault"
    frameColor: Qt.rgba(Theme.windowBg.r, Theme.windowBg.g, Theme.windowBg.b, glassAlpha)

    Binding { target: Theme; property: "scheme"; value: Settings.theme }
    Binding { target: Theme; property: "reduceTransparency"; value: !Settings.blur }

    function go(p) { searchField.clear(); page = p }
    onGroupsChanged: if (App.passwords.unlocked && pageTitle === "") page = "all"

    function add() {
        if (!session.unlocked) return
        if (onCodes) otpDialog.create()
        else entryDialog.create(page === "notes", isGroup(page) ? page : "")
    }
    function isGroup(p) { return groups.some(g => g.uid === p) }
    function ask(title, message, button, danger, action) {
        confirm.action = action
        confirm.danger = danger
        confirm.openWith(title, message, button)
    }
    function askDemanding(message, action) { ask(qsTr("Abrir mesmo assim?"), message + " " + qsTr("Continue só se você confia na origem dele."), qsTr("Continuar"), true, action) }
    function askWeak(action) {
        ask(qsTr("Usar uma senha fraca?"), qsTr("Esta senha é fácil de adivinhar. Se alguém copiar o arquivo do cofre, pode descobri-la em pouco tempo e ler tudo. Quatro ou mais palavras sorteadas, sem relação entre si, protegem bem melhor."),
            qsTr("Usar assim mesmo"), true, action)
    }
    // Um seletor para todos os usos: o que fazer com a escolha vem em "then"
    function pick(options, then) {
        picker.mode = options.mode ?? PFileDialog.Open
        picker.title = options.title
        picker.acceptText = options.accept ?? ""
        picker.multiple = options.multiple ?? false
        picker.nameFilters = options.filters ?? []
        picker.currentFilter = 0
        picker.fileName = options.fileName ?? ""
        picker.defaultSuffix = options.suffix ?? ""
        picker.then = then
        picker.openAt(App.downloads)
    }
    function chooseImport() {
        pick({ title: qsTr("Importar"), accept: qsTr("Importar"), multiple: true,
               filters: [qsTr("Todos os formatos (*.kdbx *.json *.csv *.zip *.2fas *.txt *.png *.jpg *.jpeg *.webp *.bmp)"), qsTr("Todos os arquivos (*)")] },
             files => App.importer.loadFiles(files))
    }
    function chooseQrImage() {
        pick({ title: qsTr("Imagem com QR Code"), multiple: true, filters: [qsTr("Imagens (*.png *.jpg *.jpeg *.webp *.bmp)"), qsTr("Todos os arquivos (*)")] },
             files => App.importer.loadFiles(files))
    }
    function chooseVault(session) {
        pick({ title: session.kind === "auth" ? qsTr("Abrir cofre de autenticação") : qsTr("Abrir cofre de senhas"), filters: [qsTr("Cofres KeePass (*.kdbx)"), qsTr("Todos os arquivos (*)")] },
             files => session.useFile(files[0]))
    }
    function showBackups(session) {
        backups.session = session
        backups.rows = session.backups().map(b => ({ id: b.path, text: b.when, detail: b.size }))
        backups.open()
    }
    function closeDialogs() {
        for (const d of [entryDialog, otpDialog, generator, importer, exporter, qr, password, restore, backups, removedCodes, confirm, groupName, conflict, picker]) d.close()
    }

    Connections {
        target: App
        function onNotify(message) { toast.show(message) }
        function onFailed(title, message) { if (!password.opened && !restore.opened) error.show(title, message) }
        function onExported(message, warnings) {
            toast.show(message)
            if (warnings.length > 0) error.show(qsTr("Exportado, com ressalvas"), warnings.join("\n"))
        }
        function onUrlHasCredentials(host, cleanUrl) {
            win.ask(qsTr("Este endereço leva uma senha junto"),
                    qsTr("O endereço salvo para %1 contém um usuário, uma senha ou um código de acesso, que ficariam no histórico do navegador. O PVault pode abrir só o site, sem essa parte.").arg(host),
                    qsTr("Abrir só o site"), false, () => App.openUrl(cleanUrl))
        }
        function onOpenRequested(path) {
            if (win.modalOpen) { toast.show(qsTr("Feche a janelinha aberta antes de abrir outro arquivo")); return }
            if (path.toLowerCase().endsWith(".kdbx")) { opened.path = path; opened.open() }
            else App.importer.loadFiles([path])
        }
    }
    Connections {
        target: App.importer
        function onFinished(message, toAuth) { win.go(toAuth ? "codes" : "all"); toast.show(message) }
        function onDemanding(message) { win.askDemanding(message, () => importer.submit(true)) }
    }
    component SessionWatch: Connections {
        required property Session watched
        target: watched
        function onConflict() { conflict.session = watched; conflict.open() }
        // Bloqueou: nada do cofre continua na tela
        function onStateChanged() { if (!watched.unlocked && (win.session === watched || win.modalOpen)) win.closeDialogs() }
    }
    SessionWatch { watched: App.passwords }
    Connections {
        target: App.passwords
        function onSaved(uid) { if (uid !== "" && entries.item) entries.item.select(uid) }   // mostra o item recém-criado
        function onGroupAdded(uid) { win.go(uid) }
    }
    SessionWatch { watched: App.auth }

    RowLayout {
        anchors.fill: parent
        spacing: 0
        // Os botões da Perspicio UI não retêm o clique: com o conteúdo ativo, clicar num botão de
        // um diálogo também acionaria o que está atrás dele
        enabled: !win.modalOpen

        Sidebar {
            id: sidebar
            title: "PVault"
            cornerRadius: win.innerCornerRadius
            Layout.preferredWidth: Theme.sidebarWidth
            Layout.fillHeight: true

            component Section: SidebarItem {
                id: item
                property string key
                property string glyph
                iconSource: "image://glyph/" + glyph + "/" + Theme.text.toString().slice(-6)
                current: win.page === item.key
                onClicked: win.go(item.key)
            }
            component LockMark: Glyph { anchors.verticalCenter: parent ? parent.verticalCenter : undefined; name: "lock"; size: 15; color: Theme.subtext }

            Section { key: "codes"; glyph: "code"; text: qsTr("Autenticador"); LockMark { visible: !App.auth.unlocked } }
            Section { key: "all"; glyph: "key"; text: qsTr("Todas as senhas"); LockMark { visible: !App.passwords.unlocked } }
            Section { visible: App.passwords.unlocked; key: "favorites"; glyph: "star"; text: qsTr("Favoritos") }
            Section { visible: App.passwords.unlocked; key: "notes"; glyph: "note"; text: qsTr("Notas seguras") }
            Section { visible: App.passwords.unlocked; key: "trash"; glyph: "trash"; text: qsTr("Lixeira") }

            Item {
                visible: App.passwords.unlocked
                width: parent.width
                height: Theme.sidebarSectionHeight + 4
                SidebarSection { text: qsTr("Categorias") }
                IconButton { anchors.right: parent.right; anchors.bottom: parent.bottom; icon: "add"; accessibleName: qsTr("Nova categoria"); onClicked: { groupName.uid = ""; groupName.openWith(qsTr("Nova categoria"), "", qsTr("Criar"), true) } }
            }
            ListView {
                visible: App.passwords.unlocked
                width: parent.width
                height: Math.max(0, sidebar.height - Theme.toolbarHeight - 20 - 5 * (Theme.sidebarItemHeight + 2) - Theme.sidebarSectionHeight - 6)
                clip: true
                spacing: 2
                boundsBehavior: Flickable.StopAtBounds
                model: win.groups
                delegate: Section {
                    id: group
                    required property var modelData
                    width: ListView.view.width
                    key: modelData.uid
                    glyph: "folder"
                    text: "   ".repeat(modelData.depth) + modelData.name
                    Text { anchors.verticalCenter: parent ? parent.verticalCenter : undefined; text: group.modelData.count || ""; color: Theme.subtext; font.pixelSize: Theme.fontCaption }
                    TapHandler { acceptedButtons: Qt.RightButton; onTapped: groupMenu.popup() }
                    GlassMenu {
                        id: groupMenu
                        GlassMenuItem { text: qsTr("Renomear…"); onTriggered: { groupName.uid = group.key; groupName.openWith(qsTr("Renomear categoria"), group.modelData.name, qsTr("Renomear"), true) } }
                        GlassMenuItem {
                            text: qsTr("Remover categoria…")
                            onTriggered: win.ask(qsTr("Remover “%1”?").arg(group.modelData.name), qsTr("Os itens não são apagados: ficam sem categoria."), qsTr("Remover"), true, () => App.passwords.removeGroup(group.key))
                        }
                    }
                }
            }
        }

        ColumnLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 0

            TitleBar {
                id: titleBar
                leftMargin: 18
                Text {
                    Layout.fillWidth: true
                    text: win.session.unlocked ? win.pageTitle : win.onCodes ? qsTr("Autenticador") : qsTr("Senhas")
                    color: Theme.text
                    font.pixelSize: Theme.fontTitle
                    font.weight: Font.DemiBold
                    elide: Text.ElideRight
                    Accessible.role: Accessible.Heading
                }
                SearchField {
                    id: searchField
                    objectName: "search"
                    visible: win.session.unlocked
                    placeholderText: win.onCodes ? qsTr("Pesquisar contas") : qsTr("Pesquisar")
                    Layout.preferredWidth: Math.min(240, titleBar.width * 0.34)
                    Keys.onEscapePressed: clear()
                }
                IconButton { objectName: "addButton"; visible: win.session.unlocked && win.page !== "trash"; icon: "add"; accessibleName: win.onCodes ? qsTr("Adicionar conta") : win.page === "notes" ? qsTr("Nova nota") : qsTr("Nova senha"); onClicked: win.add() }
                IconButton { visible: win.session.unlocked; icon: "lock"; accessibleName: qsTr("Bloquear"); onClicked: win.session.lock() }
                IconButton {
                    id: menuButton
                    icon: "more"
                    accessibleName: qsTr("Menu")
                    onClicked: mainMenu.popup(menuButton, menuButton.width - Theme.menuWidth, menuButton.height + 4)
                }
            }

            Item {
                Layout.fillWidth: true
                Layout.fillHeight: true
                component Unlock: UnlockPage {
                    anchors.fill: parent
                    onOpenExistingRequested: win.chooseVault(session)
                    onKeyFileRequested: win.pick({ title: qsTr("Arquivo-chave"), filters: [qsTr("Arquivos-chave (*.keyx *.key)"), qsTr("Todos os arquivos (*)")] }, files => session.setKeyFile(files[0]))
                    onBackupsRequested: win.showBackups(session)
                    onWeakRequested: action => win.askWeak(action)
                    onDemandingRequested: (message, action) => win.askDemanding(message, action)
                }
                Unlock { session: App.passwords; visible: !win.onCodes && !App.passwords.unlocked }
                Unlock { session: App.auth; visible: win.onCodes && !App.auth.unlocked }
                Loader {
                    id: entries
                    anchors.fill: parent
                    active: App.passwords.unlocked
                    visible: !win.onCodes
                    sourceComponent: EntriesPage {
                        section: win.onCodes ? "all" : win.page
                        search: win.onCodes ? "" : searchField.text
                        onNewRequested: win.add()
                        onEditRequested: uid => entryDialog.edit(uid)
                        onEraseRequested: uid => win.ask(qsTr("Excluir para sempre?"), qsTr("Este item não poderá ser recuperado, a não ser por um backup."), qsTr("Excluir"), true, () => App.passwords.removeForever(uid))
                    }
                }
                Loader {
                    anchors.fill: parent
                    active: App.auth.unlocked && win.onCodes
                    sourceComponent: CodesPage {
                        search: searchField.text
                        onNewRequested: win.add()
                        onEditRequested: uid => otpDialog.edit(uid)
                        onRemoveRequested: (uid, name) => win.ask(qsTr("Remover %1?").arg(name), qsTr("Antes, desative a verificação em duas etapas no site ou confira se você tem outro meio de entrar. A conta vai para a lista de removidas e pode ser restaurada."), qsTr("Remover"), true, () => App.auth.moveToTrash(uid))
                        onQrRequested: (uid, name) => qr.openWith(name, qsTr("Leia com outro autenticador para ter o mesmo código nele. Não mostre este código a ninguém."), [App.accountQr(uid)])
                    }
                }
            }
        }
    }

    GlassMenu {
        id: mainMenu
        GlassMenuItem { text: qsTr("Nova senha"); visible: App.passwords.unlocked; onTriggered: { if (win.onCodes || win.page === "trash") win.go("all"); entryDialog.create(false, win.isGroup(win.page) ? win.page : "") } }
        GlassMenuItem { text: qsTr("Nova nota segura"); visible: App.passwords.unlocked; onTriggered: { if (win.onCodes || win.page === "trash") win.go("all"); entryDialog.create(true, win.isGroup(win.page) ? win.page : "") } }
        GlassMenuItem { text: qsTr("Gerador de senhas…"); onTriggered: generator.openWith(false) }
        GlassMenuSeparator {}
        GlassMenuItem { text: qsTr("Importar…"); onTriggered: win.chooseImport() }
        GlassMenuItem { text: qsTr("Exportar…"); enabled: App.passwords.unlocked || App.auth.unlocked; onTriggered: exporter.openFor(win.session.unlocked ? win.session.kind : win.onCodes ? "passwords" : "auth") }
        GlassMenuItem {
            text: qsTr("Contas removidas…")
            visible: win.onCodes && App.auth.unlocked
            onTriggered: removedCodes.open()
        }
        GlassMenuItem { text: qsTr("Esvaziar lixeira…"); visible: win.page === "trash" && App.passwords.unlocked; onTriggered: win.ask(qsTr("Esvaziar a lixeira?"), qsTr("Os itens não poderão ser recuperados, a não ser por um backup."), qsTr("Esvaziar"), true, () => App.passwords.emptyTrash()) }
        GlassMenuSeparator {}
        GlassMenuItem { text: qsTr("Bloquear tudo"); enabled: App.passwords.unlocked || App.auth.unlocked; onTriggered: App.lockAll() }
        GlassMenuItem { text: qsTr("Configurações…"); onTriggered: win.openSettings("security") }
        GlassMenuItem { text: qsTr("Sobre o PVault"); onTriggered: about.open() }
        GlassMenuItem { text: qsTr("Sair"); onTriggered: win.close() }
    }

    component Cmd: Shortcut { enabled: !win.modalOpen; context: Qt.WindowShortcut }
    Cmd { sequence: "Ctrl+F"; onActivated: { searchField.forceActiveFocus(); searchField.selectAll() } }
    Cmd { sequence: "Ctrl+N"; onActivated: win.add() }
    Cmd { sequence: "Ctrl+G"; onActivated: generator.openWith(false) }
    Cmd { sequence: "Ctrl+I"; onActivated: win.chooseImport() }
    Cmd { sequence: "Ctrl+,"; onActivated: win.openSettings("security") }
    Cmd { sequence: "Ctrl+Q"; onActivated: win.close() }
    Shortcut { sequence: "Ctrl+L"; context: Qt.ApplicationShortcut; onActivated: App.lockAll() }

    // ---------- Configurações ----------
    function openSettings(page) {
        settingsLoader.active = true
        settingsLoader.item.page = page
        settingsLoader.item.show()
        settingsLoader.item.requestActivate()
    }
    Loader {
        id: settingsLoader
        active: false
        sourceComponent: SettingsWindow {
            transientParent: win
            // Estes diálogos aparecem na janela principal
            onPasswordRequested: s => { win.raise(); win.requestActivate(); password.openFor(s) }
            onBackupsRequested: s => { win.raise(); win.requestActivate(); win.showBackups(s) }
            onOpenRequested: s => { win.raise(); win.requestActivate(); win.chooseVault(s) }
        }
    }
    onClosing: if (settingsLoader.item) settingsLoader.item.close()

    // ---------- Diálogos ----------
    EntryDialog { id: entryDialog; onGenerateRequested: generator.openWith(true) }
    OtpDialog { id: otpDialog; onDoubted: (message, action) => win.ask(qsTr("Salvar assim mesmo?"), message, qsTr("Salvar"), false, action); onImageRequested: win.chooseQrImage(); onClipboardRequested: App.importer.loadClipboard() }
    ImportDialog { id: importer; onKeyFileRequested: win.pick({ title: qsTr("Arquivo-chave") }, files => importer.keyFile = files[0]) }
    ExportDialog {
        id: exporter
        onFileRequested: (suffix, fileName) => win.pick({ mode: PFileDialog.Save, title: qsTr("Exportar para"), suffix: suffix, fileName: fileName }, files => exporter.fileChosen(files[0]))
        onGoogleShown: (images, skipped) => {
            const extra = skipped === 0 ? "" : skipped === 1 ? qsTr("\n1 conta ficou de fora: o Google Authenticator só aceita códigos de 6 ou 8 dígitos que trocam a cada 30 segundos.") : qsTr("\n%1 contas ficaram de fora: o Google Authenticator só aceita códigos de 6 ou 8 dígitos que trocam a cada 30 segundos.").arg(skipped)
            if (images.length === 0) error.show(qsTr("Nenhuma conta para mostrar"), extra.trim())
            else qr.openWith(qsTr("Google Authenticator"), qsTr("No celular: Transferir contas › Importar contas › Ler QR Code.") + extra, images)
        }
    }
    GeneratorDialog { id: generator; onChosen: text => entryDialog.useGenerated(text) }
    QrDialog { id: qr }
    PasswordDialog { id: password; onWeakRequested: action => win.askWeak(action) }
    RestoreDialog { id: restore; onDemandingRequested: (message, action) => win.askDemanding(message, action) }
    ListDialog {
        id: backups
        property Session session: App.passwords
        title: session.kind === "auth" ? qsTr("Backups da autenticação") : qsTr("Backups das senhas")
        message: qsTr("Restaurar troca o cofre atual pela cópia escolhida, depois de conferir a senha dela. O atual também vira backup.")
        emptyText: qsTr("Ainda não há backups. O primeiro é feito quando um cofre já existente é alterado.")
        actionText: qsTr("Restaurar…")
        onChosen: (id, text) => { const s = session; close(); restore.openFor(s, id, text) }
    }
    ListDialog {
        id: removedCodes
        title: qsTr("Contas removidas")
        emptyText: qsTr("Nenhuma conta removida.")
        actionText: qsTr("Restaurar")
        rows: opened ? App.auth.removed : []
        onChosen: id => App.auth.restore(id)
    }
    TextInputDialog {
        id: groupName
        property string uid
        placeholderText: qsTr("Nome da categoria")
        onSubmitted: value => { if (uid !== "") App.passwords.renameGroup(uid, value); else App.passwords.addGroup(value) }
    }
    ConfirmDialog { id: confirm; property var action: null; onConfirmed: { const a = action; action = null; if (a) a() } }
    ConfirmDialog {
        id: conflict
        property Session session: App.passwords
        title: qsTr("O cofre mudou em outro programa")
        message: qsTr("O arquivo foi alterado depois que você o abriu. Para não perder nada, escolha: manter a sua versão (a outra fica guardada nos backups) ou abrir a versão do arquivo (a sua última mudança não é salva).")
        confirmText: qsTr("Manter a minha")
        cancelText: qsTr("Abrir a do arquivo")
        danger: false
        closePolicy: Popup.NoAutoClose
        onConfirmed: session.resolveConflict(true)
        onCanceled: session.resolveConflict(false)
    }
    // pvault arquivo.kdbx
    GlassDialog {
        id: opened
        property string path
        contentItem: ColumnLayout {
            spacing: 12
            DialogTitle { text: opened.path.split("/").pop() }
            DialogText { text: qsTr("Este é um cofre KeePass. Você pode usá-lo diretamente, no lugar do cofre atual (que continua no disco), ou copiar os itens dele para os seus cofres.") }
            PillButton { Layout.fillWidth: true; text: qsTr("Usar como cofre de senhas"); onClicked: { opened.close(); if (App.passwords.useFile(opened.path)) win.go("all") } }
            PillButton { Layout.fillWidth: true; text: qsTr("Usar como cofre de autenticação"); onClicked: { opened.close(); if (App.auth.useFile(opened.path)) win.go("codes") } }
            PillButton { Layout.fillWidth: true; text: qsTr("Importar os itens…"); onClicked: { opened.close(); App.importer.loadFiles([opened.path]) } }
            PillButton { Layout.alignment: Qt.AlignRight; text: qsTr("Cancelar"); onClicked: opened.close() }
        }
    }
    AboutDialog {
        id: about
        appName: "PVault"
        version: App.version
        iconSource: "qrc:/pvault/icons/pvault.svg"
        description: qsTr("Senhas, códigos de verificação e notas seguras do Perspicio OS")
        details: qsTr("Software livre · Licença MIT\nFunciona sem internet: sem contas, sem nuvem, sem telemetria.")
    }
    PFileDialog {
        id: picker
        property var then: null
        onAccepted: { const f = selectedFiles, t = then; then = null; if (t) t(f) }
        onRejected: then = null
    }
    ErrorDialog { id: error }

    DropArea {
        id: drop
        anchors.fill: parent
        keys: ["text/uri-list"]
        enabled: !win.modalOpen
        onDropped: event => {
            const files = event.urls.map(u => u.toString()).filter(u => u.startsWith("file:")).map(u => decodeURIComponent(u.replace(/^file:\/\//, "")))
            if (files.length === 0) return
            event.accept(Qt.CopyAction)
            App.importer.loadFiles(files)
        }
    }
    Rectangle {
        anchors.fill: parent
        anchors.margins: 10
        visible: drop.containsDrag
        z: 90
        radius: Theme.dialogRadius
        color: Theme.menuBg
        border.color: Theme.accent
        border.width: 2
        Text { anchors.centerIn: parent; text: qsTr("Solte aqui para importar"); color: Theme.text; font.pixelSize: Theme.fontTitle }
    }
    Toast {
        id: toast
        parent: Overlay.overlay          // visível também com um diálogo aberto
        anchors.horizontalCenter: parent ? parent.horizontalCenter : undefined
        anchors.bottom: parent ? parent.bottom : undefined
        anchors.bottomMargin: 30
        z: 1000
    }
}
