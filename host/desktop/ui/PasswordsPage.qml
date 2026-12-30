import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts

// The sites this person has passwords for.  A password is made when it is asked for, and shown or copied for a moment
Item {
    id: page
    required property var key
    required property var list
    required property var asked
    property bool here: false       // the seed is on this computer: there is no device
    property string renaming: ''
    property bool adding: false
    property string panel: ''       // 'backup' or 'move', in the place of the list
    readonly property bool working: list.busy || key.working
    readonly property bool ready: list.state === 'list'
    readonly property string wait: !key.working || here ? '' : key.phase === 'unlock' ? 'Enter the PIN on the device.'
        : key.phase === 'password' ? 'Approve it on the device.'
        : key.phase === 'earlier' ? 'This needs an earlier everyday key. Approve it on the device.'
        : key.phase === 'everyday' ? 'Approve it on the device.' : ''

    Connections {
        target: page.key
        function onChanged() { if (page.visible && page.list.state === 'nokey' && page.key.everyday) page.list.look() }
    }
    Connections {       // sent here by the program that shows the list
        target: page.asked
        property string last: ''
        function onChanged() {
            if (page.asked.errand === last) return
            last = page.asked.errand
            if (!last) return
            const todo = page.asked.todo
            page.panel = ''
            page.renaming = ''
            find.text = ''
            page.list.begin(todo.entry)
            site.text = todo.site
            login.text = todo.login
            device.checked = false
            page.adding = todo.do === 'add'
        }
    }
    readonly property string chosen: list.chosen
    onChosenChanged: if (chosen !== '') { adding = false; panel = ''; find.text = '' }

    FileDialog {
        id: save
        title: 'Where to save the copy'
        fileMode: FileDialog.SaveFile
        nameFilters: ['List of sites (*.sealed)']
        defaultSuffix: 'sealed'
        onAccepted: page.list.saveCopy(selectedFile)
    }
    FileDialog {
        id: open
        title: 'Open a copy'
        fileMode: FileDialog.OpenFiles
        nameFilters: ['Copies and photos (*.sealed *.pdf *.jpg *.jpeg *.png *.JPG *.JPEG *.PNG)', 'All files (*)']
        onAccepted: page.list.openCopy(selectedFiles)
    }
    FileDialog {
        id: paper
        title: 'Where to save the page to print'
        fileMode: FileDialog.SaveFile
        nameFilters: ['PDF (*.pdf)']
        defaultSuffix: 'pdf'
        onAccepted: page.list.printCopy(selectedFile)
    }
    FolderDialog {
        id: folder
        title: 'Where to keep a copy'
        onAccepted: page.list.keepCopies(selectedFolder)
    }
    FileDialog {
        id: exported
        title: 'The export of the old app'
        nameFilters: ['Exports (*.csv *.CSV *.txt)', 'All files (*)']
        onAccepted: { page.panel = ''; page.list.readExport(selectedFile) }
    }

    component Said: Text { textFormat: Text.PlainText; font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap; Layout.fillWidth: true }
    component Field: TextField {
        id: field
        Layout.fillWidth: true
        color: Theme.ink; placeholderTextColor: Theme.dim
        font.pixelSize: 15
        leftPadding: 14; rightPadding: 14; topPadding: 9; bottomPadding: 9
        background: Rectangle { radius: height / 2; color: 'transparent'; border.color: field.activeFocus ? Theme.dim : Theme.line }
    }
    // One password of a site: covered, shown for a moment, or copied for a moment
    component Password: RowLayout {
        id: line
        required property var site
        property string which: 'now'
        property string label
        readonly property string name: site.id + ' ' + which
        readonly property bool open: page.list.revealed === name
        readonly property bool copied: page.list.copied === name
        Layout.fillWidth: true
        spacing: 4
        Text { visible: line.label !== ''; text: line.label; color: Theme.mid; font.pixelSize: 14; Layout.preferredWidth: 44 }
        Text {
            text: line.open ? page.list.revealedText : line.copied ? 'Copied for ' + page.list.seconds + ' seconds' : '\u2022'.repeat(12)
            textFormat: Text.PlainText
            color: line.open ? Theme.ink : Theme.dim
            font.pixelSize: line.open ? 17 : 14
            font.family: line.open ? 'monospace' : Application.font.family
            Layout.fillWidth: true
            Accessible.name: line.open ? text.split('').join(' ') : 'Password, covered'
        }
        Pill { plain: true; text: line.open ? 'Hide' : 'Show'; enabled: !page.working; onClicked: page.list.show(line.site.id, line.which); Accessible.name: text + ' ' + line.label + ' password' }
        Pill { soft: true; text: 'Copy'; enabled: !page.working; onClicked: page.list.copy(line.site.id, line.which); Accessible.name: 'Copy ' + line.label + ' password' }
    }

    ColumnLayout {
        id: head
        anchors { left: parent.left; right: parent.right; top: parent.top; topMargin: 30 }
        spacing: 0
        Text {
            textFormat: Text.PlainText
            text: page.list.title
            color: Theme.ink; font.pixelSize: 28; font.letterSpacing: -0.5
            Layout.fillWidth: true
            Accessible.role: Accessible.Heading
        }
        Words { words: page.list.text; Layout.fillWidth: true; Layout.topMargin: 10 }
        RowLayout {
            visible: page.asked.errand !== ''
            Layout.fillWidth: true
            Layout.topMargin: 14
            spacing: 8
            Said { text: page.asked.errandText; color: Theme.ink; Accessible.role: Accessible.AlertMessage }
            Pill { text: 'Go back there'; enabled: !page.working && !page.asked.busy; onClicked: page.asked.goBack(page.asked.errand) }
        }
        Said { visible: page.asked.errand !== '' && page.asked.error !== ''; text: page.asked.error; color: Theme.red; Layout.topMargin: 14; Accessible.role: Accessible.AlertMessage }
        Pill {
            visible: page.list.state === 'nokey'
            text: 'Put it on this computer'
            enabled: !page.working
            Layout.topMargin: 24
            onClicked: page.key.addEveryday()
        }
        Pill {
            visible: page.list.state === 'earlier'
            text: page.here ? 'Get that key' : 'Ask the device'
            enabled: !page.working
            Layout.topMargin: 24
            onClicked: page.list.look()
        }
        Said { visible: page.list.due > 0; color: Theme.copper; Layout.topMargin: 14
               text: (page.list.due === 1 ? 'One site still has' : page.list.due + ' sites still have') + ' a password or passkey from a key that was replaced.' }
        Said { visible: page.wait !== ''; text: page.wait; color: Theme.ink; Layout.topMargin: 14; Accessible.role: Accessible.AlertMessage }
        Said { visible: page.list.note !== ''; text: page.list.note; color: Theme.ink; Layout.topMargin: 14; Accessible.role: Accessible.AlertMessage }
        Said { visible: page.list.aside; text: page.list.asideText; color: Theme.copper; Layout.topMargin: 14 }
        Twice { visible: page.list.aside; plain: true; text: sure ? 'Delete it for good' : 'Delete that file'; enabled: !page.working; Layout.leftMargin: -18; onAgreed: { sure = false; page.list.deleteAside() } }
        Said { visible: text !== ''; text: page.list.error || page.key.error; color: Theme.red; Layout.topMargin: 14; Accessible.role: Accessible.AlertMessage }
        GoOn { key: page.key; visible: page.list.state === 'nokey' && page.key.closedList; enabled: !page.working }

        RowLayout {
            visible: page.ready && page.list.export !== ''
            Layout.fillWidth: true
            Layout.topMargin: 14
            spacing: 8
            Said { text: 'The export has all your old passwords in plain text. Delete it now, unless you still need it.'; color: Theme.copper }
            Pill { soft: true; text: 'Delete the file'; enabled: !page.working; onClicked: page.list.deleteExport() }
            Pill { plain: true; text: 'Keep it'; onClicked: page.list.keepExport() }
        }
        RowLayout {
            visible: page.ready && page.panel === '' && page.list.moving > 0
            Layout.fillWidth: true
            Layout.topMargin: 14
            spacing: 8
            Said { text: page.list.moving === 1 ? 'One site is still to be moved from your old app.' : page.list.moving + ' sites are still to be moved from your old app.'; color: Theme.copper }
            Pill { soft: true; text: 'Next one'; enabled: !page.working; onClicked: page.list.nextMove() }
        }

        // -- finding and adding
        RowLayout {
            visible: page.ready && !page.adding && page.panel === ''
            Layout.fillWidth: true
            Layout.topMargin: 20
            spacing: 8
            Field { id: find; visible: page.list.sites.length > 0; placeholderText: 'Find a site'; Accessible.name: 'Find a site' }
            Pill {
                text: 'Add a site'
                enabled: !page.working
                onClicked: { site.text = find.text; login.text = ''; device.checked = false; page.adding = true; site.forceActiveFocus() }
            }
            Item { visible: page.list.sites.length === 0; Layout.fillWidth: true }
        }
        ColumnLayout {
            visible: page.ready && page.adding && page.panel === ''
            Layout.fillWidth: true
            Layout.topMargin: 20
            spacing: 10
            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                Field { id: site; placeholderText: 'The site, such as shop.example'; maximumLength: 2000; Accessible.name: 'The site'; onAccepted: login.forceActiveFocus() }
                Field { id: login; placeholderText: 'Signs in as (optional)'; maximumLength: 100; Accessible.name: 'The name it signs in with, optional'; onAccepted: if (add.enabled) add.clicked() }
            }
            RowLayout {
                Layout.fillWidth: true
                spacing: 6
                CheckBox { id: device; visible: !page.here; Accessible.name: 'Make it device only'; palette.windowText: Theme.ink; Layout.leftMargin: -2 }
                Words { visible: !page.here; words: page.list.deviceText; Layout.fillWidth: true }
                Item { visible: page.here; Layout.fillWidth: true }
                Pill { plain: true; text: 'Cancel'; enabled: !page.working; onClicked: page.adding = false }
                Pill { id: add; text: 'Add'; enabled: !page.working && site.text.trim() !== ''; onClicked: page.list.add(site.text, login.text, device.checked) }
            }
        }
    }

    ListView {
        id: rows
        anchors { left: parent.left; right: parent.right; top: head.bottom; bottom: foot.top; topMargin: 14; bottomMargin: 8; leftMargin: -14; rightMargin: -14 }
        visible: page.ready && page.panel === ''
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        ScrollBar.vertical: ScrollBar { policy: rows.contentHeight > rows.height ? ScrollBar.AsNeeded : ScrollBar.AlwaysOff }
        model: {
            const want = find.text.trim().toLowerCase()
            return page.list.sites.filter(s => !want || s.site.includes(want) || s.login.toLowerCase().includes(want))
        }
        delegate: Rectangle {
            id: row
            required property var modelData
            readonly property bool chosen: page.list.chosen === modelData.id
            readonly property bool changing: modelData.due === 'changing'
            readonly property bool passkey: modelData.kind === 'passkey'
            readonly property bool waits: modelData.kind === 'move'         // in the old app only
            readonly property bool moving: modelData.due === 'moving'       // it has its new password here, and not yet at the site
            readonly property bool trying: chosen && page.list.tries.length > 0
            width: rows.width
            implicitHeight: inside.implicitHeight + (chosen ? 28 : 8)
            radius: 12
            color: chosen ? Theme.side : 'transparent'
            border.color: chosen ? Theme.line : 'transparent'
            ColumnLayout {
                id: inside
                anchors { left: parent.left; right: parent.right; top: parent.top; leftMargin: 14; rightMargin: 14; topMargin: row.chosen ? 8 : 4 }
                spacing: 8
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 4
                    AbstractButton {
                        id: line
                        Layout.fillWidth: true
                        implicitHeight: 36
                        Accessible.name: row.modelData.site + ' ' + row.modelData.login
                        HoverHandler { cursorShape: Qt.PointingHandCursor }
                        onClicked: page.list.choose(row.modelData.id)
                        contentItem: RowLayout {
                            spacing: 12
                            Text { text: row.modelData.site; textFormat: Text.PlainText; color: Theme.ink; font.pixelSize: 15; font.weight: row.chosen ? 500 : 400; elide: Text.ElideMiddle; Layout.maximumWidth: 340 }
                            Text { text: row.modelData.login; textFormat: Text.PlainText; color: Theme.dim; font.pixelSize: 14; elide: Text.ElideRight; Layout.fillWidth: true }
                            Text {
                                textFormat: Text.PlainText
                                text: row.changing ? 'being changed' : row.moving ? 'being moved' : row.waits ? 'to move' : row.modelData.due === 'old' ? 'to change' : row.passkey ? 'passkey' : row.modelData.kind === 'device' ? 'device only' : ''
                                color: row.modelData.due !== '' ? Theme.copper : Theme.dim
                                font.pixelSize: 13
                            }
                        }
                        background: Rectangle { color: 'transparent'; radius: 8; border.width: line.visualFocus ? 2 : 0; border.color: Theme.dim }
                    }
                    Pill {
                        visible: !row.chosen && !row.passkey && !row.waits
                        soft: page.list.copied === row.modelData.id + ' now'
                        plain: !soft
                        text: soft ? 'Copied' : 'Copy'
                        enabled: !page.working && !row.changing
                        Accessible.name: 'Copy the password of ' + row.modelData.site
                        onClicked: page.list.copy(row.modelData.id, 'now')
                    }
                }
                ColumnLayout {
                    visible: row.chosen
                    Layout.fillWidth: true
                    spacing: 8
                    Words { visible: row.changing; words: page.list.changeText; Layout.fillWidth: true }
                    Said { visible: row.waits; text: page.list.toMoveText; color: Theme.mid }
                    Said { visible: row.moving; text: page.list.movingText; color: Theme.mid }
                    Said { visible: !row.changing && !row.moving && !row.waits && !row.trying && page.list.added === row.modelData.id; text: page.list.addedText; color: Theme.mid }
                    Password { visible: row.changing; site: row.modelData; which: 'before'; label: 'Old' }
                    Words { visible: row.passkey; words: row.modelData.due === 'old' ? page.list.oldPasskeyText : row.modelData.weak ? page.list.weakPasskeyText : page.list.passkeyText; Layout.fillWidth: true }
                    Password { visible: !row.passkey && !row.waits; site: row.modelData; label: row.changing || row.moving ? 'New' : '' }
                    RowLayout {
                        visible: row.changing
                        Layout.fillWidth: true
                        Layout.topMargin: 4
                        spacing: 8
                        Pill { text: 'The site has the new one'; enabled: !page.working; onClicked: page.list.done(row.modelData.id) }
                        Pill { plain: true; text: 'Keep the old one'; enabled: !page.working; onClicked: page.list.undo(row.modelData.id) }
                        Pill { visible: !row.trying; plain: true; text: 'Neither works'; enabled: !page.working; onClicked: page.list.doesNotWork(row.modelData.id) }
                    }
                    // the others that the site could have
                    Said { visible: row.trying; text: page.list.triesText; color: Theme.mid; Layout.topMargin: 6 }
                    Repeater {
                        model: row.trying ? page.list.tries.length : 0
                        RowLayout {
                            id: one
                            required property int index
                            Layout.fillWidth: true
                            spacing: 4
                            Password { site: row.modelData; which: 'try ' + one.index; label: String(one.index + 1) }
                            Text { visible: page.list.tries[one.index] === 'device'; text: 'device only'; textFormat: Text.PlainText; color: Theme.dim; font.pixelSize: 13 }
                            Pill { plain: true; text: 'This one worked'; Accessible.name: 'Password ' + (one.index + 1) + ' worked'; enabled: !page.working; onClicked: page.list.works(row.modelData.id, one.index) }
                        }
                    }
                    RowLayout {
                        visible: row.trying
                        Layout.leftMargin: -18
                        spacing: 0
                        Pill { plain: true; text: 'Show more'; enabled: !page.working; onClicked: page.list.doesNotWork(row.modelData.id) }
                        Pill { plain: true; text: 'Close'; Accessible.name: 'Close these'; onClicked: page.list.noTries() }
                    }
                    Flow {
                        visible: row.waits || (row.moving && !actions.styles)
                        Layout.fillWidth: true
                        Layout.topMargin: 4
                        spacing: 8
                        Pill { visible: row.waits; text: 'Make its new password'; enabled: !page.working; onClicked: page.list.move(row.modelData.id) }
                        Pill { visible: row.moving; text: 'The site has the new one'; enabled: !page.working; onClicked: page.list.moved(row.modelData.id) }
                        Pill { visible: row.moving; soft: true; text: 'Open its change page'; onClicked: page.list.openSite(row.modelData.id, true) }
                        Pill { soft: true; text: 'Open the site'; onClicked: page.list.openSite(row.modelData.id, false) }
                        Pill { visible: row.moving; plain: true; text: 'The site won\'t accept it'; enabled: !page.working; onClicked: actions.styles = true }
                        Pill { visible: row.moving; plain: true; text: 'Not now'; enabled: !page.working; onClicked: page.list.notNow(row.modelData.id) }
                        Pill { visible: row.waits; plain: true; text: 'Leave it out'; enabled: !page.working; onClicked: page.list.moved(row.modelData.id) }
                    }
                    Flow {
                        id: actions
                        property bool styles: false
                        visible: !row.changing && !row.waits && !row.moving && !styles
                        Connections { target: row; function onChosenChanged() { actions.styles = false } }
                        Layout.fillWidth: true
                        Layout.leftMargin: -18
                        spacing: 0
                        Pill { visible: !row.passkey; plain: true; text: 'Change password'; enabled: !page.working; onClicked: page.list.change(row.modelData.id) }
                        Pill {
                            visible: !row.passkey && (!page.here || row.modelData.kind === 'device')
                            plain: true
                            text: row.modelData.kind === 'device' ? 'Make it on this computer' : 'Make it device only'
                            enabled: !page.working
                            onClicked: page.list.setDeviceOnly(row.modelData.id, row.modelData.kind !== 'device')
                        }
                        Pill { visible: !row.passkey; plain: true; text: 'Change the name'; enabled: !page.working; onClicked: { page.renaming = row.modelData.id; name.text = row.modelData.login; name.forceActiveFocus() } }
                        Pill { visible: !row.passkey && !row.trying; plain: true; text: 'It doesn\'t work'; enabled: !page.working; onClicked: page.list.doesNotWork(row.modelData.id) }
                        Pill {
                            visible: !row.passkey
                            plain: true
                            text: 'The site won\'t accept it'
                            enabled: !page.working
                            onClicked: actions.styles = true
                        }
                        Twice {
                            plain: !sure
                            text: sure ? 'Remove it from the list?' : 'Remove'
                            enabled: !page.working
                            onVisibleChanged: sure = false
                            onAgreed: page.list.remove(row.modelData.id)
                        }
                    }
                    RowLayout {
                        visible: page.renaming === row.modelData.id && actions.visible
                        Layout.fillWidth: true
                        spacing: 8
                        Field { id: name; placeholderText: 'Signs in as (optional)'; maximumLength: 100; Accessible.name: 'The name you sign in with'; onAccepted: rename.clicked() }
                        Pill { plain: true; text: 'Cancel'; Accessible.name: 'Keep the name'; onClicked: page.renaming = '' }
                        Pill { id: rename; text: 'Save the name'; enabled: !page.working; onClicked: { page.renaming = ''; page.list.rename(row.modelData.id, name.text) } }
                    }
                    Said { visible: page.renaming === row.modelData.id && actions.visible; text: 'The password stays the same.'; color: Theme.mid }
                    Text {
                        textFormat: Text.PlainText
                        visible: !row.changing && actions.styles
                        text: 'Some sites have rules of their own. Pick a kind that this one takes:'
                        color: Theme.dim; font.pixelSize: 14; wrapMode: Text.Wrap; Layout.fillWidth: true
                    }
                    Flow {
                        visible: !row.changing && actions.styles
                        Layout.fillWidth: true
                        Layout.leftMargin: -18
                        spacing: 0
                        Repeater {
                            model: [{ style: 'long', says: '20 characters, with dashes' }, { style: 'plain', says: '16 letters and digits' },
                                    { style: 'symbol', says: '16 with a symbol' }].filter(s => s.style !== row.modelData.style)
                            Pill {
                                required property var modelData
                                plain: true
                                text: modelData.says
                                enabled: !page.working
                                onClicked: { actions.styles = false; page.list.setStyle(row.modelData.id, modelData.style) }
                            }
                        }
                        Pill { plain: true; text: 'Cancel'; onClicked: actions.styles = false }
                    }
                }
            }
        }
    }

    Flickable {
        id: panels
        anchors { left: parent.left; right: parent.right; top: head.bottom; bottom: foot.top; topMargin: 14; bottomMargin: 8 }
        visible: page.ready && page.panel !== ''
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        contentHeight: inPanels.implicitHeight
        onVisibleChanged: contentY = 0
        ScrollBar.vertical: ScrollBar { policy: panels.contentHeight > panels.height ? ScrollBar.AsNeeded : ScrollBar.AlwaysOff }
        ColumnLayout {
            id: inPanels
            width: panels.width - 14
            spacing: 0

            // -- copies of the list
            ColumnLayout {
                visible: page.ready && page.panel === 'backup'
                Layout.fillWidth: true
                Layout.topMargin: 6
                spacing: 10
                RowLayout {
                    visible: page.asked.shows
                    Layout.fillWidth: true
                    spacing: 8
                    Said { text: page.asked.showsText; color: Theme.ink }
                    Twice { plain: !sure; text: sure ? 'It has to ask again' : 'Take that back'; onAgreed: { sure = false; page.asked.showNoMore() } }
                }
                Words { words: page.list.backupText; Layout.fillWidth: true }
                Text { textFormat: Text.PlainText; text: 'In a folder'; color: Theme.ink; font.pixelSize: 15; font.weight: 500; Layout.topMargin: 12; Accessible.role: Accessible.Heading }
                Words { words: page.list.folderText; Layout.fillWidth: true }
                Said { visible: !!page.list.backup.folder; text: page.list.backup.away ? 'It cannot be reached now: ' + page.list.backup.folder + '. The app tries again when this page opens.' : 'Up to date in ' + page.list.backup.folder; color: page.list.backup.away ? Theme.copper : Theme.ink }
                RowLayout {
                    spacing: 8
                    Pill { soft: true; text: page.list.backup.folder ? 'Pick another folder' : 'Pick a folder'; enabled: !page.working; onClicked: folder.open() }
                    Pill { visible: !!page.list.backup.folder; plain: true; text: 'Stop'; Accessible.name: 'Stop keeping copies there'; enabled: !page.working; onClicked: page.list.keepCopies('') }
                }
                Text { textFormat: Text.PlainText; text: 'On paper'; color: Theme.ink; font.pixelSize: 15; font.weight: 500; Layout.topMargin: 12; Accessible.role: Accessible.Heading }
                Words { words: page.list.paperText; Layout.fillWidth: true }
                Said { visible: page.list.backup.paper > 0; text: 'Last made on ' + new Date(page.list.backup.paper * 1000).toLocaleDateString(Qt.locale(), Locale.LongFormat) + '.'; color: Theme.ink }
                Pill { soft: true; text: 'Make the page'; enabled: !page.working && page.list.sites.length > 0; onClicked: paper.open() }
                RowLayout {
                    Layout.fillWidth: true
                    Layout.topMargin: 18
                    Layout.leftMargin: -18
                    spacing: 0
                    Pill { plain: true; text: 'Open a copy'; enabled: !page.working; onClicked: open.open() }
                    Pill { plain: true; text: 'Save one as a file'; enabled: !page.working && page.list.sites.length > 0; onClicked: save.open() }
                    Item { Layout.fillWidth: true }
                    Pill { text: 'Done'; onClicked: page.panel = '' }
                }
            }
            ColumnLayout {
                visible: page.ready && page.panel === 'move'
                Layout.fillWidth: true
                Layout.topMargin: 6
                spacing: 14
                Words { words: page.list.moveText; Layout.fillWidth: true }
                RowLayout {
                    spacing: 8
                    Pill { text: 'Pick the export'; enabled: !page.working; onClicked: exported.open() }
                    Pill { plain: true; text: 'Cancel'; onClicked: page.panel = '' }
                }
            }
        }
    }

    RowLayout {
        id: foot
        anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
        height: Math.max(36, implicitHeight)
        spacing: 0
        visible: page.ready
        Pill {
            plain: true
            text: 'Backup'
            Layout.leftMargin: -18
            onClicked: page.panel = page.panel === 'backup' ? '' : 'backup'
        }
        Pill { plain: true; text: 'Move from another app'; onClicked: page.panel = page.panel === 'move' ? '' : 'move' }
        Text {
            visible: page.panel !== 'backup' && page.list.backup.missing > 0
            textFormat: Text.PlainText
            text: page.list.backup.missing === 1 ? 'One site is in no backup.' : page.list.backup.missing + ' sites are in no backup.'
            color: Theme.dim; font.pixelSize: 13
            Layout.rightMargin: 12
        }
        Item { visible: page.here; Layout.fillWidth: true }
        Text {
            visible: !page.here
            textFormat: Text.PlainText
            text: page.key.phase === 'sync' || page.key.phase === 'carry' ? 'Syncing.' : page.list.carriedText
            color: ['changed', 'newer', 'earlier', 'long', 'closed', 'app'].includes(page.list.carried) ? Theme.copper : Theme.dim
            font.pixelSize: 13; horizontalAlignment: Text.AlignRight; wrapMode: Text.Wrap; Layout.fillWidth: true; Layout.rightMargin: 12
        }
        Pill {
            soft: true
            visible: !page.here
            text: page.list.carried === 'newer' ? 'Get that key' : ['closed', 'app'].includes(page.list.carried) ? 'Replace it with this one' : 'Sync'
            Accessible.name: text + ' with the device'
            enabled: !page.working
            onClicked: {
                if (page.list.carried === 'newer') page.key.getEveryday(page.list.carriedNumber)
                else if (['closed', 'app'].includes(page.list.carried)) page.key.replaceList()
                else page.key.sync()
            }
        }
    }
}
