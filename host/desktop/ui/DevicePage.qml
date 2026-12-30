import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts

// The device once it has a key: unlock it, and the computers that can
Item {
    id: page
    required property var key
    required property var browsers
    required property var ways
    required property var hot           // the seed on this computer, if there is one that moves to the device
    required property bool listening      // whether sites can reach this app
    signal setUp()
    signal passwords()
    required property var inbox
    signal addInbox()
    required property var accounts
    signal addAccount()
    property bool adding: false
    property bool phone: false          // what is being added
    property bool replacing: false
    property var removing: null         // the computer being removed
    readonly property bool unlocked: key.state === 'unlocked'
    readonly property bool working: key.working

    Connections {
        target: page.key
        function onChanged() {
            if (!page.unlocked || page.key.note !== '') page.adding = page.replacing = false
            if (page.key.note !== '' || page.key.error !== '') scroll.contentY = 0
            if (!page.unlocked || (page.removing && !page.key.computers.some(c => c.id === page.removing.id))) page.removing = null
        }
    }

    Connections {
        target: page.key
        property int had: 0
        function onChanged() {      // a new everyday key: on to what it leaves to do
            if (page.key.everydayNumber === had) return
            page.replacing = false
            if (had && page.key.everydayNumber) reveal.of(page.hot.moving ? before : sign)
            had = page.key.everydayNumber
        }
    }
    Timer {     // once the page is laid out with it
        id: reveal
        property Item what
        function of(item) { what = item; start() }
        interval: 40
        onTriggered: scroll.contentY = Math.max(0, Math.min(what.mapToItem(scroll.contentItem, 0, 0).y - 12, scroll.contentHeight - scroll.height))
    }

    FileDialog {
        id: save
        title: 'Where to write the pairing file'
        fileMode: FileDialog.SaveFile
        nameFilters: ['Pairing file (*.pairing)']
        defaultSuffix: 'pairing'
        onAccepted: page.key.add(name.text, selectedFile)
    }
    FileDialog {
        id: open
        title: 'Open the pairing file'
        nameFilters: ['Pairing file (*.pairing)', 'All files (*)']
        onAccepted: page.key.openPairing(selectedFile)
    }

    component Head: Text { textFormat: Text.PlainText; color: Theme.ink; font.pixelSize: 15; font.weight: 500; Layout.fillWidth: true; Accessible.role: Accessible.Heading }
    component Line: Rectangle { color: Theme.line; Layout.fillWidth: true; implicitHeight: 1; Layout.topMargin: 18; Layout.bottomMargin: 18 }
    component Field: TextField {
        id: field
        color: Theme.ink; placeholderTextColor: Theme.dim
        font.pixelSize: 15
        leftPadding: 14; rightPadding: 14; topPadding: 9; bottomPadding: 9
        background: Rectangle { radius: height / 2; color: 'transparent'; border.color: field.activeFocus ? Theme.dim : Theme.line }
    }
    component Said: Text { textFormat: Text.PlainText; font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap; Layout.fillWidth: true }

    RowLayout {
        anchors { left: parent.left; right: parent.right; top: parent.top; bottom: foot.top; bottomMargin: 12 }
        spacing: 56
        Flickable {
            id: scroll
            Layout.fillWidth: true
            Layout.maximumWidth: 520
            Layout.fillHeight: true
            contentHeight: column.y + column.height
            boundsBehavior: Flickable.StopAtBounds
            clip: contentHeight > height
            ScrollBar.vertical: ScrollBar { policy: scroll.contentHeight > scroll.height ? ScrollBar.AlwaysOn : ScrollBar.AlwaysOff }
            ColumnLayout {
                id: column
                width: scroll.width - 12
                y: page.unlocked ? 30 : Math.max(0, (scroll.height - height) / 2)
                spacing: 0

                Text {
                    textFormat: Text.PlainText
                    text: page.key.title
                    color: Theme.ink; font.pixelSize: 28; font.letterSpacing: -0.5
                    wrapMode: Text.Wrap; Layout.fillWidth: true
                    Accessible.role: Accessible.Heading
                }
                Words { words: page.key.text; Layout.fillWidth: true; Layout.topMargin: 10 }

                Words {
                    visible: page.hot.leaving && !page.unlocked
                    words: page.hot.moveText; Layout.fillWidth: true; Layout.topMargin: 14
                }

                Repeater {
                    model: page.key.ports.length > 1 ? page.key.ports : []
                    RadioButton {
                        required property string modelData
                        text: modelData
                        checked: page.key.port === modelData
                        enabled: !page.working
                        onClicked: page.key.choose(modelData)
                        palette.windowText: Theme.ink
                        Layout.topMargin: 6
                    }
                }

                Said {
                    visible: page.key.testSoftware
                    text: 'This is test software. A connected computer can change the seed on it, so never keep a real one there.'
                    color: Theme.red; Layout.topMargin: 14
                }
                Said { visible: page.key.note !== ''; text: page.key.note; color: Theme.ink; Layout.topMargin: 14; Accessible.role: Accessible.AlertMessage }
                Said { visible: text !== ''; text: page.key.error || page.hot.error; color: Theme.red; Layout.topMargin: 14; Accessible.role: Accessible.AlertMessage }

                Pill {
                    visible: text !== '' && !page.working
                    text: ({ locked: 'Unlock', strange: 'Open pairing file', blank: 'Set it up', silent: 'Look again', stuck: 'Look again', used: 'Look again', denied: 'Look again' })[page.key.state] ?? ''
                    Layout.topMargin: 24
                    onClicked: {
                        switch (page.key.state) {
                        case 'locked': page.key.unlock(); break
                        case 'strange': open.open(); break
                        case 'blank': page.setUp(); break
                        default: page.key.look()
                        }
                    }
                }
                // -- new software going on
                ColumnLayout {
                    visible: page.key.updating
                    Layout.fillWidth: true
                    Layout.topMargin: 28
                    spacing: 10
                    Rectangle {
                        Layout.fillWidth: true
                        implicitHeight: 6; radius: 3
                        color: Theme.on
                        Rectangle { height: 6; radius: 3; color: Theme.copper; width: Math.max(6, parent.width * page.key.share) }
                    }
                    Text { textFormat: Text.PlainText; text: page.key.phaseText + (page.key.phase === 'write' ? ', ' + Math.floor(page.key.share * 100) + '%' : ''); color: Theme.mid; font.pixelSize: 14 }
                    Said { text: 'Leave it plugged in, and this window open.'; color: Theme.ink }
                }
                Said {
                    visible: page.working && !page.unlocked && !page.key.updating
                    text: page.key.phase === 'unlock' ? 'Enter the PIN on the device.' : 'Waiting for the device.'
                    color: Theme.dim; Layout.topMargin: 24
                }

                // -- unlocked
                ColumnLayout {
                    visible: page.unlocked
                    Layout.fillWidth: true
                    spacing: 0
                    Line {}
                    ColumnLayout {
                        visible: page.key.seedReplaced
                        Layout.fillWidth: true
                        spacing: 0
                        Head { text: page.hot.twin ? 'The same seed' : page.hot.leaving ? 'Move to this device' : page.key.seedsAdded ? 'More seeds' : 'Another seed' }
                        Words { words: page.key.seedText; color: Theme.ink; Layout.fillWidth: true; Layout.topMargin: 6 }
                        Pill {
                            visible: !page.hot.twin
                            text: page.hot.leaving ? 'Move to this device' : page.key.seedsAdded ? 'Continue with all the seeds' : 'Continue with the new seed'
                            enabled: !page.working
                            Layout.topMargin: 14
                            onClicked: page.key.replaceEveryday()
                        }
                        Said {
                            visible: page.working && page.key.phase === 'everyday'
                            text: 'Approve it on the device.'
                            color: Theme.ink; Layout.topMargin: 10
                        }
                        Line {}
                    }
                    Head { text: 'Computers that can unlock it'; Layout.bottomMargin: 6 }
                    Repeater {
                        model: page.key.computers
                        RowLayout {
                            id: row
                            required property var modelData
                            Layout.fillWidth: true
                            Layout.preferredHeight: 36
                            spacing: 12
                            Text { text: row.modelData.name; color: Theme.ink; font.pixelSize: 15; textFormat: Text.PlainText; elide: Text.ElideRight; Layout.maximumWidth: 300 }
                            Text { textFormat: Text.PlainText; text: row.modelData.code; color: Theme.dim; font.pixelSize: 13; font.family: 'monospace' }
                            Item { Layout.fillWidth: true }
                            Pill {
                                plain: true
                                visible: !row.modelData.mine
                                enabled: !page.working
                                text: 'Remove'
                                Accessible.name: 'Remove ' + row.modelData.name
                                onClicked: { page.adding = false; page.removing = row.modelData; page.key.remove(row.modelData.id) }
                            }
                        }
                    }
                    Said {
                        visible: page.working && page.key.phase === 'remove' && page.removing !== null
                        text: page.removing ? 'Approve it on the device, if the device shows ' + page.removing.code + '.' : ''
                        color: Theme.ink; Layout.topMargin: 8
                    }
                    RowLayout {
                        visible: !page.adding && !page.key.full
                        enabled: !page.working
                        Layout.topMargin: 12
                        spacing: 8
                        function open(phone) { name.text = ''; page.phone = phone; page.adding = true; name.forceActiveFocus() }
                        id: more
                        Pill { soft: true; text: 'Add a computer'; onClicked: more.open(false) }
                        Pill { soft: true; text: 'Add a phone'; onClicked: more.open(true) }
                    }
                    ColumnLayout {
                        visible: page.adding
                        Layout.fillWidth: true
                        Layout.topMargin: 12
                        spacing: 0
                        Words { words: page.phone ? page.key.phoneText : page.key.addText; Layout.fillWidth: true }
                        RowLayout {
                            Layout.fillWidth: true
                            Layout.topMargin: 14
                            spacing: 8
                            Field {
                                id: name
                                Layout.fillWidth: true
                                enabled: !page.working
                                maximumLength: 40
                                placeholderText: 'A name for it, such as ' + (page.phone ? 'My phone' : 'Laptop')
                                Accessible.name: 'A name for the other ' + (page.phone ? 'phone' : 'computer')
                                onAccepted: if (next.enabled) next.clicked()
                            }
                            Pill { plain: true; text: 'Cancel'; enabled: !page.working; onClicked: page.adding = false }
                            Pill {
                                id: next
                                text: page.phone ? 'Continue' : 'Choose where'
                                enabled: !page.working && name.text.trim() !== ''
                                onClicked: if (page.phone) page.key.addPhone(name.text); else save.open()
                            }
                        }
                        Said {
                            visible: page.working && page.key.phase === 'add'
                            text: 'Approve it on the device, then enter the PIN there.'
                            color: Theme.ink; Layout.topMargin: 10
                        }
                    }
                    Line {}
                    // -- the seed that was on this computer before
                    ColumnLayout {
                        id: before
                        visible: page.hot.moving && !page.key.seedReplaced
                        Layout.fillWidth: true
                        spacing: 0
                        Head { text: 'The seed on this computer' }
                        Words { words: page.hot.erasable ? page.hot.eraseText : page.hot.movingText; color: Theme.ink; Layout.fillWidth: true; Layout.topMargin: 6 }
                        Repeater {
                            model: page.hot.left
                            RowLayout {
                                id: still
                                required property string modelData
                                Layout.fillWidth: true
                                Layout.preferredHeight: 36
                                spacing: 12
                                Text { text: still.modelData; color: Theme.ink; font.pixelSize: 15; textFormat: Text.PlainText; elide: Text.ElideMiddle; Layout.fillWidth: true }
                                Twice {
                                    plain: !sure
                                    soft: sure
                                    enabled: !page.working
                                    text: sure ? 'Its account may be lost. Leave it?' : 'Leave it behind'
                                    Accessible.name: text + ' ' + still.modelData
                                    onAgreed: page.hot.leaveBehind(still.modelData)
                                }
                            }
                        }
                        Words { visible: page.hot.passkeys.length > 0; words: page.hot.passkeysText; Layout.fillWidth: true; Layout.topMargin: 12 }
                        Said {
                            visible: page.hot.passkeys.length > 0
                            text: page.hot.passkeys.join('\n')
                            color: Theme.ink; Layout.topMargin: 6
                        }
                        Said {
                            visible: page.hot.behind.length > 0
                            text: 'Left behind: ' + page.hot.behind.join(', ')
                            color: Theme.copper; Layout.topMargin: 8
                        }
                        RowLayout {
                            id: wipe
                            property alias sure: erase.sure
                            visible: page.hot.erasable
                            onVisibleChanged: sure = false
                            Layout.topMargin: 12
                            spacing: 8
                            Twice { id: erase; soft: true; text: sure ? 'Erase it for good' : 'Erase the old seed'; enabled: !page.working && !page.hot.busy; onAgreed: page.hot.erase() }
                            Pill { visible: wipe.sure; plain: true; text: 'Cancel'; onClicked: wipe.sure = false }
                        }
                        Line {}
                    }
                    Head { id: sign; text: 'Everyday sign-ins' }
                    Words { words: page.key.everydayText; Layout.fillWidth: true; Layout.topMargin: 6 }
                    Said {
                        visible: page.key.everyday
                        text: page.listening ? 'A site can ask for a sign-in while this app is open.'
                            : 'Sites cannot ask for a sign-in here, because another program has taken the place where they look for this app. It may be a second copy of it.'
                        color: page.listening ? Theme.mid : Theme.red; Layout.topMargin: 8
                    }
                    Said { visible: page.key.everyday; text: 'Key number ' + page.key.everydayNumber + ' is on this computer.'; color: Theme.ink; Layout.topMargin: 8 }
                    Pill {
                        visible: !page.key.everyday
                        enabled: !page.working
                        soft: true
                        text: 'Put it on this computer'
                        Layout.topMargin: 12
                        onClicked: page.key.addEveryday()
                    }
                    GoOn { key: page.key; visible: !page.key.everyday && page.key.closedList; enabled: !page.working }
                    Pill {
                        visible: page.key.everyday && !page.replacing && !page.key.seedReplaced
                        enabled: !page.working
                        soft: true
                        text: 'Replace it'
                        Layout.topMargin: 12
                        onClicked: { number.text = ''; page.replacing = true; reveal.of(sign) }
                    }
                    ColumnLayout {
                        visible: page.replacing
                        Layout.fillWidth: true
                        Layout.topMargin: 12
                        spacing: 0
                        Words { words: page.key.replaceText; Layout.fillWidth: true }
                        RowLayout {
                            Layout.fillWidth: true
                            Layout.topMargin: 14
                            spacing: 8
                            Pill { text: 'Make a new one'; enabled: !page.working; onClicked: page.key.replaceEveryday() }
                            Pill { plain: true; text: 'Cancel'; enabled: !page.working; onClicked: page.replacing = false }
                        }
                        Said { text: 'If another computer has a newer one already, enter the number shown there.'; color: Theme.mid; Layout.topMargin: 16 }
                        RowLayout {
                            Layout.topMargin: 8
                            spacing: 8
                            Field {
                                id: number
                                Layout.preferredWidth: 90
                                enabled: !page.working
                                placeholderText: 'Number'
                                Accessible.name: 'The number of the newer everyday key'
                                validator: IntValidator { bottom: page.key.everydayNumber + 1; top: 1024 }
                                onAccepted: get.clicked()
                            }
                            Pill { id: get; soft: true; text: 'Get that one'; enabled: !page.working && number.acceptableInput; onClicked: page.key.getEveryday(parseInt(number.text)) }
                        }
                    }
                    Said {
                        visible: page.working && page.key.phase === 'everyday' && !page.key.seedReplaced
                        text: 'Approve it on the device.'
                        color: Theme.ink; Layout.topMargin: 10
                    }

                    // -- what a replaced key leaves to do
                    Places { key: page.key; hot: page.hot; ways: page.ways; moving: page.hot.moving; Layout.fillWidth: true; Layout.topMargin: 18 }
                    RowLayout {
                        visible: page.key.due > 0
                        Layout.fillWidth: true
                        Layout.topMargin: 12
                        spacing: 12
                        Said { text: page.key.due === 1 ? 'One password or passkey is still to be changed.' : page.key.due + ' passwords and passkeys are still to be changed.'; color: Theme.copper }
                        Pill { soft: true; text: 'See which'; enabled: !page.working; onClicked: page.passwords() }
                    }
                    Said {
                        visible: page.key.oldSeed && !page.key.seedReplaced && page.key.everyday
                        text: page.key.due !== 0 || page.key.places.some(p => p.due) || page.accounts.behind ? 'Leave the old seed on the device until all of this is done.'
                            : 'Nothing on this computer needs the old seed any more. Once that is so on the others too, remove it on the device, under Options.'
                        color: Theme.ink; Layout.topMargin: 12
                    }
                    Line { visible: ways.visible }
                    Browsers { id: ways; browsers: page.browsers; visible: page.key.everyday; Layout.fillWidth: true }
                    Line {}
                    Head { text: 'Its software' }
                    Said {
                        text: page.key.newVersion ? 'Version ' + page.key.newVersion + ' can be installed. The device has ' + page.key.version + '. The key stays on it, but have the seed words at hand in case something goes wrong.'
                            : 'Version ' + page.key.version
                        color: Theme.mid; Layout.topMargin: 6
                    }
                    Pill { visible: page.key.newVersion !== ''; enabled: !page.working; soft: true; text: 'Install it'; Layout.topMargin: 12; onClicked: page.key.update() }
                    Pill {
                        visible: page.key.newVersion === '' && page.key.canLook
                        enabled: !page.working
                        plain: true
                        text: 'Ask GitHub for a newer one'
                        Layout.leftMargin: -18; Layout.topMargin: 6
                        onClicked: page.key.lookForUpdate()
                    }
                    Line {}
                    ColumnLayout {
                        visible: !page.accounts.some
                        Layout.fillWidth: true
                        spacing: 0
                        Head { text: 'Bluesky accounts' }
                        Words { words: page.accounts.offer; Layout.fillWidth: true; Layout.topMargin: 6 }
                        Pill { soft: true; text: 'Protect an account'; enabled: !page.working; Layout.topMargin: 12; onClicked: page.addAccount() }
                        Line {}
                    }
                    ColumnLayout {
                        visible: !page.inbox.added && !page.inbox.damaged
                        Layout.fillWidth: true
                        spacing: 0
                        Head { text: 'Email inbox' }
                        Words { words: page.inbox.offer; Layout.fillWidth: true; Layout.topMargin: 6 }
                        Pill { soft: true; text: 'Add an inbox'; enabled: !page.working; Layout.topMargin: 12; onClicked: page.addInbox() }
                        Line {}
                    }
                    Said { text: page.key.seeds; color: Theme.dim }
                    Item { implicitHeight: 12 }
                }
            }
        }
        Board {
            visible: !page.unlocked || page.working
            screen: ['unlock', 'add'].includes(page.key.phase) ? 'pin' : ''
            Layout.alignment: Qt.AlignVCenter
        }
    }

    RowLayout {
        id: foot
        anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
        height: 36
        spacing: 8
        Pill {
            plain: true
            text: 'Set up a new device'
            Layout.leftMargin: -18
            visible: !page.unlocked && page.key.state !== 'blank'
            enabled: !page.key.busy
            onClicked: page.setUp()
        }
        Item { Layout.fillWidth: true }
        Pill { text: 'Not now'; plain: true; visible: page.hot.leaving && !page.hot.begun; enabled: !page.working; onClicked: page.hot.stay() }
        Pill { text: 'Lock'; plain: true; visible: page.unlocked; enabled: !page.working; onClicked: page.key.lock() }
    }

    Codes {
        anchors.fill: parent
        codes: page.key.codes
        title: 'Connect the phone'
        text: page.key.phoneNext
        onClosed: { page.adding = false; page.key.closeCodes() }
    }
}
