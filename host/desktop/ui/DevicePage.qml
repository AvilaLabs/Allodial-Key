import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts

// The device once it has a key: unlock it, and the computers that can
Item {
    id: page
    required property var key
    signal setUp()
    property bool adding: false
    property var removing: null         // the computer being removed
    readonly property bool unlocked: key.state === 'unlocked'
    readonly property bool working: key.working

    Connections {
        target: page.key
        function onChanged() {
            if (!page.unlocked || page.key.note !== '') page.adding = false
            if (!page.unlocked || (page.removing && !page.key.computers.some(c => c.id === page.removing.id))) page.removing = null
        }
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

    component Head: Text { color: Theme.ink; font.pixelSize: 15; font.weight: 500; Layout.fillWidth: true; Accessible.role: Accessible.Heading }
    component Line: Rectangle { color: Theme.line; Layout.fillWidth: true; implicitHeight: 1; Layout.topMargin: 18; Layout.bottomMargin: 18 }
    component Said: Text { font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap; Layout.fillWidth: true }

    RowLayout {
        anchors { left: parent.left; right: parent.right; top: parent.top; bottom: foot.top; bottomMargin: 12 }
        spacing: 56
        Flickable {
            id: scroll
            Layout.fillWidth: true
            Layout.maximumWidth: 520
            Layout.fillHeight: true
            contentHeight: column.height
            boundsBehavior: Flickable.StopAtBounds
            clip: contentHeight > height
            ScrollBar.vertical: ScrollBar { policy: scroll.contentHeight > scroll.height ? ScrollBar.AsNeeded : ScrollBar.AlwaysOff }
            ColumnLayout {
                id: column
                width: scroll.width - 12
                y: Math.max(0, page.unlocked ? 30 : (scroll.height - height) / 2)
                spacing: 0

                Text {
                    text: page.key.title
                    color: Theme.ink; font.pixelSize: 28; font.letterSpacing: -0.5
                    wrapMode: Text.Wrap; Layout.fillWidth: true
                    Accessible.role: Accessible.Heading
                }
                Words { words: page.key.text; Layout.fillWidth: true; Layout.topMargin: 10 }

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
                Said { visible: page.key.error !== ''; text: page.key.error; color: Theme.red; Layout.topMargin: 14; Accessible.role: Accessible.AlertMessage }

                Pill {
                    visible: text !== '' && !page.working
                    text: ({ locked: 'Unlock', strange: 'Open pairing file', blank: 'Set it up', silent: 'Look again', used: 'Look again', denied: 'Look again' })[page.key.state] ?? ''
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
                Said {
                    visible: page.working && !page.unlocked
                    text: page.key.phase === 'unlock' || page.key.phase === 'open' ? 'Enter the PIN on the device.' : 'Waiting for the device.'
                    color: Theme.dim; Layout.topMargin: 24
                }

                // -- unlocked
                ColumnLayout {
                    visible: page.unlocked
                    Layout.fillWidth: true
                    spacing: 0
                    Line {}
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
                            Text { text: row.modelData.code; color: Theme.dim; font.pixelSize: 13; font.family: 'monospace' }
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
                    Pill {
                        visible: !page.adding && !page.key.full
                        enabled: !page.working
                        soft: true
                        text: 'Add a computer'
                        Layout.topMargin: 12
                        onClicked: { name.text = ''; page.adding = true; name.forceActiveFocus() }
                    }
                    ColumnLayout {
                        visible: page.adding
                        Layout.fillWidth: true
                        Layout.topMargin: 12
                        spacing: 0
                        Words { words: page.key.addText; Layout.fillWidth: true }
                        RowLayout {
                            Layout.fillWidth: true
                            Layout.topMargin: 14
                            spacing: 8
                            TextField {
                                id: name
                                Layout.fillWidth: true
                                enabled: !page.working
                                maximumLength: 40
                                placeholderText: 'A name for it, such as Laptop'
                                Accessible.name: 'A name for the other computer'
                                color: Theme.ink; placeholderTextColor: Theme.dim
                                font.pixelSize: 15
                                leftPadding: 14; rightPadding: 14; topPadding: 9; bottomPadding: 9
                                background: Rectangle { radius: height / 2; color: 'transparent'; border.color: name.activeFocus ? Theme.dim : Theme.line }
                                onAccepted: if (next.enabled) next.clicked()
                            }
                            Pill { plain: true; text: 'Cancel'; enabled: !page.working; onClicked: page.adding = false }
                            Pill {
                                id: next
                                text: 'Choose where'
                                enabled: !page.working && name.text.trim() !== ''
                                onClicked: save.open()
                            }
                        }
                        Said {
                            visible: page.working && page.key.phase === 'add'
                            text: 'Approve it on the device, then enter the PIN there.'
                            color: Theme.ink; Layout.topMargin: 10
                        }
                    }
                    Line {}
                    Head { text: 'Everyday sign-ins' }
                    Words { words: page.key.everydayText; Layout.fillWidth: true; Layout.topMargin: 6 }
                    Said { visible: page.key.everyday; text: 'It is on this computer.'; color: Theme.ink; Layout.topMargin: 8 }
                    Pill {
                        visible: !page.key.everyday
                        enabled: !page.working
                        soft: true
                        text: 'Put it on this computer'
                        Layout.topMargin: 12
                        onClicked: page.key.addEveryday()
                    }
                    Said {
                        visible: page.working && page.key.phase === 'everyday'
                        text: 'Approve it on the device.'
                        color: Theme.ink; Layout.topMargin: 10
                    }
                    Line {}
                    Said { text: page.key.seeds + ', software ' + page.key.version; color: Theme.dim }
                    Item { implicitHeight: 12 }
                }
            }
        }
        Board {
            visible: !page.unlocked || page.working
            screen: ['unlock', 'open', 'add'].includes(page.key.phase) ? 'pin' : ''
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
        Pill { text: 'Lock'; plain: true; visible: page.unlocked; enabled: !page.working; onClicked: page.key.lock() }
    }
}
