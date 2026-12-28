import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Public accounts: protecting one with a key of the device, and what happened to them since
Item {
    id: page
    required property var key
    required property var accounts
    signal leave()
    readonly property bool working: accounts.working
    readonly property bool adding: accounts.step !== ''
    readonly property bool asking: key.working && key.phase !== 'look' && key.phase !== 'carry'

    component Said: Text { font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap; textFormat: Text.PlainText; Layout.fillWidth: true }
    component Field: TextField {
        id: field
        Layout.fillWidth: true
        color: Theme.ink; placeholderTextColor: Theme.dim
        font.pixelSize: 15
        leftPadding: 14; rightPadding: 14; topPadding: 9; bottomPadding: 9
        enabled: !page.working
        background: Rectangle { radius: height / 2; color: 'transparent'; border.color: field.activeFocus ? Theme.dim : Theme.line }
    }

    Connections {
        target: page.accounts
        property string last: ''
        function onChanged() {
            const now = page.accounts.step
            if (now === last) return
            last = now
            code.text = ''; second.text = ''
            if (now !== 'step') password.text = ''        // the second step asks for both at once
            Qt.callLater(() => { ({ name: name, password: password, step: second, code: code })[now]?.forceActiveFocus() })
        }
    }

    Flickable {
        id: scroll
        anchors.fill: parent
        contentHeight: column.y + column.height
        boundsBehavior: Flickable.StopAtBounds
        clip: contentHeight > height
        ScrollBar.vertical: ScrollBar { policy: scroll.contentHeight > scroll.height ? ScrollBar.AlwaysOn : ScrollBar.AlwaysOff }
        ColumnLayout {
            id: column
            width: scroll.width - 12
            y: 30
            spacing: 0
            Text {
                text: page.adding ? 'Protect an account' : 'Accounts'
                textFormat: Text.PlainText
                color: Theme.ink; font.pixelSize: 28; font.letterSpacing: -0.5
                Layout.fillWidth: true
                Accessible.role: Accessible.Heading
            }
            Words { words: page.accounts.text; Layout.fillWidth: true; Layout.maximumWidth: 560; Layout.topMargin: 10 }
            Said { visible: text !== ''; text: page.accounts.error || page.key.error || (page.adding ? '' : page.accounts.trouble); color: Theme.red; Layout.maximumWidth: 560; Layout.topMargin: 14; Accessible.role: Accessible.AlertMessage }
            Said {
                visible: page.asking
                text: page.key.phase === 'unlock' ? 'Enter the PIN on the device.' : 'Approve it on the device.'
                color: Theme.ink; Layout.topMargin: 14; Accessible.role: Accessible.AlertMessage
            }

            Said { visible: page.adding && page.accounts.wrong; text: 'Something is wrong with an account that you have here. Cancel this to see it.'; color: Theme.red; Layout.maximumWidth: 560; Layout.topMargin: 14; Accessible.role: Accessible.AlertMessage }

            // -- protecting one
            ColumnLayout {
                visible: page.adding
                Layout.fillWidth: true
                Layout.maximumWidth: 460
                Layout.topMargin: 22
                spacing: 10
                Field { id: name; visible: page.accounts.step === 'name'; placeholderText: 'alice.bsky.social'; maximumLength: 260; Accessible.name: 'The account\'s name'; onAccepted: go.clicked() }
                Field { id: password; visible: page.accounts.step === 'password'; placeholderText: 'The account\'s password'; echoMode: TextInput.Password; maximumLength: 512; Accessible.name: 'The account\'s password'; onAccepted: go.clicked() }
                Field { id: second; visible: page.accounts.step === 'step'; placeholderText: 'Code for signing in'; maximumLength: 64; Accessible.name: 'Code for signing in'; onAccepted: go.clicked() }
                Field { id: code; visible: page.accounts.step === 'code'; placeholderText: 'Code from the email'; maximumLength: 64; Accessible.name: 'Code from the email'; onAccepted: go.clicked() }
                RowLayout {
                    visible: page.accounts.step === 'name'
                    spacing: 6
                    CheckBox {
                        id: tor
                        enabled: !page.working
                        checked: page.key.throughTor
                        onToggled: { page.key.setTor(checked); checked = Qt.binding(() => page.key.throughTor) }
                        Accessible.name: 'Go through Tor'
                        palette.windowText: Theme.ink
                        Layout.leftMargin: -2
                    }
                    Words { words: page.key.torText; Layout.fillWidth: true }
                }
                RowLayout {
                    Layout.topMargin: 6
                    spacing: 8
                    Pill {
                        id: go
                        text: ({ name: 'Continue', key: 'Ask the device', password: 'Continue', step: 'Continue', code: 'Protect it' })[page.accounts.step] ?? ''
                        enabled: !page.working && (({ name: name, password: password, step: second, code: code })[page.accounts.step]?.text.trim() ?? 'x') !== ''
                        onClicked: {
                            if (!enabled) return
                            switch (page.accounts.step) {
                            case 'name': page.accounts.find(name.text); break
                            case 'key': page.accounts.askKey(); break
                            case 'password': page.accounts.signIn(password.text, ''); break
                            case 'step': page.accounts.signIn(password.text, second.text); break
                            case 'code': page.accounts.protect(code.text); break
                            }
                        }
                    }
                    Pill { plain: true; text: 'Cancel'; enabled: !page.working; onClicked: { page.accounts.cancel(); if (!page.accounts.some) page.leave() } }
                }
                Said { visible: page.accounts.busy; text: page.key.throughTor ? 'One moment. Through Tor this can take a minute.' : 'One moment.'; color: Theme.mid }
            }

            // -- the ones that are
            Repeater {
                model: page.adding ? [] : page.accounts.accounts
                ColumnLayout {
                    id: row
                    required property var modelData
                    property bool sure: false
                    readonly property bool wrong: modelData.text !== ''
                    Layout.fillWidth: true
                    Layout.maximumWidth: 620
                    Layout.topMargin: 26
                    spacing: 4
                    Text { text: row.modelData.name; textFormat: Text.PlainText; color: Theme.ink; font.pixelSize: 17; font.weight: 500; elide: Text.ElideMiddle; Layout.fillWidth: true }
                    Said { visible: row.wrong; text: row.modelData.text; color: Theme.red; Accessible.role: Accessible.AlertMessage }
                    Said { visible: !row.wrong && row.modelData.state === 'same'; text: 'As you left it, at ' + row.modelData.server; color: Theme.mid }
                    Said { visible: text !== ''; text: row.modelData.final; color: Theme.copper }
                    Said { visible: row.modelData.behind !== ''; text: 'The seed on the device is not the one its key was made from. Give the account the new key, and leave the old seed on the device until then.'; color: Theme.copper }
                    Said {
                        text: 'Last looked at on ' + row.modelData.checked + (row.modelData.late ? '. A change can only be undone for 72 hours.' : '')
                        color: row.modelData.late ? Theme.copper : Theme.dim
                    }
                    Flow {
                        Layout.fillWidth: true
                        Layout.topMargin: 8
                        Layout.leftMargin: !['changed', 'below', 'other', 'out'].includes(row.modelData.state) && row.modelData.behind === '' ? -18 : 0     // a plain one alone
                        spacing: 8
                        Pill { visible: row.modelData.undo !== ''; text: 'Undo it'; enabled: !page.working; Accessible.name: 'Undo what changed at ' + row.modelData.name; onClicked: page.accounts.undo(row.modelData.did) }
                        Pill { visible: row.modelData.state === 'changed'; soft: true; text: row.modelData.blind !== '' ? 'Keep it as it is' : 'It was me'; enabled: !page.working; onClicked: page.accounts.accept(row.modelData.did) }
                        Pill { visible: row.modelData.behind !== '' && row.modelData.state !== 'changed'; soft: true; text: 'Give it the new key'; enabled: !page.working; onClicked: page.accounts.renew(row.modelData.did) }
                        Pill { visible: row.modelData.state === 'below' && row.modelData.behind === ''; soft: true; text: 'Put the device\'s first'; enabled: !page.working; onClicked: page.accounts.renew(row.modelData.did) }
                        Pill { visible: (row.modelData.state === 'other' || row.modelData.state === 'out') && row.modelData.behind === ''; soft: true; text: 'Check with the device'; enabled: !page.working; onClicked: page.accounts.renew(row.modelData.did) }
                        Pill { plain: !row.sure; soft: row.sure; text: row.sure ? 'Stop looking after it?' : 'Remove from the app'; enabled: !page.working; Accessible.name: text + ' ' + row.modelData.name; onClicked: if (row.sure) page.accounts.remove(row.modelData.did); else row.sure = true }
                    }
                }
            }
            RowLayout {
                visible: !page.adding
                Layout.topMargin: 28
                spacing: 8
                Pill { visible: !page.accounts.damaged; text: page.accounts.some ? 'Protect another' : 'Protect an account'; soft: page.accounts.some; enabled: !page.working; onClicked: page.accounts.begin() }
                Pill { visible: page.accounts.some; plain: true; text: page.accounts.phase === 'look' ? 'Looking' : 'Look now'; enabled: !page.working; onClicked: page.accounts.look() }
                Pill { visible: page.accounts.damaged; soft: true; text: 'Remove the list'; enabled: !page.working; onClicked: page.accounts.startOver() }
            }
            Item { implicitHeight: 12 }
        }
    }
}
