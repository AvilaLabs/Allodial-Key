import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// The page of a seed that is on this computer, where the device's page is otherwise
Item {
    id: page
    required property var key
    required property var browsers
    required property var ways
    required property var hot
    required property var inbox
    required property bool listening      // whether sites can reach this app
    signal passwords()
    signal addInbox()
    property bool replacing: false
    readonly property bool working: key.working || hot.busy

    Connections {
        target: page.key
        property int had: 0
        function onChanged() {
            if (page.key.note !== '' || page.key.error !== '') scroll.contentY = 0
            if (page.key.everydayNumber !== had) page.replacing = false
            had = page.key.everydayNumber
        }
    }

    component Head: Text { textFormat: Text.PlainText; color: Theme.ink; font.pixelSize: 15; font.weight: 500; Layout.fillWidth: true; Accessible.role: Accessible.Heading }
    component Line: Rectangle { color: Theme.line; Layout.fillWidth: true; implicitHeight: 1; Layout.topMargin: 18; Layout.bottomMargin: 18 }
    component Said: Text { textFormat: Text.PlainText; font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap; Layout.fillWidth: true }

    // what stays in view however far the rest is scrolled
    ColumnLayout {
        id: head
        anchors { left: parent.left; top: parent.top; topMargin: 30 }
        width: Math.min(520, parent.width) - 12
        spacing: 0
        Text {
            textFormat: Text.PlainText
            text: page.key.title
            color: Theme.ink; font.pixelSize: 28; font.letterSpacing: -0.5
            wrapMode: Text.Wrap; Layout.fillWidth: true
            Accessible.role: Accessible.Heading
        }
        Said { text: page.hot.warning; color: Theme.red; Layout.topMargin: 10 }
        RowLayout {
            Layout.topMargin: 14
            spacing: 8
            Pill { visible: !page.hot.damaged; text: 'Move to a device'; enabled: !page.working; onClicked: page.hot.leave() }
            Pill { visible: page.hot.damaged; text: 'Enter the words'; enabled: !page.working; onClicked: page.hot.enterWords() }
        }
        Rectangle { color: Theme.line; Layout.fillWidth: true; implicitHeight: 1; Layout.topMargin: 18 }
    }

    Flickable {
        id: scroll
        anchors { left: parent.left; top: head.bottom; bottom: parent.bottom }
        width: Math.min(520, parent.width)
        contentHeight: column.y + column.height
        boundsBehavior: Flickable.StopAtBounds
        clip: true
        ScrollBar.vertical: ScrollBar { policy: scroll.contentHeight > scroll.height ? ScrollBar.AlwaysOn : ScrollBar.AlwaysOff }
        ColumnLayout {
            id: column
            width: scroll.width - 12
            y: 18
            spacing: 0

            Said { visible: page.key.note !== ''; text: page.key.note; color: Theme.ink; Layout.bottomMargin: 14; Accessible.role: Accessible.AlertMessage }
            Said {
                visible: text !== ''
                text: page.hot.damaged ? 'The seed kept on this computer is damaged. Its words bring it back.' : page.key.error || page.hot.error
                color: Theme.red; Layout.bottomMargin: 14; Accessible.role: Accessible.AlertMessage
            }
            Words { words: page.key.text; Layout.fillWidth: true }

            Line {}
            Head { text: 'Everyday sign-ins' }
            Words { words: page.hot.everydayText; Layout.fillWidth: true; Layout.topMargin: 6 }
            Said {
                visible: page.key.everyday
                text: page.listening ? 'A site can ask for a sign-in while this app is open.'
                    : 'Sites cannot ask for a sign-in here, because another program has taken the place where they look for this app. It may be a second copy of it.'
                color: page.listening ? Theme.mid : Theme.red; Layout.topMargin: 8
            }
            Said { visible: page.key.everyday; text: 'Key number ' + page.key.everydayNumber + ' is on this computer.'; color: Theme.ink; Layout.topMargin: 8 }
            Pill {
                visible: !page.key.everyday && !page.hot.damaged
                enabled: !page.working
                soft: true
                text: 'Put it on this computer'
                Layout.topMargin: 12
                onClicked: page.key.addEveryday()
            }
            Pill {
                visible: page.key.everyday && !page.replacing
                enabled: !page.working
                soft: true
                text: 'Replace it'
                Layout.topMargin: 12
                onClicked: page.replacing = true
            }
            ColumnLayout {
                id: renew
                visible: page.replacing
                Layout.fillWidth: true
                Layout.topMargin: 12
                spacing: 0
                Words { words: page.hot.replaceText; Layout.fillWidth: true }
                RowLayout {
                    Layout.topMargin: 14
                    spacing: 8
                    Pill { text: 'Make a new one'; enabled: !page.working; onClicked: page.key.replaceEveryday() }
                    Pill { plain: true; text: 'Cancel'; enabled: !page.working; onClicked: page.replacing = false }
                }
            }
            Places { key: page.key; hot: page.hot; ways: page.ways; Layout.fillWidth: true; Layout.topMargin: 18 }
            RowLayout {
                visible: page.key.due > 0
                Layout.fillWidth: true
                Layout.topMargin: 12
                spacing: 12
                Said { text: page.key.due === 1 ? 'One password or passkey is still to be changed.' : page.key.due + ' passwords and passkeys are still to be changed.'; color: Theme.copper }
                Pill { soft: true; text: 'See which'; enabled: !page.working; onClicked: page.passwords() }
            }

            Line { visible: ways.visible }
            Browsers { id: ways; browsers: page.browsers; visible: page.key.everyday; Layout.fillWidth: true }

            Line {}
            Head { text: 'The password of the seed' }
            Said { text: 'A new one takes the words on paper.'; color: Theme.mid; Layout.topMargin: 6 }
            Pill { soft: true; text: 'Choose a new password'; enabled: !page.working; Layout.topMargin: 12; onClicked: page.hot.enterWords() }

            Line {}
            Head { text: 'Phones and other computers' }
            Words { words: page.hot.phoneText; Layout.fillWidth: true; Layout.topMargin: 6 }
            Pill {
                visible: page.key.everyday && !page.hot.damaged
                enabled: !page.working
                soft: true
                text: 'Connect a phone'
                Layout.topMargin: 12
                onClicked: page.hot.addPhone()
            }
            Said { text: 'To use the key on another computer, and for passwords that only a device can make, move to a device.'; color: Theme.mid; Layout.topMargin: 12 }

            Line { visible: offer.visible }
            ColumnLayout {
                id: offer
                visible: !page.inbox.added && !page.inbox.damaged
                Layout.fillWidth: true
                spacing: 0
                Head { text: 'Email inbox' }
                Words { words: page.inbox.offer; Layout.fillWidth: true; Layout.topMargin: 6 }
                Pill { soft: true; text: 'Add an inbox'; enabled: !page.working; Layout.topMargin: 12; onClicked: page.addInbox() }
            }
            Item { implicitHeight: 12 }
        }
    }

    Codes {
        anchors.fill: parent
        codes: page.hot.codes
        title: 'Connect the phone'
        text: page.hot.phoneNext
        done: 'The phone has read it'
        onClosed: page.hot.closeCodes()
    }
    Rectangle {
        anchors.fill: parent
        visible: page.hot.characters !== ''
        color: Theme.main
        MouseArea { anchors.fill: parent; hoverEnabled: true; acceptedButtons: Qt.AllButtons; onWheel: (w) => w.accepted = true }
        ColumnLayout {
            anchors.centerIn: parent
            width: Math.min(460, parent.width - 128)
            spacing: 0
            Text { textFormat: Text.PlainText; text: 'Now these characters'; color: Theme.ink; font.pixelSize: 28; font.letterSpacing: -0.5; Layout.fillWidth: true; Accessible.role: Accessible.Heading }
            Words { words: page.hot.phoneLast; Layout.fillWidth: true; Layout.topMargin: 10 }
            Text { textFormat: Text.PlainText; text: page.hot.characters; color: Theme.ink; font.pixelSize: 34; font.letterSpacing: 2; Layout.topMargin: 22 }
            Said { text: 'If you think that somebody saw both the code and these characters, make a new everyday key.'; color: Theme.mid; Layout.topMargin: 22 }
            RowLayout {
                Layout.topMargin: 14
                spacing: 8
                Pill { text: 'Done'; onClicked: page.hot.closeCharacters() }
                Pill { plain: true; text: 'Make a new key'; onClicked: { page.hot.closeCharacters(); page.replacing = true; again.start() } }
            }
        }
        Timer { id: again; interval: 40; onTriggered: scroll.contentY = Math.max(0, Math.min(renew.mapToItem(scroll.contentItem, 0, 0).y - 12, scroll.contentHeight - scroll.height)) }
    }
}
