import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// The inbox, which is a program of its own: add it, open it, stop it
Item {
    id: page
    required property var key
    required property var inbox
    signal leave()
    readonly property bool working: inbox.busy || key.working
    property bool sure: false

    onVisibleChanged: sure = false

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
                text: page.inbox.title
                textFormat: Text.PlainText
                color: Theme.ink; font.pixelSize: 28; font.letterSpacing: -0.5; elide: Text.ElideMiddle
                Layout.fillWidth: true
                Accessible.role: Accessible.Heading
            }
            Words { words: page.inbox.text; Layout.fillWidth: true; Layout.maximumWidth: 560; Layout.topMargin: 10 }
            Said { visible: page.inbox.news !== ''; text: page.inbox.news; color: Theme.ink; Layout.topMargin: 14 }
            Said { visible: page.inbox.trouble !== ''; text: page.inbox.trouble; color: Theme.red; Layout.maximumWidth: 560; Layout.topMargin: 14; Accessible.role: Accessible.AlertMessage }
            Said { visible: text !== ''; text: page.inbox.error || page.key.error; color: Theme.red; Layout.maximumWidth: 560; Layout.topMargin: 14; Accessible.role: Accessible.AlertMessage }
            Said {
                visible: page.key.working && page.key.state !== 'here'
                text: page.key.phase === 'unlock' ? 'Enter the PIN on the device.' : 'Approve it on the device.'
                color: Theme.ink; Layout.topMargin: 14; Accessible.role: Accessible.AlertMessage
            }

            // -- adding it
            ColumnLayout {
                visible: !page.inbox.added
                Layout.fillWidth: true
                Layout.maximumWidth: 460
                Layout.topMargin: 22
                spacing: 10
                Field { id: domain; placeholderText: 'Its domain, such as mail.example'; maximumLength: 253; Accessible.name: 'The inbox\'s domain'; onAccepted: code.forceActiveFocus() }
                Field { id: code; placeholderText: 'Claim code, if it is new'; maximumLength: 200; Accessible.name: 'Claim code, if the inbox is new'; onAccepted: if (add.enabled) add.clicked() }
                Field { id: url; placeholderText: 'Address of the server, if not the domain'; maximumLength: 500; Accessible.name: 'Address of the server, if it is not the domain'; onAccepted: if (add.enabled) add.clicked() }
                RowLayout {
                    spacing: 6
                    CheckBox { id: tor; enabled: !page.working; Accessible.name: 'Go through Tor'; palette.windowText: Theme.ink; Layout.leftMargin: -2 }
                    Words { words: page.inbox.torText; Layout.fillWidth: true }
                }
                RowLayout {
                    Layout.topMargin: 6
                    spacing: 8
                    Pill { id: add; text: 'Add'; enabled: !page.working && domain.text.trim() !== ''; onClicked: page.inbox.add(domain.text, url.text, code.text, tor.checked) }
                    Pill { plain: true; text: 'Cancel'; enabled: !page.working; onClicked: page.leave() }
                }
            }

            // -- once it is here
            RowLayout {
                visible: page.inbox.added
                Layout.topMargin: 24
                spacing: 8
                Pill { visible: page.inbox.running; text: 'Open the inbox'; onClicked: page.inbox.open() }
                Pill { visible: !page.inbox.running; text: 'Start it'; enabled: !page.inbox.busy; onClicked: page.inbox.start() }
                Pill { visible: page.inbox.running; plain: true; text: 'Stop'; enabled: !page.working; onClicked: page.inbox.stop() }
                Pill { visible: !page.sure; plain: true; text: 'Remove from the app'; enabled: !page.working; onClicked: page.sure = true }
            }
            ColumnLayout {
                visible: page.inbox.missing
                Layout.fillWidth: true
                Layout.maximumWidth: 560
                Layout.topMargin: 24
                spacing: 12
                Said { text: 'Some mail came under an earlier everyday key, which this computer does not have. ' + (page.key.state === 'here' ? 'The seed can give it again.' : 'The device can give it again.'); color: Theme.ink }
                Pill { soft: true; text: page.key.state === 'here' ? 'Get that key' : 'Ask the device'; enabled: !page.working; onClicked: page.inbox.askMissing() }
            }
            ColumnLayout {
                visible: page.sure && page.inbox.added
                Layout.fillWidth: true
                Layout.maximumWidth: 560
                Layout.topMargin: 24
                spacing: 12
                Said { text: 'The inbox goes on taking in mail, and what was fetched stays on this computer. It can be added again at any time.'; color: Theme.ink }
                RowLayout {
                    spacing: 8
                    Pill { soft: true; text: 'Remove'; enabled: !page.working; onClicked: { page.sure = false; page.inbox.remove() } }
                    Pill { plain: true; text: 'Cancel'; onClicked: page.sure = false }
                }
            }
        }
    }
}
