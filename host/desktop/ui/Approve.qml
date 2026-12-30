import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// What a site asks for, over whatever else is open
Rectangle {
    id: page
    required property var asked
    required property var key
    property bool here: false       // the seed is on this computer: there is no device
    property string ready: ''       // the question that has been in view long enough to be read
    readonly property bool working: asked.busy || key.working
    visible: asked.asking
    onVisibleChanged: if (visible && enabled) forceActiveFocus()
    onEnabledChanged: if (visible && enabled) begin()       // something else was in front of it
    function begin() { ready = ''; pause.restart(); forceActiveFocus() }
    color: Theme.main

    Timer { id: pause; interval: 700; onTriggered: page.ready = page.asked.question }
    Connections {
        target: page.asked
        property string last: ''
        function onChanged() {
            if (page.asked.question === last) return
            last = page.asked.question
            page.ready = ''
            if (last && page.enabled) page.begin()
        }
    }
    MouseArea { anchors.fill: parent; hoverEnabled: true; acceptedButtons: Qt.AllButtons; onWheel: (w) => w.accepted = true }

    Flickable {         // whatever a site asks for, all of it can be read, and the buttons stay in view
        id: question
        width: Math.min(460, parent.width - 128)
        height: Math.min(contentHeight, parent.height - buttons.height - 48)
        anchors.horizontalCenter: parent.horizontalCenter
        y: Math.max(16, (parent.height - height - buttons.height) / 2)
        contentWidth: width
        contentHeight: lines.implicitHeight
        boundsBehavior: Flickable.StopAtBounds
        clip: true
        interactive: contentHeight > height
        ScrollBar.vertical: ScrollBar { policy: question.interactive ? ScrollBar.AlwaysOn : ScrollBar.AlwaysOff }
        ColumnLayout {
            id: lines
            width: question.width - (question.interactive ? 16 : 0)
            spacing: 0
            Image { source: 'logo.svg'; sourceSize: Qt.size(34, 34); Accessible.ignored: true; Layout.bottomMargin: 22 }
            Text {
                text: page.asked.title
                textFormat: Text.PlainText
                color: Theme.ink; font.pixelSize: 28; font.letterSpacing: -0.5
                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                Layout.fillWidth: true
                Accessible.role: Accessible.Heading
            }
            Words { words: page.asked.text; Layout.fillWidth: true; Layout.topMargin: 10 }
            ColumnLayout {      // a site that isn't in the list, after a key was replaced
                visible: page.asked.lookText !== ''
                spacing: 0
                Layout.fillWidth: true; Layout.topMargin: 18
                Text {
                    text: page.asked.lookText
                    textFormat: Text.PlainText
                    color: Theme.ink; font.pixelSize: 15; lineHeight: 1.35; wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                Text {
                    visible: text !== ''
                    text: page.asked.lookNote
                    textFormat: Text.PlainText
                    color: Theme.ink; font.pixelSize: 13; lineHeight: 1.35; wrapMode: Text.Wrap
                    Layout.fillWidth: true; Layout.topMargin: 6
                }
                Pill {
                    visible: page.asked.mayLook && !page.key.working
                    plain: true; text: 'Look'; enabled: !page.working
                    Layout.topMargin: 10
                    onClicked: page.asked.look(page.asked.question)
                }
                Pill {
                    visible: page.asked.mayReplace && !page.key.working
                    plain: true; text: 'Give it the new key'; enabled: !page.working
                    Layout.topMargin: 10
                    onClicked: page.asked.replaceThere(page.asked.question)
                }
            }
            Text {
                textFormat: Text.PlainText
                visible: text !== ''
                text: page.asked.error || page.key.error
                color: Theme.red; font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap
                Layout.fillWidth: true; Layout.topMargin: 14
                Accessible.role: Accessible.AlertMessage
            }
        }
    }
    ColumnLayout {
        id: buttons
        anchors { top: question.bottom; horizontalCenter: parent.horizontalCenter }
        width: Math.min(460, parent.width - 128)
        spacing: 0
        Text {
            textFormat: Text.PlainText
            text: 'The page in the browser shows ' + page.asked.code + '. If it does not, choose Deny.'
            color: Theme.ink; font.pixelSize: 15; wrapMode: Text.Wrap
            Layout.fillWidth: true; Layout.topMargin: 18
        }
        RowLayout {
            Layout.topMargin: 26
            spacing: 8
            visible: !page.key.working
            Pill { text: 'Approve'; enabled: !page.working && page.ready === page.asked.question; onClicked: page.asked.approve(page.asked.question) }
            Pill { plain: true; text: 'Deny'; enabled: !page.working; onClicked: page.asked.deny(page.asked.question) }
        }
        Text {
            textFormat: Text.PlainText
            visible: page.key.working
            text: page.here ? 'Signing.' : page.key.phase === 'unlock' ? 'Enter the PIN on the device.' : page.key.phase === 'site' ? 'Approve it on the device.' : 'Waiting for the device.'
            color: Theme.ink; font.pixelSize: 15
            Layout.topMargin: 32
        }
    }
}
