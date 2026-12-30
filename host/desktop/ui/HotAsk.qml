import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// What the owner is about to sign, as a device would show it, and then the password of the seed on this computer
Rectangle {
    id: page
    required property var hot
    property bool seen: false
    property bool mayForget: true
    visible: hot.asking
    color: Theme.main
    onVisibleChanged: { seen = false; password.clear(); scroll.contentY = 0; if (visible) pause.restart(); ready = false }
    property bool ready: false      // in view long enough to be read
    Timer { id: pause; interval: 700; onTriggered: page.ready = true }
    Component.onCompleted: if (visible) pause.restart()     // in a window of its own it is there from the start
    MouseArea { anchors.fill: parent; hoverEnabled: true; acceptedButtons: Qt.AllButtons; onWheel: (w) => w.accepted = true }

    ColumnLayout {
        anchors.centerIn: parent
        width: Math.min(460, parent.width - 128)
        spacing: 0
        Image { source: 'logo.svg'; sourceSize: Qt.size(34, 34); Accessible.ignored: true; Layout.bottomMargin: 22 }
        Text {
            textFormat: Text.PlainText
            text: page.seen ? 'The password of the seed' : 'Is this what you want to sign?'
            color: Theme.ink; font.pixelSize: 28; font.letterSpacing: -0.5
            wrapMode: Text.Wrap; Layout.fillWidth: true
            Accessible.role: Accessible.Heading
        }
        Flickable {
            id: scroll
            visible: !page.seen
            Layout.fillWidth: true
            Layout.topMargin: 18
            Layout.preferredHeight: Math.min(contentHeight, page.height - 260)
            contentHeight: lines.implicitHeight
            boundsBehavior: Flickable.StopAtBounds
            clip: true
            ScrollBar.vertical: ScrollBar { policy: scroll.contentHeight > scroll.height ? ScrollBar.AlwaysOn : ScrollBar.AlwaysOff }
            ColumnLayout {
                id: lines
                width: scroll.width - 12
                spacing: 12
                Repeater {
                    model: page.hot.shows
                    ColumnLayout {
                        id: line
                        required property var modelData
                        Layout.fillWidth: true
                        spacing: 2
                        Text { textFormat: Text.PlainText; text: line.modelData.head; color: Theme.dim; font.pixelSize: 13 }
                        Text { textFormat: Text.PlainText; text: line.modelData.value; color: Theme.ink; font.pixelSize: 15; lineHeight: 1.2; wrapMode: Text.WrapAtWordBoundaryOrAnywhere; Layout.fillWidth: true }
                    }
                }
            }
        }
        TextField {
            id: password
            visible: page.seen
            enabled: !page.hot.busy
            Layout.fillWidth: true
            Layout.topMargin: 18
            echoMode: TextInput.Password
            inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
            color: Theme.ink; font.pixelSize: 15
            leftPadding: 14; rightPadding: 14; topPadding: 9; bottomPadding: 9
            Accessible.name: 'The password of the seed'
            onAccepted: sign.clicked()
            background: Rectangle { radius: height / 2; color: 'transparent'; border.color: password.activeFocus ? Theme.dim : Theme.line }
        }
        Text {
            textFormat: Text.PlainText
            visible: page.hot.error !== ''
            text: page.hot.error
            color: Theme.red; font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap
            Layout.fillWidth: true; Layout.topMargin: 14
            Accessible.role: Accessible.AlertMessage
        }
        RowLayout {
            Layout.topMargin: 26
            Layout.fillWidth: true
            spacing: 8
            Pill {
                id: sign
                text: page.seen ? 'Sign' : 'Yes, go on'
                enabled: page.seen ? !page.hot.busy && password.length > 0 : page.ready
                onClicked: {
                    if (!enabled) return
                    if (!page.seen) { page.seen = true; password.forceActiveFocus(); return }
                    page.hot.approve(password.text)
                    password.clear()
                }
            }
            Pill { plain: true; text: 'Cancel'; enabled: !page.hot.busy; onClicked: page.hot.refuse() }
            Item { Layout.fillWidth: true }
            Pill { visible: page.seen && page.mayForget; plain: true; text: 'I forgot it'; enabled: !page.hot.busy; onClicked: page.hot.enterWords() }
        }
    }
}
