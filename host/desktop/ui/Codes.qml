import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Codes for a phone's camera, one after the other, over whatever else is open
Rectangle {
    id: page
    property var codes: []
    property string title
    property var text: []
    property string done: 'Done'
    property int at: 0
    signal closed()
    visible: codes.length > 0
    color: Theme.main
    onCodesChanged: at = 0

    Timer { interval: 200; repeat: true; running: page.visible && page.codes.length > 1; onTriggered: page.at = (page.at + 1) % page.codes.length }
    MouseArea { anchors.fill: parent; hoverEnabled: true; acceptedButtons: Qt.AllButtons; onWheel: (w) => w.accepted = true }

    ColumnLayout {
        anchors.centerIn: parent
        width: Math.min(460, parent.width - 128)
        spacing: 0
        Text {
            textFormat: Text.PlainText
            text: page.title
            color: Theme.ink; font.pixelSize: 28; font.letterSpacing: -0.5
            Layout.fillWidth: true
            Accessible.role: Accessible.Heading
        }
        Words { words: page.text; Layout.fillWidth: true; Layout.topMargin: 10 }
        Rectangle {
            color: 'white'      // in the dark too: a camera looks for dark on light
            radius: 12
            Layout.topMargin: 18
            Layout.preferredWidth: image.width
            Layout.preferredHeight: image.height
            Image {
                id: image
                // whole pixels for each square, or some come out wider than others
                readonly property int times: Math.max(1, Math.floor(Math.min(460, page.height - 250) / Math.max(1, implicitWidth)))
                width: implicitWidth * times; height: width
                source: page.codes.length ? page.codes[Math.min(page.at, page.codes.length - 1)] : ''
                smooth: false
                Accessible.name: 'A code for the camera of the phone'
            }
        }
        Text {
            textFormat: Text.PlainText
            visible: page.codes.length > 1
            text: page.codes.length + ' codes, over and over'
            color: Theme.dim; font.pixelSize: 14; wrapMode: Text.Wrap
            Layout.fillWidth: true; Layout.topMargin: 10
        }
        Pill { text: page.done; Layout.topMargin: 16; onClicked: page.closed() }
    }
}
