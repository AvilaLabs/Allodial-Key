import QtQuick
import QtQuick.Controls

// A word with a definition: small circles under it, and the definition above it while the mouse is on it, while it has
// the keyboard's focus, or after a click
FocusScope {
    id: self
    property string word
    property string meaning
    property int size: 15
    property bool held: false
    readonly property bool shown: hover.hovered || activeFocus || held
    activeFocusOnTab: true
    implicitWidth: label.implicitWidth
    implicitHeight: label.implicitHeight
    Accessible.role: Accessible.StaticText
    Accessible.name: word
    Accessible.description: meaning
    Keys.onEscapePressed: { held = false; focus = false }
    HoverHandler { id: hover; cursorShape: Qt.WhatsThisCursor }
    TapHandler { onTapped: self.held = !self.held }

    Text {
        textFormat: Text.PlainText
        id: label
        text: self.word
        font.pixelSize: self.size
        lineHeight: 1.2
        color: self.shown ? Theme.copper : Theme.ink
    }
    Row {
        anchors.horizontalCenter: label.horizontalCenter
        y: label.baselineOffset + 5
        spacing: 2.6
        Repeater {
            model: Math.max(1, Math.floor((label.implicitWidth + 2.6) / 4.6))
            Rectangle { width: 2; height: 2; radius: 1; color: Theme.copper }
        }
    }
    Popup {
        id: bubble
        visible: self.shown
        closePolicy: Popup.NoAutoClose
        focus: false
        width: 300
        padding: 14
        margins: 12     // never outside the window
        x: (self.width - width) / 2
        y: -height - 6
        contentItem: Text {
            textFormat: Text.PlainText
            text: self.meaning
            wrapMode: Text.Wrap
            font.pixelSize: 13
            lineHeight: 1.4
            color: Theme.main
        }
        background: Rectangle { color: Theme.ink; radius: 10 }
        enter: Transition { NumberAnimation { property: 'opacity'; from: 0; to: 1; duration: 90 } }
    }
}
