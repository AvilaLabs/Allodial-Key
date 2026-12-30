import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// A button: filled for the way forward, soft for something a page also offers, plain for the rest
AbstractButton {
    id: self
    property bool plain: false
    property bool soft: false
    padding: 9
    leftPadding: 18
    rightPadding: 18
    Layout.minimumWidth: implicitWidth      // what stands beside it gives way
    font.pixelSize: 14
    font.weight: plain ? 400 : 500
    opacity: enabled ? 1 : 0.35
    // a key held down is one press, also where the keyboard says otherwise.  It would agree to a question before it was read
    function isHeld(e) { return e.isAutoRepeat && [Qt.Key_Space, Qt.Key_Return, Qt.Key_Enter, Qt.Key_Select].includes(e.key) }
    Keys.onPressed: (e) => { e.accepted = isHeld(e) }
    Keys.onReleased: (e) => { e.accepted = isHeld(e) }
    HoverHandler { cursorShape: Qt.PointingHandCursor }
    contentItem: Text {
        textFormat: Text.PlainText
        text: self.text
        font: self.font
        color: self.plain ? Theme.mid : self.soft ? Theme.ink : Theme.main
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
    }
    background: Rectangle {
        radius: height / 2
        color: self.soft ? (self.hovered || self.down ? Theme.line : Theme.on) : !self.plain ? Theme.ink : self.hovered || self.down ? Theme.on : 'transparent'
        Rectangle {
            anchors.fill: parent
            anchors.margins: -3
            radius: height / 2
            color: 'transparent'
            border.width: 2
            border.color: Theme.dim
            visible: self.visualFocus
        }
    }
}
