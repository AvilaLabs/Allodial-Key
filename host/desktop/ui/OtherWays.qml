import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Whether a site may let in anybody without the owner's keys
ColumnLayout {
    id: self
    required property var ways
    required property var key
    required property var hot
    readonly property bool working: key.working
    visible: ways.place !== ''
    onVisibleChanged: typed.clear()
    spacing: 0

    component Said: Text { textFormat: Text.PlainText; font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap; color: Theme.ink; Layout.fillWidth: true }

    Text {
        text: 'Other ways in at ' + self.ways.place
        textFormat: Text.PlainText; color: Theme.ink; font.pixelSize: 17; wrapMode: Text.WrapAtWordBoundaryOrAnywhere
        Layout.fillWidth: true
        Accessible.role: Accessible.Heading
    }
    Words { words: self.ways.about; Layout.fillWidth: true; Layout.topMargin: 6 }
    Said { visible: !self.ways.asked; text: self.ways.note; color: Theme.mid; Layout.topMargin: 8 }
    Said { visible: text !== ''; text: self.ways.stands; Layout.topMargin: 10 }
    Said { visible: self.ways.needsWords; text: self.ways.wordsText; Layout.topMargin: 10 }
    Rectangle {
        visible: self.ways.needsWords && self.hot.here
        Layout.fillWidth: true
        Layout.topMargin: 10
        implicitHeight: 118
        radius: 14
        color: 'transparent'
        border.color: typed.activeFocus ? Theme.dim : Theme.line
        TextArea {
            id: typed
            anchors.fill: parent
            padding: 14
            clip: true
            color: Theme.ink; font.pixelSize: 15; wrapMode: TextEdit.Wrap
            textFormat: TextEdit.PlainText
            inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
            onSelectedTextChanged: deselect()       // so that no word gets to a clipboard
            Accessible.name: 'The words'
            KeyNavigation.priority: KeyNavigation.BeforeItem
            KeyNavigation.tab: check
            background: null
        }
    }
    Said { visible: text !== ''; text: self.ways.error; color: Theme.red; Layout.topMargin: 10; Accessible.role: Accessible.AlertMessage }
    RowLayout {
        Layout.topMargin: 12
        spacing: 8
        Pill { visible: !self.ways.asked; text: 'Ask the site'; enabled: !self.working; onClicked: self.ways.ask() }
        Pill { visible: self.ways.needsWords && !self.hot.here; text: 'I typed them'; enabled: !self.working; onClicked: self.ways.lookForWords() }
        Pill { id: check; visible: self.ways.needsWords && self.hot.here; text: 'Check'; enabled: !self.working && typed.length > 0; onClicked: if (self.ways.typed(typed.text)) typed.clear() }
        Pill { visible: self.ways.may; text: 'Allow no other way in'; enabled: !self.working; onClicked: self.ways.allow(false) }
        Pill { visible: self.ways.only; soft: true; text: 'Allow other ways in again'; enabled: !self.working; onClicked: self.ways.allow(true) }
        Pill { plain: true; text: 'Close'; enabled: !self.working; onClicked: self.ways.close() }
    }
    Said {
        visible: self.working && ['ways', 'ways-ask', 'unlock'].includes(self.key.phase)
        text: self.key.phase === 'ways-ask' ? 'Asking the site.' : self.key.phase === 'unlock' ? 'Enter the PIN on the device.'
            : self.key.state === 'here' ? 'Signing.' : 'Approve it on the device.'
        Layout.topMargin: 8
    }
}
