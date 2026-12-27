import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// The browser extension: connecting it, and what is left to do in the browser itself
ColumnLayout {
    id: section
    required property var browsers
    property bool steps: false
    readonly property bool connected: browsers.names.length > 0
    spacing: 0

    component Said: Text { textFormat: Text.PlainText; font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap; Layout.fillWidth: true }

    Text { textFormat: Text.PlainText; text: 'In the browser'; color: Theme.ink; font.pixelSize: 15; font.weight: 500; Layout.fillWidth: true; Accessible.role: Accessible.Heading }
    Said { text: section.browsers.text; color: Theme.mid; Layout.topMargin: 6 }
    Said { visible: section.connected; text: 'Connected for ' + section.browsers.names.join(', ') + '.'; color: Theme.ink; Layout.topMargin: 8 }
    Said { visible: text !== ''; text: section.browsers.error; color: Theme.red; Layout.topMargin: 8; Accessible.role: Accessible.AlertMessage }
    ColumnLayout {
        visible: section.connected && section.steps
        Layout.fillWidth: true
        Layout.topMargin: 12
        spacing: 8
        Said { text: section.browsers.folderText; color: Theme.ink }
        TextEdit {
            text: section.browsers.folder
            textFormat: TextEdit.PlainText
            readOnly: true; selectByMouse: true; wrapMode: TextEdit.WrapAnywhere
            color: Theme.mid; selectionColor: Theme.line; selectedTextColor: Theme.ink
            font.pixelSize: 13; font.family: 'monospace'
            Layout.fillWidth: true
            Accessible.name: 'The folder of the extension'
        }
        Repeater {
            model: section.browsers.steps
            ColumnLayout {
                id: step
                required property var modelData
                Layout.fillWidth: true
                Layout.topMargin: 4
                spacing: 2
                Said { text: step.modelData.of; color: Theme.ink; font.weight: 500 }
                Said { text: step.modelData.says; color: Theme.mid }
            }
        }
    }
    RowLayout {
        Layout.topMargin: 12
        spacing: 8
        Pill { visible: !section.connected; soft: true; text: 'Connect the browser'; onClicked: { section.browsers.connect_(); section.steps = true } }
        Pill { visible: section.connected && !section.steps; soft: true; text: 'How to add it'; onClicked: section.steps = true }
        Pill { visible: section.connected && section.steps; soft: true; text: 'Show the folder'; onClicked: section.browsers.showFolder() }
        Pill { visible: section.connected; plain: true; text: 'Disconnect'; onClicked: { section.steps = false; section.browsers.disconnect_() } }
    }
}
