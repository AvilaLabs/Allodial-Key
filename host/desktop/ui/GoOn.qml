import QtQuick
import QtQuick.Layouts

// The first everyday key, though the device has a list that does not open with it.
ColumnLayout {
    id: goOn
    required property var key

    spacing: 10
    Layout.fillWidth: true
    Layout.topMargin: 14
    Text {
        textFormat: Text.PlainText
        text: goOn.key.closedText
        color: Theme.ink; font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap; Layout.fillWidth: true
    }
    Pill { soft: true; text: 'Go on without that list'; onClicked: goOn.key.addEverydayAnyway() }
}
