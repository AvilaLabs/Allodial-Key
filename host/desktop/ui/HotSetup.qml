import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Making a seed on this computer, or entering the words of one, step by step
Rectangle {
    id: page
    required property var hot
    readonly property string step: hot.step
    visible: step !== ''
    color: Theme.main
    onStepChanged: {
        typed.clear(); first.clear(); second.clear()
        alone.checked = false
        scroll.contentY = 0
        if (step === 'enter') typed.forceActiveFocus()
        else if (step === 'password') first.forceActiveFocus()
    }
    MouseArea { anchors.fill: parent; hoverEnabled: true; acceptedButtons: Qt.AllButtons; onWheel: (w) => w.accepted = true }

    component Said: Text { textFormat: Text.PlainText; font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap; Layout.fillWidth: true }
    component Field: TextField {
        id: field
        color: Theme.ink; placeholderTextColor: Theme.dim
        font.pixelSize: 15
        leftPadding: 14; rightPadding: 14; topPadding: 9; bottomPadding: 9
        inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
        onSelectedTextChanged: if (echoMode === TextInput.Normal) deselect()       // so that no word gets to a clipboard
        background: Rectangle { radius: height / 2; color: 'transparent'; border.color: field.activeFocus ? Theme.dim : Theme.line }
    }

    Flickable {
        id: scroll
        anchors { left: parent.left; right: parent.right; top: parent.top; bottom: foot.top; leftMargin: 64; rightMargin: 64; bottomMargin: 12 }
        contentHeight: column.y + column.height
        boundsBehavior: Flickable.StopAtBounds
        clip: contentHeight > height
        ScrollBar.vertical: ScrollBar { policy: scroll.contentHeight > scroll.height ? ScrollBar.AlwaysOn : ScrollBar.AlwaysOff }
        ColumnLayout {
            id: column
            width: Math.min(620, scroll.width - 12)
            y: Math.max(12, (scroll.height - height) / 2)
            spacing: 0
            Text {
                textFormat: Text.PlainText
                text: page.hot.title
                color: Theme.ink; font.pixelSize: 28; font.letterSpacing: -0.5
                wrapMode: Text.Wrap; Layout.fillWidth: true
                Accessible.role: Accessible.Heading
            }
            Words { words: page.hot.text; Layout.fillWidth: true; Layout.topMargin: 10 }
            ColumnLayout {
                visible: page.hot.points.length > 0
                Layout.fillWidth: true
                Layout.topMargin: 22
                spacing: 18
                Repeater {
                    model: page.hot.points
                    RowLayout {
                        id: point
                        required property var modelData
                        Layout.fillWidth: true
                        spacing: 14
                        Text { textFormat: Text.PlainText; text: '\u2013'; color: Theme.red; font.pixelSize: 15; lineHeight: 1.2; Layout.alignment: Qt.AlignTop }
                        Words { words: point.modelData; color: Theme.red; Layout.fillWidth: true }
                    }
                }
            }

            // the words, down the columns as they are written on paper
            GridLayout {
                visible: page.step === 'words'
                Layout.fillWidth: true
                Layout.topMargin: 22
                columns: 4
                rows: 6
                flow: GridLayout.TopToBottom
                columnSpacing: 12
                rowSpacing: 8
                Repeater {
                    model: page.hot.words
                    RowLayout {
                        id: word
                        required property string modelData
                        required property int index
                        Layout.fillWidth: true
                        Layout.preferredWidth: 1
                        spacing: 10
                        Text { textFormat: Text.PlainText; text: word.index + 1; color: Theme.dim; font.pixelSize: 14; horizontalAlignment: Text.AlignRight; Layout.preferredWidth: 20 }
                        Text { textFormat: Text.PlainText; text: word.modelData; color: Theme.ink; font.pixelSize: 17; font.weight: 500; Layout.fillWidth: true }
                    }
                }
            }

            // some of them again
            GridLayout {
                visible: page.step === 'confirm'
                Layout.fillWidth: true
                Layout.topMargin: 22
                columns: 2
                columnSpacing: 12
                rowSpacing: 10
                Repeater {
                    id: asked
                    model: page.hot.places
                    RowLayout {
                        id: entry
                        required property int modelData
                        required property int index
                        property alias field: one
                        Layout.fillWidth: true
                        Layout.preferredWidth: 1
                        spacing: 10
                        Text { textFormat: Text.PlainText; text: entry.modelData; color: Theme.dim; font.pixelSize: 14; horizontalAlignment: Text.AlignRight; Layout.preferredWidth: 20 }
                        Field {
                            id: one
                            Layout.fillWidth: true
                            Accessible.name: 'Word ' + entry.modelData
                            maximumLength: 20
                            onAccepted: if (entry.index + 1 < asked.count) asked.itemAt(entry.index + 1).field.forceActiveFocus(); else on.clicked()
                        }
                    }
                }
            }

            // those of a seed there is
            Rectangle {
                visible: page.step === 'enter'
                Layout.fillWidth: true
                Layout.topMargin: 18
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
                    onSelectedTextChanged: deselect()
                    Accessible.name: 'The words'
                    KeyNavigation.priority: KeyNavigation.BeforeItem
                    KeyNavigation.tab: page.hot.again ? on : alone
                    background: null
                }
            }
            RowLayout {
                visible: page.step === 'enter' && !page.hot.again
                Layout.fillWidth: true
                Layout.topMargin: 12
                spacing: 6
                CheckBox { id: alone; Accessible.name: 'No device and no other computer uses these words'; palette.windowText: Theme.ink; Layout.leftMargin: -2 }
                Said { text: 'No device and no other computer uses these words. The app cannot check that.'; color: Theme.ink }
            }

            // the password
            ColumnLayout {
                visible: page.step === 'password'
                Layout.fillWidth: true
                Layout.maximumWidth: 400
                Layout.topMargin: 22
                spacing: 10
                Field { id: first; Layout.fillWidth: true; echoMode: TextInput.Password; placeholderText: 'At least ' + page.hot.least + ' characters'; Accessible.name: 'The password'; onAccepted: second.forceActiveFocus() }
                Field { id: second; Layout.fillWidth: true; echoMode: TextInput.Password; placeholderText: 'The same again'; Accessible.name: 'The password again'; onAccepted: on.clicked() }
                Said { text: 'A few words that nobody would guess are good. There is no way to reset it but the words on paper.'; color: Theme.mid }
            }
            Said { visible: page.hot.error !== ''; text: page.hot.error; color: Theme.red; Layout.topMargin: 18; Accessible.role: Accessible.AlertMessage }
        }
    }

    RowLayout {
        id: foot
        anchors { left: parent.left; right: parent.right; bottom: parent.bottom; leftMargin: 64; rightMargin: 64; bottomMargin: 32 }
        spacing: 8
        Pill { plain: true; text: 'Cancel'; Layout.leftMargin: -18; enabled: !page.hot.busy; onClicked: page.hot.close() }
        Item { Layout.fillWidth: true }
        Text { textFormat: Text.PlainText; visible: page.hot.busy; text: 'Locking it with the password'; color: Theme.dim; font.pixelSize: 14 }
        Pill { plain: true; visible: page.step === 'warn'; enabled: page.hot.error === ''; text: 'I have words already'; onClicked: page.hot.enterWords() }
        Pill { plain: true; visible: page.step === 'confirm'; text: 'Show the words again'; onClicked: page.hot.newWords() }
        Pill {
            id: on
            enabled: !page.hot.busy && ({ warn: page.hot.error === '', enter: typed.length > 0 && (page.hot.again || alone.checked),
                                          password: first.length > 0 && second.length > 0 })[page.step] !== false
            text: ({ warn: 'Make the words', words: 'I have written them down', password: 'Keep the seed here' })[page.step] ?? 'Continue'
            onClicked: {
                if (!enabled) return
                switch (page.step) {
                case 'warn': page.hot.newWords(); break
                case 'words': page.hot.written(); break
                case 'confirm': page.hot.confirm(Array.from({ length: asked.count }, (_, i) => asked.itemAt(i).field.text)); break
                case 'enter': page.hot.entered(typed.text, alone.checked); break
                case 'password': page.hot.make(first.text, second.text); first.clear(); second.clear(); first.forceActiveFocus(); break
                }
            }
        }
    }
}
