import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ApplicationWindow {
    id: win
    required property var model
    required property var key
    required property var passwords
    required property var approvals
    required property var inbox
    required property var accounts
    required property var hot
    required property var browsers
    required property var ways
    property string tab: 'device'
    readonly property bool setup: !key.shown
    property int point: 0       // which of the step's points the drawing shows
    readonly property bool covered: win.approvals.asking     // nothing below the question takes a key press either
    visible: true
    width: 920; height: 620
    minimumWidth: 860; minimumHeight: 560
    title: 'Allodial Key'
    color: Theme.main
    font.pixelSize: 14

    onActiveChanged: if (active) win.key.look()
    onTabChanged: { help.close(); if (tab === 'passwords') win.passwords.look(); else { win.passwords.hide(); win.key.look() } }
    onClosing: (close) => {
        if ((win.model.busy && win.model.name === 'install') || (win.key.updating)) {
            close.accepted = false
            wait.visible = true
        }
    }
    Connections {
        target: win.model
        property string last: ''
        function onChanged() {
            if (win.model.name !== last) { last = win.model.name; win.point = 0; help.close(); wait.visible = false; erase.checked = false }
            if (win.model.phase === 'pin') win.point = 3
        }
    }

    // -- the top line
    RowLayout {
        id: top
        enabled: !win.covered
        anchors { left: parent.left; right: parent.right; top: parent.top; leftMargin: 32; rightMargin: 24; topMargin: 20 }
        spacing: 10
        Image { source: 'logo.svg'; sourceSize: Qt.size(22, 22); Accessible.ignored: true }
        Text { textFormat: Text.PlainText; text: 'Allodial Key'; color: Theme.ink; font.pixelSize: 14; font.weight: 500 }
        Item { implicitWidth: 14 }
        Repeater {
            model: win.setup || win.hot.step !== '' ? [] : [['device', 'Device'], ['passwords', 'Passwords'], ...(win.accounts.some || win.tab === 'accounts' ? [['accounts', 'Accounts']] : []), ...(win.inbox.added || win.inbox.damaged || win.tab === 'inbox' ? [['inbox', 'Inbox']] : [])]
            AbstractButton {
                id: tabButton
                required property var modelData
                text: modelData[1]
                checked: win.tab === modelData[0]
                padding: 7; leftPadding: 14; rightPadding: 14
                font.pixelSize: 14
                Accessible.role: Accessible.PageTab
                HoverHandler { cursorShape: Qt.PointingHandCursor }
                onClicked: win.tab = modelData[0]
                contentItem: Text { textFormat: Text.PlainText; text: tabButton.text; font: tabButton.font; color: tabButton.checked ? Theme.ink : Theme.mid }
                background: Rectangle {
                    radius: height / 2
                    color: tabButton.checked || tabButton.hovered ? Theme.on : 'transparent'
                    border.width: tabButton.visualFocus ? 2 : 0
                    border.color: Theme.dim
                }
            }
        }
        Item { Layout.fillWidth: true }
        AbstractButton {
            id: ask
            implicitWidth: 32; implicitHeight: 32
            Accessible.name: 'Help with this page'
            HoverHandler { cursorShape: Qt.PointingHandCursor }
            onClicked: help.opened ? help.close() : help.open()
            contentItem: Text {
                textFormat: Text.PlainText
                text: '?'
                font.pixelSize: 16; font.weight: 500
                color: help.opened ? Theme.main : Theme.ink
                horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter
            }
            background: Rectangle {
                radius: 16
                color: help.opened ? Theme.ink : ask.hovered ? Theme.on : 'transparent'
                border.width: ask.visualFocus ? 2 : 1
                border.color: ask.visualFocus ? Theme.ink : Theme.dim
            }
            Popup {
                id: help
                x: ask.width - width
                y: ask.height + 10
                width: 372
                height: Math.min(implicitHeight, win.height - 90)
                padding: 22
                closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutsideParent
                background: Rectangle { color: Theme.main; radius: 14; border.color: Theme.line }
                contentItem: Flickable {
                    implicitHeight: answers.implicitHeight
                    contentHeight: answers.implicitHeight
                    clip: true
                    boundsBehavior: Flickable.StopAtBounds
                    ScrollBar.vertical: ScrollBar {}
                    ColumnLayout {
                        id: answers
                        width: parent.width
                        spacing: 4
                        Repeater {
                            model: win.hot.step !== '' ? win.hot.help : win.setup ? win.model.help : win.tab === 'passwords' ? win.passwords.help : win.tab === 'inbox' ? win.inbox.help : win.tab === 'accounts' ? win.accounts.help : win.hot.here ? win.hot.help : win.key.help
                            ColumnLayout {
                                required property var modelData
                                required property int index
                                Layout.fillWidth: true
                                Layout.topMargin: index ? 14 : 0
                                spacing: 3
                                Text { textFormat: Text.PlainText; text: modelData.ask; color: Theme.ink; font.pixelSize: 14; font.weight: 500; wrapMode: Text.Wrap; Layout.fillWidth: true }
                                Text { textFormat: Text.PlainText; text: modelData.answer; color: Theme.mid; font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap; Layout.fillWidth: true }
                            }
                        }
                    }
                }
            }
        }
    }

    DevicePage {
        enabled: !win.covered
        key: win.key
        hot: win.hot
        browsers: win.browsers
        ways: win.ways
        listening: win.approvals.listening
        visible: !win.setup && win.tab === 'device' && !win.hot.here
        anchors { left: parent.left; right: parent.right; top: top.bottom; bottom: parent.bottom; leftMargin: 64; rightMargin: 64; bottomMargin: 32 }
        onSetUp: { help.close(); win.model.restart(); win.key.hide() }
        onPasswords: win.tab = 'passwords'
        inbox: win.inbox
        onAddInbox: win.tab = 'inbox'
        accounts: win.accounts
        onAddAccount: { win.tab = 'accounts'; win.accounts.begin() }
    }

    HotPage {
        enabled: !win.covered
        key: win.key
        hot: win.hot
        browsers: win.browsers
        ways: win.ways
        inbox: win.inbox
        listening: win.approvals.listening
        visible: !win.setup && win.tab === 'device' && win.hot.here
        anchors { left: parent.left; right: parent.right; top: top.bottom; bottom: parent.bottom; leftMargin: 64; rightMargin: 64; bottomMargin: 32 }
        onPasswords: win.tab = 'passwords'
        onAddInbox: win.tab = 'inbox'
    }

    InboxPage {
        enabled: !win.covered
        key: win.key
        inbox: win.inbox
        visible: !win.setup && win.tab === 'inbox'
        anchors { left: parent.left; right: parent.right; top: top.bottom; bottom: parent.bottom; leftMargin: 64; rightMargin: 64; bottomMargin: 32 }
        onLeave: win.tab = 'device'
    }

    AccountsPage {
        enabled: !win.covered
        key: win.key
        accounts: win.accounts
        visible: !win.setup && win.tab === 'accounts'
        anchors { left: parent.left; right: parent.right; top: top.bottom; bottom: parent.bottom; leftMargin: 64; rightMargin: 64; bottomMargin: 32 }
        onLeave: win.tab = 'device'
    }

    PasswordsPage {
        enabled: !win.covered
        key: win.key
        here: win.hot.here
        list: win.passwords
        asked: win.approvals
        visible: !win.setup && win.tab === 'passwords'
        anchors { left: parent.left; right: parent.right; top: top.bottom; bottom: parent.bottom; leftMargin: 64; rightMargin: 64; bottomMargin: 32 }
    }

    Connections {
        target: win.approvals
        property string errand: ''
        function onArrived() { help.close(); win.alert(0); win.raise(); win.requestActivate() }
        function onChanged() { if (win.approvals.errand !== errand) { errand = win.approvals.errand; if (errand && !win.setup) win.tab = 'passwords' } }
    }
    Connections {
        target: win.accounts
        function onAlarm() { win.alert(0); if (!win.setup && win.hot.step === '') win.tab = 'accounts' }
    }
    Connections {
        target: win.hot
        property string last: ''
        function onChanged() { if (win.hot.step !== last) { last = win.hot.step; help.close() } }
        function onMade() { win.tab = 'device' }
    }
    HotSetup {
        hot: win.hot
        anchors { left: parent.left; right: parent.right; top: top.bottom; bottom: parent.bottom }
        z: 3        // also over what a site asks for: the password may have been forgotten there
    }
    Approve { asked: win.approvals; key: win.key; here: win.hot.here; enabled: win.hot.step === ''; anchors.fill: parent; z: 2 }
    HotAsk { hot: win.hot; anchors.fill: parent; z: 4 }

    // -- the step
    RowLayout {
        visible: win.setup
        enabled: !win.covered
        anchors { left: parent.left; right: parent.right; top: top.bottom; bottom: foot.top; leftMargin: 64; rightMargin: 64 }
        spacing: 56
        Flickable {
            id: scroll
            Layout.fillWidth: true
            Layout.maximumWidth: 504
            Layout.fillHeight: true
            Layout.leftMargin: -12
            contentHeight: step.y + step.height
            boundsBehavior: Flickable.StopAtBounds
            clip: contentHeight > height
            ScrollBar.vertical: ScrollBar { policy: scroll.contentHeight > scroll.height ? ScrollBar.AlwaysOn : ScrollBar.AlwaysOff }
            property string name: win.model.name
            property string error: win.model.error
            onNameChanged: contentY = 0
            onErrorChanged: if (error !== '') Qt.callLater(() => contentY = Math.max(0, contentHeight - height))
            ColumnLayout {
                id: step
                x: 12
                y: Math.max(0, (scroll.height - height) / 2)
                width: scroll.width - 24
                spacing: 0
                Text {
                    textFormat: Text.PlainText
                    text: win.model.title
                    color: Theme.ink
                    font.pixelSize: 28; font.letterSpacing: -0.5
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                    Accessible.role: Accessible.Heading
                }
                Words { words: win.model.text; Layout.fillWidth: true; Layout.topMargin: 10 }

                // its points: on the device's step they are numbered, and each shows its screen
                ColumnLayout {
                    visible: win.model.points.length > 0
                    Layout.fillWidth: true
                    Layout.topMargin: 22
                    spacing: 2
                    Repeater {
                        model: win.model.points
                        Item {
                            id: row
                            required property var modelData
                            required property int index
                            readonly property bool steps: win.model.name === 'seed'
                            readonly property bool now: steps && win.point === index
                            Layout.fillWidth: true
                            implicitHeight: line.implicitHeight + 18
                            Rectangle { anchors.fill: parent; anchors.leftMargin: -12; radius: 10; color: Theme.on; visible: row.now }
                            TapHandler { enabled: row.steps; onTapped: win.point = row.index }
                            HoverHandler { enabled: row.steps; cursorShape: Qt.PointingHandCursor }
                            Text {
                                textFormat: Text.PlainText
                                y: 9
                                text: row.steps ? row.index + 1 : '\u2013'
                                color: row.now ? Theme.ink : Theme.dim
                                font.pixelSize: 15; lineHeight: 1.2
                            }
                            Words { id: line; x: 24; y: 9; width: parent.width - 32; words: row.modelData; color: Theme.ink }
                        }
                    }
                }

                // the board and its port
                ColumnLayout {
                    visible: win.model.name === 'board'
                    Layout.fillWidth: true
                    Layout.topMargin: 24
                    spacing: 8
                    Repeater {
                        model: win.model.boards
                        RowLayout {
                            required property string modelData
                            spacing: 10
                            Rectangle {
                                implicitWidth: 16; implicitHeight: 16; radius: 8
                                color: 'transparent'; border.color: Theme.ink; border.width: 1.4
                                Rectangle { anchors.centerIn: parent; width: 8; height: 8; radius: 4; color: Theme.ink }
                            }
                            Text { textFormat: Text.PlainText; text: modelData; color: Theme.ink; font.pixelSize: 15 }
                        }
                    }
                    Text {
                        textFormat: Text.PlainText
                        Layout.topMargin: 14
                        text: !win.model.looks ? 'This app was started without devices, so it does not look for one.'
                            : win.model.ports.length === 0 ? 'Waiting for it to be plugged in'
                            : win.model.ports.length === 1 ? 'Found, at ' + win.model.port : 'More than one is plugged in. Which one?'
                        color: win.model.ports.length === 1 ? Theme.ink : Theme.dim
                        font.pixelSize: 15
                    }
                    Repeater {
                        model: win.model.ports.length > 1 ? win.model.ports : []
                        RadioButton {
                            required property string modelData
                            text: modelData
                            checked: win.model.port === modelData
                            onClicked: win.model.choose(modelData)
                            palette.windowText: Theme.ink
                        }
                    }
                }

                Text {
                    textFormat: Text.PlainText
                    visible: win.hot.leaving && win.model.name === 'seed'
                    text: 'Make a new seed there. The words you have were on a computer, and this app refuses them.'
                    color: Theme.ink; font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap
                    Layout.fillWidth: true; Layout.topMargin: 18
                }

                // installing
                ColumnLayout {
                    visible: win.model.name === 'install' && win.model.busy
                    Layout.fillWidth: true
                    Layout.topMargin: 28
                    spacing: 10
                    Rectangle {
                        Layout.fillWidth: true
                        implicitHeight: 6; radius: 3
                        color: Theme.on
                        Rectangle {
                            height: 6; radius: 3; color: Theme.copper
                            width: Math.max(6, parent.width * win.model.share)
                            Behavior on width { NumberAnimation { duration: 120 } }
                        }
                    }
                    Text { textFormat: Text.PlainText; text: win.model.phaseText + (win.model.phase === 'write' ? ', ' + Math.floor(win.model.share * 100) + '%' : ''); color: Theme.mid; font.pixelSize: 14 }
                }
                Text {
                    textFormat: Text.PlainText
                    id: wait
                    visible: false
                    text: 'The window can be closed once the installation is finished.'
                    color: Theme.red; font.pixelSize: 14; wrapMode: Text.Wrap
                    Layout.fillWidth: true; Layout.topMargin: 10
                }
                Text {
                    textFormat: Text.PlainText
                    visible: win.model.testSoftware && (win.model.name === 'install' || win.model.name === 'seed') && !win.model.busy
                    text: 'This is test software. A connected computer can change the seed on it, so never keep a real one there.'
                    color: Theme.red; font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap
                    Layout.fillWidth: true; Layout.topMargin: 18
                }
                Text {
                    textFormat: Text.PlainText
                    visible: win.model.error !== ''
                    text: win.model.error
                    color: Theme.red; font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap
                    Layout.fillWidth: true; Layout.topMargin: 18
                    Accessible.role: Accessible.AlertMessage
                }
                CheckBox {
                    id: erase
                    visible: win.model.hasKey
                    onVisibleChanged: checked = false       // asked anew each time: it may be another board
                    text: 'Erase the key on this device'
                    font.pixelSize: 15
                    palette.windowText: Theme.ink
                    Layout.topMargin: 8
                    Layout.leftMargin: -6
                }
            }
        }
        Board {
            screen: win.model.screens.length ? win.model.screens[Math.min(win.point, win.model.screens.length - 1)] : ''
            Layout.alignment: Qt.AlignVCenter
        }
    }

    // -- the bottom line
    RowLayout {
        id: foot
        visible: win.setup
        enabled: !win.covered
        anchors { left: parent.left; right: parent.right; bottom: parent.bottom; leftMargin: 64; rightMargin: 64; bottomMargin: 32 }
        spacing: 8
        Text { textFormat: Text.PlainText; text: 'Step ' + win.model.number + ' of ' + win.model.count; color: Theme.dim; font.pixelSize: 14 }
        Item { Layout.fillWidth: true }
        Pill {
            plain: true
            text: 'Start without a device'
            visible: win.model.name === 'welcome' && !win.hot.again
            onClicked: { help.close(); win.hot.begin() }
        }
        Pill {
            plain: true
            text: 'I already have one'
            visible: win.model.name === 'welcome'
            onClicked: { help.close(); win.key.show() }
        }
        Pill {
            plain: true
            text: 'Back'
            visible: win.model.name === 'board' || win.model.name === 'install'
            enabled: !win.model.busy
            onClicked: win.model.back()
        }
        Text {
            textFormat: Text.PlainText
            visible: win.model.name === 'seed' && win.model.busy
            text: 'Waiting for the device'
            color: Theme.dim; font.pixelSize: 14
        }
        Pill {
            visible: !(win.model.name === 'seed' && win.model.busy)
            enabled: !win.model.busy && !(win.model.name === 'board' && !win.model.port) && !(win.model.hasKey && !erase.checked)
            text: ({ welcome: 'Start', board: 'Continue', install: win.model.hasKey ? 'Erase and install' : win.model.error ? 'Try again' : 'Install',
                     seed: 'Try again', done: 'Continue' })[win.model.name]
            onClicked: {
                switch (win.model.name) {
                case 'install': win.model.install(win.model.hasKey && erase.checked); break
                case 'seed': win.model.onTheDevice(); break
                case 'done': help.close(); win.key.show(); break
                default: win.model.next()
                }
            }
        }
    }
}
