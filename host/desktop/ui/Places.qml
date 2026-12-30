import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// The places that take the everyday key itself, and what a replaced one leaves to do there
ColumnLayout {
    id: places
    required property var key
    required property var hot
    required property var ways
    property bool moving: false         // away from the seed on this computer, which should not wait a week
    readonly property int untold: key.places.filter(p => p.due === 'here' && !p.inbox).length
    readonly property int signed: key.places.filter(p => p.due === 'waiting').length
    visible: key.everyday && key.places.length > 0
    spacing: 0

    component Said: Text { textFormat: Text.PlainText; font.pixelSize: 14; lineHeight: 1.35; wrapMode: Text.Wrap; Layout.fillWidth: true }

    Said { text: 'Places that take this key'; color: Theme.mid; Layout.bottomMargin: 4 }
    Repeater {
        model: places.key.places
        RowLayout {
            id: place
            required property var modelData
            Layout.fillWidth: true
            Layout.preferredHeight: 36
            spacing: 12
            Text { text: place.modelData.name; color: Theme.ink; font.pixelSize: 15; textFormat: Text.PlainText; elide: Text.ElideMiddle; Layout.maximumWidth: 260 }
            Text {
                textFormat: Text.PlainText
                text: place.modelData.again && place.modelData.due ? 'has to be signed again'
                    : place.modelData.refused !== '' && place.modelData.due ? 'refused the new one'
                    : ({ here: 'has the old one', waiting: 'signed, not sent yet', elsewhere: 'an inbox, not in this app', lost: 'left with the old seed' })[place.modelData.due] ?? 'up to date'
                color: place.modelData.due ? Theme.copper : Theme.dim; font.pixelSize: 13
            }
            Item { Layout.fillWidth: true }
            Pill {
                visible: !place.modelData.due && !place.modelData.inbox && places.ways.place !== place.modelData.name
                enabled: !places.key.working && !places.key.seedReplaced
                plain: true
                text: 'Other ways in'
                Accessible.name: 'Other ways in at ' + place.modelData.name
                onClicked: places.ways.open(place.modelData.name)
            }
            Pill {
                readonly property bool signed: place.modelData.due === 'waiting'
                visible: signed || place.modelData.due === 'here'
                enabled: !places.key.working && !places.key.seedReplaced
                soft: true
                text: signed ? 'Send it now' : 'Give it the new one'
                Accessible.name: signed ? 'Send it to ' + place.modelData.name + ' now' : 'Give ' + place.modelData.name + ' the new key'
                onClicked: if (signed) places.key.send(place.modelData.name); else places.key.tell(place.modelData.name)
            }
        }
    }
    OtherWays { ways: places.ways; key: places.key; hot: places.hot; Layout.fillWidth: true; Layout.topMargin: 10; Layout.bottomMargin: 10 }
    Said {
        visible: key.places.some(p => p.fewer)
        text: 'Seeds were added, and ' + (key.places.filter(p => p.fewer).length > 1 ? 'some places know' : 'one place knows')
              + ' only the first ones. Finish these before a seed on the device is replaced: after that they could not be told any more.'
        color: Theme.ink; Layout.topMargin: 6
    }
    Said {
        visible: places.key.places.some(p => p.again && p.due)
        text: 'What was signed for ' + (places.key.places.filter(p => p.again && p.due).length > 1 ? 'some places' : 'one place')
              + ' came from an earlier version of this app, and the key it was for is not on this computer any more. So the device has to sign it again.'
        color: Theme.ink; Layout.topMargin: 6
    }
    Said {
        visible: places.key.places.some(p => p.tor && p.due)
        text: (places.key.places.filter(p => p.tor && p.due).length > 1 ? 'Some of these are onion addresses' : 'One of these is an onion address')
              + ', and only Tor gets there. It waits until you choose Go through Tor.'
        color: Theme.ink; Layout.topMargin: 6
    }
    Said {
        visible: places.signed > 0
        text: 'What is signed goes out by itself, one place at a time, while this app is open.'
        color: Theme.mid; Layout.topMargin: 6
    }
    RowLayout {
        visible: places.untold > 0 || places.signed > 0
        Layout.topMargin: 10
        spacing: 6
        CheckBox {
            enabled: !places.key.working
            checked: places.key.throughTor
            onToggled: { places.key.setTor(checked); checked = Qt.binding(() => places.key.throughTor) }
            Accessible.name: 'Go through Tor'; palette.windowText: Theme.ink; Layout.leftMargin: -2
        }
        Words { words: places.key.torText; Layout.fillWidth: true }
    }
    RowLayout {
        visible: places.untold > 1 && !places.key.seedReplaced
        Layout.topMargin: 8
        spacing: 8
        Pill { text: 'Give it to all now'; enabled: !places.key.working; onClicked: places.key.tellAll(false) }
        Pill { soft: true; visible: !places.moving; text: 'Spread over a week'; enabled: !places.key.working; onClicked: places.key.tellAll(true) }
    }
    Said {
        visible: places.key.working && places.key.phase === 'tell'
        text: places.key.state === 'here' ? 'Signing.' : 'Approve it on the device. It may ask more than once.'
        color: Theme.ink; Layout.topMargin: 8
    }
    Said {
        visible: places.key.working && places.key.phase === 'send'
        text: 'Sending.' + (places.key.throughTor ? ' Through Tor this can take a minute.' : '')
        color: Theme.ink; Layout.topMargin: 8
    }
    Words {
        visible: places.untold > 1 && !places.key.seedReplaced && !places.moving
        words: places.key.spreadText; Layout.fillWidth: true; Layout.topMargin: 12
    }
}
