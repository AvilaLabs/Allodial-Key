import QtQuick

// The LilyGO T-Display, with a picture of its real screen
Item {
    id: self
    property string screen: ''
    implicitWidth: 336
    implicitHeight: 168
    Rectangle {                         // the USB socket
        x: 0; anchors.verticalCenter: parent.verticalCenter
        width: 16; height: 40; radius: 4
        color: '#a9a9a9'
    }
    Rectangle {
        x: 6; width: parent.width - 6; height: parent.height
        radius: 9
        color: '#1b1b1d'
        border.color: '#3a3a3d'
        Rectangle {
            x: 20; y: 14; width: 248; height: 140
            radius: 3
            color: 'black'
            Image {
                anchors.centerIn: parent
                width: 240; height: 135
                source: self.screen ? 'screens/' + self.screen + '.png' : ''
                smooth: false
                Accessible.ignored: true
            }
        }
        Repeater {
            model: [22, 116]
            Rectangle {
                required property int modelData
                x: 288; y: modelData; width: 26; height: 30; radius: 4
                color: '#c9c9c9'
                Rectangle { anchors.centerIn: parent; width: 12; height: 12; radius: 6; color: '#2a2a2c' }
            }
        }
    }
}
