import QtQuick
import QtQuick.Controls

// Only the question for a passkey, when a browser asks and the seed is on this computer (asking.py)
ApplicationWindow {
    id: win
    required property var hot
    visible: true
    width: 600; height: 440
    minimumWidth: 480; minimumHeight: 400
    title: 'Allodial Key'
    color: Theme.main
    font.pixelSize: 14
    Component.onCompleted: { raise(); requestActivate() }
    onClosing: win.hot.refuse()
    HotAsk { anchors.fill: parent; hot: win.hot; mayForget: false }
}
