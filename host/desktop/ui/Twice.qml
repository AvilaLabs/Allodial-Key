import QtQuick

// A button that asks once more before it does what cannot be taken back.  The second half of a double click is no answer
Pill {
    id: self
    property bool sure: false
    signal agreed
    onSureChanged: if (sure) pause.restart()
    onClicked: if (!sure) sure = true; else if (!pause.running) agreed()
    Timer { id: pause; interval: 600 }
}
