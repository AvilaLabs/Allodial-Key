pragma Singleton
import QtQuick

QtObject {
    property bool dark: Qt.styleHints.colorScheme === Qt.ColorScheme.Dark
    readonly property color main: dark ? '#171717' : '#ffffff'
    readonly property color side: dark ? '#0d0d0d' : '#f9f9f9'
    readonly property color on: dark ? '#262626' : '#ececec'
    readonly property color ink: dark ? '#ececec' : '#0d0d0d'
    readonly property color mid: dark ? '#b4b4b4' : '#5d5d5d'
    readonly property color dim: dark ? '#8f8f8f' : '#737373'
    readonly property color line: dark ? '#333333' : '#e2e2e2'
    readonly property color red: dark ? '#ff8a7d' : '#c0271a'
    readonly property color copper: dark ? '#dd8050' : '#b45529'
}
