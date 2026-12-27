import QtQuick

// A paragraph, word by word, so that some of its words can be Terms
Flow {
    id: self
    property var words: []
    property color color: Theme.mid
    property int size: 15
    property string plainText: words.map(w => w.map(p => p.text).join('')).join(' ')
    Accessible.role: Accessible.Paragraph
    Accessible.name: plainText
    TextMetrics { id: space; font.pixelSize: self.size; text: 'n n' }
    TextMetrics { id: tight; font.pixelSize: self.size; text: 'nn' }
    spacing: Math.round(space.advanceWidth - tight.advanceWidth)
    Repeater {
        model: self.words
        Row {
            id: word
            required property var modelData
            Repeater {
                model: word.modelData
                Loader {
                    id: piece
                    required property var modelData
                    sourceComponent: modelData.meaning ? marked : unmarked
                    Component {
                        id: marked
                        Term { word: piece.modelData.text; meaning: piece.modelData.meaning; size: self.size }
                    }
                    Component {
                        id: unmarked
                        Text { textFormat: Text.PlainText; text: piece.modelData.text; font.pixelSize: self.size; lineHeight: 1.2; color: self.color }
                    }
                }
            }
        }
    }
}
