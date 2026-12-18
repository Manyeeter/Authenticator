import QtQuick

// Stands in for qs.Ui's KeyboardPanel in the offscreen harness. The real panel
// is a full-screen layer-shell window, which has no offscreen backend; the
// widget's logic does not depend on that, so this keeps the same properties
// and sizing helpers and lays the content out in a plain Item.
Item {
  id: root

  required property Item anchorItem
  required property QtObject bar
  property var owner: null
  property bool open: false
  property int contentWidth: 280
  property int contentHeight: 200
  property Item focusTarget: null
  default property alias contentItem: contentHolder.children

  width: contentWidth
  height: contentHeight
  visible: open

  onOpenChanged: {
    if (open && focusTarget) Qt.callLater(function() {
      if (root.open && root.focusTarget) root.focusTarget.forceActiveFocus()
    })
    if (!open && owner && typeof owner.close === "function")
      owner.close()
  }

  function close() {
    if (owner && "close" in owner) owner.close()
    else root.open = false
  }

  function fittedContentWidth(width, cap) {
    var desired = Math.max(1, Number(width) || 1)
    var maxWidth = cap !== undefined && Number(cap) > 0 ? Number(cap) : desired
    return Math.round(Math.min(desired, maxWidth))
  }

  function fittedContentHeight(implicitHeight, cap) {
    var desired = Math.max(1, Number(implicitHeight) || 1)
    var maxHeight = cap !== undefined && Number(cap) > 0 ? Number(cap) : desired
    return Math.round(Math.min(desired, maxHeight))
  }

  Item {
    id: contentHolder
    anchors.fill: parent
  }
}
