import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// The contents of the authenticator popup. The widget owns the state and the
// helper processes; this item renders the list, search, lock screen, add/edit
// forms, QR display, import, export, and security settings.
Item {
  id: root

  property var accounts: []
  property var codesById: ({})
  property int codesRevision: 0
  property real nowSec: 0
  property string page: "list"
  property string copiedId: ""
  property string listErrorCode: ""
  property string formErrorCode: ""
  property bool loading: false
  property bool busy: false

  property bool vaultLocked: false
  property string vaultMode: "none"
  property string unlockErrorCode: ""
  property bool closeOnCopy: false
  property int autoLockMinutes: 15
  property bool lockOnSleep: true
  property bool promptOnOtpWindow: true
  property int clipboardClearSeconds: 60
  property bool screenQrAvailable: false
  property bool autoTypeAvailable: false
  property bool keyringAvailable: false
  property bool browserHostInstalled: false
  property bool browserBridgeConnected: false
  property string extensionDir: ""
  property string firefoxExtensionDir: ""
  property var activeContext: null
  property var suggestedMatches: []

  property var editingAccount: null
  property string revealedUri: ""
  property bool uriCopied: false
  property int qrSize: 0
  property var qrRows: []
  property string qrStatusText: ""
  property string exportErrorCode: ""
  property string exportStatusText: ""
  property bool exportUrisCopied: false
  property string settingsErrorCode: ""
  property string settingsStatusText: ""
  property var pendingUndo: null

  property string importErrorCode: ""
  property bool importDone: false
  property int importAdded: 0
  property int importDuplicates: 0
  property int importFailed: 0
  property string importFirstErrorCode: ""
  property int importBatchIndex: 0
  property int importBatchSize: 0

  property string searchQuery: ""
  property string activeTagFilter: ""
  property int selectedIndex: 0
  property string selectedId: ""
  property string confirmDeleteId: ""
  readonly property var allTags: Model.collectTags(accounts)
  readonly property var filteredAccounts: Model.filterAccounts(accounts, searchQuery, activeTagFilter)
  readonly property string contextDisplay: Model.contextLabel(activeContext)
  readonly property var matchedAccounts: {
    if (!Array.isArray(suggestedMatches) || suggestedMatches.length === 0 || !Array.isArray(accounts)) return []
    var byId = {}
    for (var i = 0; i < accounts.length; i++) byId[String(accounts[i].id)] = accounts[i]
    var out = []
    for (var j = 0; j < suggestedMatches.length && out.length < 2; j++) {
      var found = byId[String(suggestedMatches[j].id)]
      if (found) out.push(found)
    }
    return out
  }

  readonly property color foreground: Commons.Color.popups.text
  readonly property color dim: Qt.darker(foreground, 1.55)
  readonly property real maxListHeight: Style.space(280)
  readonly property string fontFamily: Style.font.family

  signal closeRequested()
  signal addRequested()
  signal addCancelled()
  signal addSubmitted(string name, string secret)
  signal importRequested()
  signal importCancelled()
  signal importSubmitted(string text)
  signal importQrRequested()
  signal importScreenQrRequested()
  signal importQrFileRequested(string path)
  signal copyRequested(var account, bool useNext)
  signal autoTypeRequested(var account, bool useNext)
  signal removeRequested(string id)
  signal undoRequested()
  signal dismissUndoRequested()
  signal retryRequested()
  signal editRequested(var account)
  signal editCancelled()
  signal editSubmitted(string id, string issuer, string label, string matchHints, string tags, bool noAutofill, string notes)
  signal pinRequested(string id)
  signal reorderRequested(string id, string direction)
  signal advanceHotpRequested(string id)
  signal revealRequested(string id)
  signal copyUriRequested(string uri)
  signal qrRequested(var account)
  signal saveQrPngRequested(string id)
  signal qrBackRequested()
  signal exportRequested()
  signal exportBackRequested()
  signal exportUrisRequested()
  signal exportEncryptedRequested(string passphrase)
  signal restoreBackupRequested(string path, string passphrase)
  signal settingsRequested()
  signal settingsBackRequested()
  signal saveSettingsRequested(bool closeOnCopy, int autoLockMinutes, bool lockOnSleep, bool promptOnOtpWindow, int clipboardClearSeconds)
  signal installBrowserHostRequested()
  signal vaultSetupRequested(string mode, string passphrase, string currentPassphrase)
  signal unlockRequested(string passphrase)
  signal lockRequested()

  Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  implicitHeight: root.page === "add" ? addColumn.implicitHeight
    : root.page === "import" ? importColumn.implicitHeight
    : root.page === "edit" ? editColumn.implicitHeight
    : root.page === "qr" ? qrColumn.implicitHeight
    : root.page === "export" ? exportColumn.implicitHeight
    : root.page === "settings" ? settingsColumn.implicitHeight
    : listColumn.implicitHeight

  onFilteredAccountsChanged: {
    if (filteredAccounts.length === 0) {
      selectedIndex = 0
      return
    }
    if (selectedId !== "") {
      for (var i = 0; i < filteredAccounts.length; i++) {
        if (String(filteredAccounts[i].id) === selectedId) {
          selectedIndex = i
          return
        }
      }
    }
    if (selectedIndex >= filteredAccounts.length) selectedIndex = filteredAccounts.length - 1
    else if (selectedIndex < 0) selectedIndex = 0
    selectedId = String(filteredAccounts[selectedIndex].id || "")
  }

  onQrRowsChanged: qrCanvas.requestPaint()

  function errorText(code) {
    if (!code) return ""
    return strings.t(Model.errorKey(code), strings.t("error.generic"))
  }

  function resetSearch() {
    searchQuery = ""
    activeTagFilter = ""
    searchField.text = ""
    selectedIndex = 0
    selectedId = ""
    confirmDeleteId = ""
    confirmDeleteTimer.stop()
  }

  function resetForm() {
    nameField.text = ""
    secretField.text = ""
  }

  function resetImportForm() {
    importArea.text = ""
  }

  function resetUnlockForm() {
    unlockField.text = ""
  }

  function resetExportForm() {
    exportPassphraseField.text = ""
    restorePathField.text = ""
    restorePassphraseField.text = ""
  }

  function resetSettingsForm() {
    newPassphraseField.text = ""
    currentPassphraseField.text = ""
  }

  property bool editNoAutofillValue: false

  function loadEditAccount(account) {
    if (!account) return
    editIssuerField.text = String(account.issuer || "")
    editLabelField.text = String(account.label || "")
    editMatchHintsField.text = Model.formatMatchHints(account.matchHints)
    editTagsField.text = Model.formatTags(account.tags)
    editNotesField.text = String(account.notes || "")
    editNoAutofillValue = account.noAutofill === true
    Qt.callLater(function() {
      editIssuerField.forceActiveFocus()
    })
  }

  function focusRoot() {
    if (root.vaultLocked) {
      focusUnlockForm()
      return
    }
    if (root.accounts.length > 0) {
      searchField.forceActiveFocus()
    } else {
      root.forceActiveFocus()
    }
  }

  function focusUnlockForm() {
    Qt.callLater(function() {
      if (root.vaultMode === "passphrase") unlockField.forceActiveFocus()
      else root.forceActiveFocus()
    })
  }

  function focusAddForm() {
    Qt.callLater(function() {
      nameField.forceActiveFocus()
      nameField.selectAll()
    })
  }

  function focusImportForm() {
    Qt.callLater(function() {
      importArea.forceActiveFocus()
    })
  }

  function startDeleteConfirm(id) {
    confirmDeleteId = String(id || "")
    confirmDeleteTimer.restart()
  }

  function cancelDeleteConfirm() {
    confirmDeleteId = ""
    confirmDeleteTimer.stop()
  }

  function handleListKey(event) {
    if (root.page !== "list" || root.vaultLocked) return false
    if (event.key === Qt.Key_Escape) {
      if (root.searchQuery !== "") {
        root.resetSearch()
        searchField.forceActiveFocus()
      } else {
        root.closeRequested()
      }
      event.accepted = true
      return true
    }
    var count = root.filteredAccounts.length
    if (count === 0) return false

    if (event.key === Qt.Key_Down) {
      root.selectedIndex = (root.selectedIndex + 1) % count
      root.selectedId = String(root.filteredAccounts[root.selectedIndex].id || "")
      event.accepted = true
      return true
    }
    if (event.key === Qt.Key_Up) {
      root.selectedIndex = (root.selectedIndex - 1 + count) % count
      root.selectedId = String(root.filteredAccounts[root.selectedIndex].id || "")
      event.accepted = true
      return true
    }
    if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
      var idx = Math.max(0, Math.min(count - 1, root.selectedIndex))
      var target = root.filteredAccounts[idx]
      var shift = (event.modifiers & Qt.ShiftModifier) !== 0
      if ((event.modifiers & Qt.ControlModifier) !== 0 && (root.autoTypeAvailable || root.browserBridgeConnected)) {
        root.autoTypeRequested(target, shift)
      } else {
        root.copyRequested(target, shift)
      }
      event.accepted = true
      return true
    }
    if ((event.modifiers & Qt.ControlModifier) !== 0
        && event.key >= Qt.Key_1 && event.key <= Qt.Key_9) {
      var slot = event.key - Qt.Key_1
      if (slot < count) {
        root.copyRequested(root.filteredAccounts[slot], (event.modifiers & Qt.ShiftModifier) !== 0)
        event.accepted = true
        return true
      }
    }
    return false
  }

  Timer {
    id: confirmDeleteTimer
    interval: 4000
    repeat: false
    onTriggered: root.confirmDeleteId = ""
  }

  Keys.onPressed: function(event) {
    if (root.page === "list") {
      if (root.handleListKey(event)) return
    }
    if (event.key === Qt.Key_Escape) {
      if (root.page === "add") root.addCancelled()
      else if (root.page === "import") root.importCancelled()
      else if (root.page === "edit") root.editCancelled()
      else if (root.page === "qr") root.qrBackRequested()
      else if (root.page === "export") root.exportBackRequested()
      else if (root.page === "settings") root.settingsBackRequested()
      else root.closeRequested()
      event.accepted = true
    }
  }

  // ==================== LIST & LOCKED VIEW ====================
  Column {
    id: listColumn
    width: parent.width
    spacing: Style.space(8)
    visible: root.page === "list"

    RowLayout {
      width: parent.width
      spacing: Style.space(4)

      Text {
        textFormat: Text.PlainText
        text: strings.t("title")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.subtitle
        font.bold: true
        elide: Text.ElideRight
        Layout.fillWidth: true
      }

      PanelActionButton {
        visible: !root.vaultLocked && root.vaultMode !== "none"
        iconText: "󰌾"
        tooltipText: strings.t("lockNow")
        foreground: root.dim
        fontFamily: root.fontFamily
        size: Style.space(26)
        enabled: !root.busy
        onClicked: root.lockRequested()
      }

      PanelActionButton {
        visible: !root.vaultLocked
        iconText: "󰈇"
        tooltipText: strings.t("export")
        foreground: root.dim
        fontFamily: root.fontFamily
        size: Style.space(26)
        enabled: !root.busy
        onClicked: root.exportRequested()
      }

      PanelActionButton {
        visible: !root.vaultLocked
        iconText: "󰒓"
        tooltipText: strings.t("settings")
        foreground: root.dim
        fontFamily: root.fontFamily
        size: Style.space(26)
        enabled: !root.busy
        onClicked: root.settingsRequested()
      }

      Button {
        visible: !root.vaultLocked
        iconText: "󰈠"
        text: strings.t("import")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(7)
        verticalPadding: Style.space(4)
        bordered: true
        onClicked: root.importRequested()
      }

      Button {
        visible: !root.vaultLocked
        iconText: "󰐕"
        text: strings.t("add")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(7)
        verticalPadding: Style.space(4)
        bordered: true
        onClicked: root.addRequested()
      }
    }

    // Inline Vault Unlock Prompt
    Column {
      visible: root.vaultLocked
      width: parent.width
      spacing: Style.space(8)

      Text {
        textFormat: Text.PlainText
        text: "󰌾"
        color: Commons.Color.accent
        font.family: root.fontFamily
        font.pixelSize: Style.font.displayLarge
        width: parent.width
        horizontalAlignment: Text.AlignHCenter
      }

      Text {
        textFormat: Text.PlainText
        text: strings.t("vaultLockedTitle")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.body
        font.bold: true
        width: parent.width
        horizontalAlignment: Text.AlignHCenter
      }

      Text {
        textFormat: Text.PlainText
        text: root.vaultMode === "keyring" ? strings.t("vaultKeyringHint") : strings.t("vaultLockedHint")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        wrapMode: Text.WordWrap
        horizontalAlignment: Text.AlignHCenter
        width: parent.width
      }

      TextField {
        id: unlockField
        visible: root.vaultMode === "passphrase"
        width: parent.width
        password: true
        placeholderText: strings.t("vaultPassphrasePlaceholder")
        foreground: root.foreground
        font.family: root.fontFamily
        enabled: !root.busy
        onAccepted: root.unlockRequested(unlockField.text)
        Keys.onEscapePressed: function(event) {
          root.closeRequested()
          event.accepted = true
        }
      }

      Text {
        visible: root.unlockErrorCode !== ""
        textFormat: Text.PlainText
        text: root.errorText(root.unlockErrorCode)
        color: Commons.Color.urgent
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        wrapMode: Text.WordWrap
        width: parent.width
      }

      Button {
        text: root.busy ? strings.t("unlocking") : strings.t("unlockAction")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(10)
        verticalPadding: Style.space(6)
        bordered: true
        active: true
        enabled: !root.busy
        width: parent.width
        onClicked: root.unlockRequested(root.vaultMode === "passphrase" ? unlockField.text : "")
      }
    }

    // Suggested Auto-fill Banner (when active browser tab or app matches)
    BorderSurface {
      visible: !root.vaultLocked && root.matchedAccounts.length > 0 && root.searchQuery === ""
      width: parent.width
      height: suggestedCol.implicitHeight + Style.space(12) + borderTop + borderBottom
      radius: Style.cornerRadius
      color: Style.hoverFillFor(root.foreground, Commons.Color.accent)
      borderSpec: Border.controlSpec("focus", root.foreground, Commons.Color.accent)

      Column {
        id: suggestedCol
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.leftMargin: Style.space(10) + parent.borderLeft
        anchors.rightMargin: Style.space(10) + parent.borderRight
        anchors.topMargin: Style.space(6) + parent.borderTop
        spacing: Style.space(5)

        Text {
          visible: root.contextDisplay !== ""
          textFormat: Text.PlainText
          text: strings.t("suggestedFor").arg(root.contextDisplay)
          color: Commons.Color.accent
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          font.bold: true
          elide: Text.ElideRight
          width: parent.width
        }

        Repeater {
          model: root.matchedAccounts
          delegate: RowLayout {
            required property var modelData
            width: parent.width
            spacing: Style.space(6)

            Column {
              Layout.fillWidth: true
              spacing: Style.space(1)

              Text {
                textFormat: Text.PlainText
                text: Model.displayTitle(modelData)
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: true
                elide: Text.ElideRight
                width: parent.width
              }

              Text {
                visible: Model.displaySubtitle(modelData) !== ""
                textFormat: Text.PlainText
                text: Model.displaySubtitle(modelData)
                color: root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                elide: Text.ElideRight
                width: parent.width
              }
            }

            Text {
              textFormat: Text.PlainText
              text: Model.groupCode(modelData.code)
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              font.bold: true
            }

            Button {
              iconText: "󰌆"
              text: strings.t("autoFillAction")
              foreground: root.foreground
              fontFamily: root.fontFamily
              fontSize: Style.font.caption
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(4)
              bordered: true
              active: true
              enabled: root.autoTypeAvailable || root.browserBridgeConnected
              onClicked: root.autoTypeRequested(modelData, false)
            }
          }
        }
      }
    }

    // Instant Search Bar
    RowLayout {
      visible: !root.vaultLocked && root.accounts.length > 0
      width: parent.width
      spacing: Style.space(4)

      TextField {
        id: searchField
        Layout.fillWidth: true
        placeholderText: strings.t("searchPlaceholder")
        foreground: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        verticalPadding: Style.space(4)
        onTextChanged: {
          root.searchQuery = text
          root.selectedIndex = 0
        }
        Keys.onPressed: function(event) {
          root.handleListKey(event)
        }
      }

      PanelActionButton {
        visible: root.searchQuery !== "" || root.activeTagFilter !== ""
        iconText: "󰅖"
        tooltipText: strings.t("clearSearch")
        foreground: root.dim
        fontFamily: root.fontFamily
        size: Style.space(26)
        onClicked: {
          root.resetSearch()
          searchField.forceActiveFocus()
        }
      }
    }

    // Tag Filter Bar (when any account has tags)
    Flow {
      visible: !root.vaultLocked && root.allTags.length > 0
      width: parent.width
      spacing: Style.space(4)

      Button {
        text: strings.t("allTags")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.caption
        horizontalPadding: Style.space(6)
        verticalPadding: Style.space(2)
        bordered: true
        active: root.activeTagFilter === ""
        onClicked: root.activeTagFilter = ""
      }

      Repeater {
        model: root.allTags
        delegate: Button {
          required property string modelData
          text: "#" + modelData
          foreground: root.foreground
          fontFamily: root.fontFamily
          fontSize: Style.font.caption
          horizontalPadding: Style.space(6)
          verticalPadding: Style.space(2)
          bordered: true
          active: root.activeTagFilter === modelData
          onClicked: root.activeTagFilter = (root.activeTagFilter === modelData ? "" : modelData)
        }
      }
    }

    // Undo Delete Banner
    BorderSurface {
      visible: !root.vaultLocked && root.pendingUndo !== null
      width: parent.width
      height: undoRow.implicitHeight + Style.space(10) + borderTop + borderBottom
      radius: Style.cornerRadius
      color: Style.hoverFillFor(root.foreground, Commons.Color.accent)
      borderSpec: Border.controlSpec("focus", root.foreground, Commons.Color.accent)

      RowLayout {
        id: undoRow
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        anchors.leftMargin: Style.space(10) + parent.borderLeft
        anchors.rightMargin: Style.space(6) + parent.borderRight
        spacing: Style.space(6)

        Text {
          textFormat: Text.PlainText
          text: root.pendingUndo ? strings.t("deletedUndoPrompt").arg(String(root.pendingUndo.issuer || root.pendingUndo.label || "")) : ""
          color: root.foreground
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          elide: Text.ElideRight
          Layout.fillWidth: true
        }

        Button {
          text: strings.t("undoAction")
          foreground: root.foreground
          fontFamily: root.fontFamily
          fontSize: Style.font.caption
          horizontalPadding: Style.space(8)
          verticalPadding: Style.space(3)
          bordered: true
          active: true
          enabled: !root.busy
          onClicked: root.undoRequested()
        }

        PanelActionButton {
          iconText: "󰅖"
          tooltipText: strings.t("cancel")
          foreground: root.dim
          fontFamily: root.fontFamily
          size: Style.space(20)
          onClicked: root.dismissUndoRequested()
        }
      }
    }

    Text {
      visible: !root.vaultLocked && root.loading && root.accounts.length === 0
      textFormat: Text.PlainText
      text: strings.t("loading")
      color: root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.bodySmall
      width: parent.width
      horizontalAlignment: Text.AlignHCenter
    }

    Column {
      visible: !root.vaultLocked && root.listErrorCode !== ""
      width: parent.width
      spacing: Style.space(8)

      Text {
        textFormat: Text.PlainText
        text: root.errorText(root.listErrorCode)
        color: Commons.Color.urgent
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        wrapMode: Text.WordWrap
        width: parent.width
      }

      Button {
        text: strings.t("retry")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(10)
        verticalPadding: Style.space(5)
        bordered: true
        onClicked: root.retryRequested()
      }
    }

    Column {
      visible: !root.vaultLocked && !root.loading && root.listErrorCode === "" && root.accounts.length === 0
      width: parent.width
      spacing: Style.space(8)

      Text {
        textFormat: Text.PlainText
        text: "󰯄"
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.displayLarge
        width: parent.width
        horizontalAlignment: Text.AlignHCenter
      }

      Text {
        textFormat: Text.PlainText
        text: strings.t("emptyTitle")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.body
        font.bold: true
        width: parent.width
        horizontalAlignment: Text.AlignHCenter
      }

      Text {
        textFormat: Text.PlainText
        text: strings.t("emptyHint")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        wrapMode: Text.WordWrap
        horizontalAlignment: Text.AlignHCenter
        width: parent.width
      }

      Button {
        text: strings.t("emptyAdd")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(10)
        verticalPadding: Style.space(5)
        bordered: true
        width: parent.width
        onClicked: root.addRequested()
      }
    }

    Column {
      visible: !root.vaultLocked && root.accounts.length > 0 && root.filteredAccounts.length === 0
      width: parent.width
      spacing: Style.space(4)

      Text {
        textFormat: Text.PlainText
        text: strings.t("noMatches")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.body
        font.bold: true
        width: parent.width
        horizontalAlignment: Text.AlignHCenter
      }

      Text {
        textFormat: Text.PlainText
        text: strings.t("noMatchesHint")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        width: parent.width
        horizontalAlignment: Text.AlignHCenter
      }
    }

    Flickable {
      id: listFlick
      visible: !root.vaultLocked && root.filteredAccounts.length > 0
      width: parent.width
      height: (!root.vaultLocked && root.filteredAccounts.length > 0)
        ? Math.min(contentColumn.implicitHeight, root.maxListHeight) : 0
      contentWidth: width
      contentHeight: contentColumn.implicitHeight
      clip: true
      boundsBehavior: Flickable.StopAtBounds
      flickableDirection: Flickable.VerticalFlick
      interactive: contentHeight > height

      ScrollBar.vertical: ScrollBar {
        id: listScrollBar
        policy: ScrollBar.AsNeeded
      }

      WheelScroll {
        flickable: listFlick
        stepHeight: Style.space(76)
      }

      Column {
        id: contentColumn
        width: listFlick.width - (listFlick.interactive ? listScrollBar.width + Style.space(4) : 0)
        spacing: Style.space(8)

        Repeater {
          model: root.filteredAccounts

          delegate: BorderSurface {
            id: rowCard
            required property var modelData
            required property int index

            readonly property bool hovered: rowMouse.containsMouse
            readonly property bool selected: root.selectedIndex === index
            readonly property bool copied: root.copiedId === String(modelData.id)
            readonly property bool confirmingDelete: root.confirmDeleteId === String(modelData.id)
            readonly property bool isHotp: modelData.type === "hotp"
            readonly property var liveData: (root.codesRevision >= 0 && root.codesById && root.codesById[modelData.id])
              ? root.codesById[modelData.id] : modelData
            readonly property string liveCode: String(liveData.code || modelData.code || "")
            readonly property string liveNextCode: String(liveData.next_code !== undefined ? liveData.next_code : (modelData.next_code || ""))
            readonly property int liveCounter: Number(liveData.counter !== undefined ? liveData.counter : (modelData.counter || 0))
            readonly property int remaining: rowCard.isHotp ? 0 : Model.remainingSeconds(root.nowSec, modelData.period)
            readonly property real fraction: rowCard.isHotp ? 0 : (rowCard.remaining / Math.max(1, Number(modelData.period)))
            readonly property bool expiring: !rowCard.isHotp && rowCard.remaining <= 5
            readonly property var badge: Model.serviceBadge(modelData.issuer, modelData.label, modelData.color)

            width: contentColumn.width
            height: rowInner.implicitHeight + Style.space(14) + rowCard.borderTop + rowCard.borderBottom
            radius: Style.cornerRadius
            color: rowCard.hovered || rowCard.selected
              ? Style.hoverFillFor(root.foreground, Commons.Color.accent)
              : Style.normalFillFor(root.foreground, Commons.Color.accent)
            borderSpec: Border.controlSpec(
              rowCard.selected ? "focus" : (rowCard.hovered ? "hover-cursor" : "normal"),
              root.foreground,
              Commons.Color.accent
            )

            Behavior on color { ColorAnimation { duration: Style.duration(120) } }

            MouseArea {
              id: rowMouse
              anchors.fill: parent
              hoverEnabled: true
              cursorShape: Qt.PointingHandCursor
              acceptedButtons: Qt.LeftButton
              onClicked: function(mouse) {
                root.selectedIndex = rowCard.index
                root.selectedId = String(rowCard.modelData.id || "")
                root.copyRequested(rowCard.modelData, (mouse.modifiers & Qt.ShiftModifier) !== 0)
              }
            }

            RowLayout {
              id: rowInner
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.top: parent.top
              anchors.leftMargin: Style.space(10) + rowCard.borderLeft
              anchors.rightMargin: Style.space(6) + rowCard.borderRight
              anchors.topMargin: Style.space(7) + rowCard.borderTop
              spacing: Style.space(8)

              // Issuer Icon / Monogram Avatar
              Rectangle {
                Layout.alignment: Qt.AlignVCenter
                width: Style.space(30)
                height: Style.space(30)
                radius: width / 2
                color: rowCard.badge.color

                Text {
                  anchors.centerIn: parent
                  textFormat: Text.PlainText
                  text: rowCard.badge.glyph !== "" ? rowCard.badge.glyph : rowCard.badge.monogram
                  color: "#ffffff"
                  font.family: root.fontFamily
                  font.pixelSize: rowCard.badge.glyph !== "" ? Style.font.subtitle : Style.font.bodySmall
                  font.bold: true
                }
              }

              Column {
                Layout.fillWidth: true
                spacing: Style.space(3)

                RowLayout {
                  width: parent.width
                  spacing: Style.space(4)

                  Text {
                    visible: rowCard.modelData.pinned === true
                    textFormat: Text.PlainText
                    text: "󰐃"
                    color: Commons.Color.accent
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                  }

                  Text {
                    textFormat: Text.PlainText
                    text: Model.displayTitle(rowCard.modelData) || strings.t("title")
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.body
                    font.bold: true
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                  }
                }

                Text {
                  textFormat: Text.PlainText
                  visible: text !== ""
                  text: rowCard.copied ? strings.t("copied") : Model.displaySubtitle(rowCard.modelData)
                  color: rowCard.copied ? Commons.Color.accent : root.dim
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  elide: Text.ElideRight
                  width: parent.width
                }

                RowLayout {
                  width: parent.width
                  spacing: Style.space(8)

                  Text {
                    textFormat: Text.PlainText
                    text: Model.groupCode(rowCard.liveCode)
                    color: rowCard.expiring ? Commons.Color.urgent : root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.display
                    font.bold: true
                    font.letterSpacing: Style.space(1)
                    Behavior on color { ColorAnimation { duration: Style.duration(120) } }
                  }

                  Text {
                    visible: rowCard.expiring && rowCard.liveNextCode !== ""
                    textFormat: Text.PlainText
                    text: strings.t("nextCode").arg(Model.groupCode(rowCard.liveNextCode))
                    color: root.dim
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                  }

                  Text {
                    visible: rowCard.isHotp
                    textFormat: Text.PlainText
                    text: strings.t("hotpCounter").arg(Commons.I18n.formatNumber(rowCard.liveCounter))
                    color: Commons.Color.accent
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                    font.bold: true
                  }
                }

                RowLayout {
                  visible: !rowCard.isHotp
                  width: parent.width
                  spacing: Style.space(6)

                  Rectangle {
                    Layout.fillWidth: true
                    Layout.alignment: Qt.AlignVCenter
                    implicitHeight: Style.space(3)
                    height: Style.space(3)
                    radius: height / 2
                    color: Style.normalFillFor(root.foreground, Commons.Color.accent)

                    Rectangle {
                      width: parent.width * Math.max(0, Math.min(1, rowCard.fraction))
                      height: parent.height
                      radius: parent.radius
                      color: rowCard.expiring ? Commons.Color.urgent : Commons.Color.accent
                    }
                  }

                  Text {
                    textFormat: Text.PlainText
                    text: strings.t("secondsShort").arg(Commons.I18n.formatNumber(rowCard.remaining))
                    color: rowCard.expiring ? Commons.Color.urgent : root.dim
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                  }
                }

                Text {
                  visible: Array.isArray(rowCard.modelData.tags) && rowCard.modelData.tags.length > 0
                  textFormat: Text.PlainText
                  text: "#" + (rowCard.modelData.tags || []).join("  #")
                  color: root.dim
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                  elide: Text.ElideRight
                  width: parent.width
                }
              }

              // Normal card actions vs inline 4s delete confirmation
              Row {
                visible: !rowCard.confirmingDelete
                Layout.alignment: Qt.AlignVCenter
                spacing: Style.space(2)

                PanelActionButton {
                  visible: rowCard.isHotp
                  iconText: "󰒭"
                  tooltipText: strings.t("nextHotpTooltip")
                  foreground: Commons.Color.accent
                  hoverColor: Commons.Color.accent
                  fontFamily: root.fontFamily
                  size: Style.space(22)
                  enabled: !root.busy
                  onClicked: root.advanceHotpRequested(String(rowCard.modelData.id))
                }

                PanelActionButton {
                  visible: root.autoTypeAvailable || root.browserBridgeConnected
                  iconText: "󰌆"
                  tooltipText: strings.t("autoFillTooltip")
                  foreground: root.dim
                  hoverColor: Commons.Color.accent
                  fontFamily: root.fontFamily
                  size: Style.space(22)
                  enabled: !root.busy
                  onClicked: root.autoTypeRequested(rowCard.modelData, false)
                }

                PanelActionButton {
                  iconText: "󰐃"
                  tooltipText: strings.t("pinTooltip")
                  foreground: rowCard.modelData.pinned ? Commons.Color.accent : root.dim
                  hoverColor: Commons.Color.accent
                  fontFamily: root.fontFamily
                  size: Style.space(22)
                  enabled: !root.busy
                  onClicked: root.pinRequested(String(rowCard.modelData.id))
                }

                PanelActionButton {
                  iconText: "󰏫"
                  tooltipText: strings.t("editTooltip")
                  foreground: root.dim
                  hoverColor: Commons.Color.accent
                  fontFamily: root.fontFamily
                  size: Style.space(22)
                  enabled: !root.busy
                  onClicked: root.editRequested(rowCard.modelData)
                }

                PanelActionButton {
                  iconText: "󰆴"
                  tooltipText: strings.t("removeTooltip")
                  foreground: root.dim
                  hoverColor: Commons.Color.urgent
                  fontFamily: root.fontFamily
                  size: Style.space(22)
                  enabled: !root.busy
                  onClicked: root.startDeleteConfirm(String(rowCard.modelData.id))
                }
              }

              Column {
                visible: rowCard.confirmingDelete
                Layout.alignment: Qt.AlignVCenter
                spacing: Style.space(4)

                Text {
                  textFormat: Text.PlainText
                  text: strings.t("deletePrompt")
                  color: Commons.Color.urgent
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                  font.bold: true
                  horizontalAlignment: Text.AlignHCenter
                  width: confirmRow.implicitWidth
                }

                Row {
                  id: confirmRow
                  spacing: Style.space(4)

                  Button {
                    text: strings.t("confirm")
                    foreground: Commons.Color.urgent
                    fontFamily: root.fontFamily
                    fontSize: Style.font.caption
                    horizontalPadding: Style.space(6)
                    verticalPadding: Style.space(3)
                    bordered: true
                    enabled: !root.busy
                    onClicked: {
                      root.cancelDeleteConfirm()
                      root.removeRequested(String(rowCard.modelData.id))
                    }
                  }

                  Button {
                    text: strings.t("cancel")
                    foreground: root.foreground
                    fontFamily: root.fontFamily
                    fontSize: Style.font.caption
                    horizontalPadding: Style.space(6)
                    verticalPadding: Style.space(3)
                    bordered: true
                    onClicked: root.cancelDeleteConfirm()
                  }
                }
              }
            }
          }
        }
      }
    }

    Text {
      visible: !root.vaultLocked && root.accounts.length > 0
      textFormat: Text.PlainText
      text: strings.t("copyHintDynamic").arg(Commons.I18n.formatNumber(root.clipboardClearSeconds))
      color: root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      wrapMode: Text.WordWrap
      width: parent.width
    }
  }

  // ==================== ADD VIEW ====================
  Column {
    id: addColumn
    width: parent.width
    spacing: Style.space(8)
    visible: root.page === "add"

    RowLayout {
      width: parent.width
      spacing: Style.space(4)

      PanelActionButton {
        iconText: "󰁍"
        tooltipText: strings.t("back")
        foreground: root.foreground
        fontFamily: root.fontFamily
        size: Style.space(26)
        enabled: !root.busy
        onClicked: root.addCancelled()
      }

      Text {
        textFormat: Text.PlainText
        text: strings.t("addTitle")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.subtitle
        font.bold: true
        elide: Text.ElideRight
        Layout.fillWidth: true
      }
    }

    Column {
      width: parent.width
      spacing: Style.space(4)

      Text {
        textFormat: Text.PlainText
        text: strings.t("nameLabel")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
      }

      TextField {
        id: nameField
        width: parent.width
        placeholderText: strings.t("namePlaceholder")
        foreground: root.foreground
        font.family: root.fontFamily
        enabled: !root.busy
        onAccepted: secretField.forceActiveFocus()
        Keys.onEscapePressed: function(event) {
          root.addCancelled()
          event.accepted = true
        }
      }
    }

    Column {
      width: parent.width
      spacing: Style.space(4)

      Text {
        textFormat: Text.PlainText
        text: strings.t("secretLabel")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
      }

      TextField {
        id: secretField
        width: parent.width
        placeholderText: strings.t("secretPlaceholder")
        foreground: root.foreground
        font.family: root.fontFamily
        inputMethodHints: Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText | Qt.ImhSensitiveData
        enabled: !root.busy
        onAccepted: root.addSubmitted(nameField.text, secretField.text)
        Keys.onEscapePressed: function(event) {
          root.addCancelled()
          event.accepted = true
        }
      }
    }

    Text {
      textFormat: Text.PlainText
      text: strings.t("nameHint")
      color: root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      wrapMode: Text.WordWrap
      width: parent.width
    }

    Text {
      visible: root.formErrorCode !== ""
      textFormat: Text.PlainText
      text: root.errorText(root.formErrorCode)
      color: Commons.Color.urgent
      font.family: root.fontFamily
      font.pixelSize: Style.font.bodySmall
      wrapMode: Text.WordWrap
      width: parent.width
    }

    RowLayout {
      width: parent.width
      spacing: Style.space(8)

      Button {
        text: strings.t("cancel")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(10)
        verticalPadding: Style.space(5)
        bordered: true
        enabled: !root.busy
        Layout.fillWidth: true
        onClicked: root.addCancelled()
      }

      Button {
        text: root.busy ? strings.t("adding") : strings.t("addAction")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(10)
        verticalPadding: Style.space(5)
        bordered: true
        active: true
        enabled: !root.busy
        Layout.fillWidth: true
        onClicked: root.addSubmitted(nameField.text, secretField.text)
      }
    }

    Text {
      textFormat: Text.PlainText
      text: strings.t("storageNote")
      color: root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      wrapMode: Text.WordWrap
      width: parent.width
    }
  }

  // ==================== EDIT ACCOUNT VIEW ====================
  Column {
    id: editColumn
    width: parent.width
    spacing: Style.space(8)
    visible: root.page === "edit"

    RowLayout {
      width: parent.width
      spacing: Style.space(4)

      PanelActionButton {
        iconText: "󰁍"
        tooltipText: strings.t("back")
        foreground: root.foreground
        fontFamily: root.fontFamily
        size: Style.space(26)
        enabled: !root.busy
        onClicked: root.editCancelled()
      }

      Text {
        textFormat: Text.PlainText
        text: strings.t("editTitle")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.subtitle
        font.bold: true
        elide: Text.ElideRight
        Layout.fillWidth: true
      }
    }

    Column {
      width: parent.width
      spacing: Style.space(4)

      Text {
        textFormat: Text.PlainText
        text: strings.t("issuerLabel")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
      }

      TextField {
        id: editIssuerField
        width: parent.width
        placeholderText: strings.t("issuerPlaceholder")
        foreground: root.foreground
        font.family: root.fontFamily
        enabled: !root.busy
      }
    }

    Column {
      width: parent.width
      spacing: Style.space(4)

      Text {
        textFormat: Text.PlainText
        text: strings.t("accountLabel")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
      }

      TextField {
        id: editLabelField
        width: parent.width
        placeholderText: strings.t("accountPlaceholder")
        foreground: root.foreground
        font.family: root.fontFamily
        enabled: !root.busy
      }
    }

    Column {
      width: parent.width
      spacing: Style.space(4)

      Text {
        textFormat: Text.PlainText
        text: strings.t("matchHintsLabel")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
      }

      TextField {
        id: editMatchHintsField
        width: parent.width
        placeholderText: strings.t("matchHintsPlaceholder")
        foreground: root.foreground
        font.family: root.fontFamily
        enabled: !root.busy
      }

      Text {
        textFormat: Text.PlainText
        text: strings.t("matchHintsHint")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        wrapMode: Text.WordWrap
        width: parent.width
      }
    }

    Column {
      width: parent.width
      spacing: Style.space(4)

      Text {
        textFormat: Text.PlainText
        text: strings.t("tagsLabel")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
      }

      TextField {
        id: editTagsField
        width: parent.width
        placeholderText: strings.t("tagsPlaceholder")
        foreground: root.foreground
        font.family: root.fontFamily
        enabled: !root.busy
      }
    }

    Column {
      width: parent.width
      spacing: Style.space(4)

      Text {
        textFormat: Text.PlainText
        text: strings.t("notesLabel")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
      }

      TextField {
        id: editNotesField
        width: parent.width
        placeholderText: strings.t("notesPlaceholder")
        foreground: root.foreground
        font.family: root.fontFamily
        enabled: !root.busy
      }
    }

    RowLayout {
      width: parent.width
      spacing: Style.space(8)

      Text {
        textFormat: Text.PlainText
        text: strings.t("noAutofillLabel")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        Layout.fillWidth: true
      }

      ToggleSwitch {
        checked: root.editNoAutofillValue
        busy: root.busy
        onToggled: root.editNoAutofillValue = !root.editNoAutofillValue
      }
    }

    RowLayout {
      width: parent.width
      spacing: Style.space(6)

      Button {
        iconText: "󰐃"
        text: (root.editingAccount && root.editingAccount.pinned) ? strings.t("unpin") : strings.t("pin")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(8)
        verticalPadding: Style.space(4)
        bordered: true
        enabled: !root.busy && root.editingAccount !== null
        Layout.fillWidth: true
        onClicked: {
          if (root.editingAccount) root.pinRequested(String(root.editingAccount.id))
        }
      }

      Button {
        iconText: "󰁝"
        text: strings.t("moveUp")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(8)
        verticalPadding: Style.space(4)
        bordered: true
        enabled: !root.busy && root.editingAccount !== null
        onClicked: {
          if (root.editingAccount) root.reorderRequested(String(root.editingAccount.id), "up")
        }
      }

      Button {
        iconText: "󰁅"
        text: strings.t("moveDown")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(8)
        verticalPadding: Style.space(4)
        bordered: true
        enabled: !root.busy && root.editingAccount !== null
        onClicked: {
          if (root.editingAccount) root.reorderRequested(String(root.editingAccount.id), "down")
        }
      }
    }

    RowLayout {
      width: parent.width
      spacing: Style.space(6)

      Button {
        iconText: "󰐳"
        text: strings.t("showQr")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(8)
        verticalPadding: Style.space(5)
        bordered: true
        enabled: !root.busy && root.editingAccount !== null
        Layout.fillWidth: true
        onClicked: {
          if (root.editingAccount) root.qrRequested(root.editingAccount)
        }
      }

      Button {
        iconText: "󰈈"
        text: root.revealedUri !== "" ? strings.t("hideSecret") : strings.t("revealSecret")
        foreground: Commons.Color.urgent
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(8)
        verticalPadding: Style.space(5)
        bordered: true
        enabled: !root.busy && root.editingAccount !== null
        Layout.fillWidth: true
        onClicked: {
          if (root.revealedUri !== "") root.revealedUri = ""
          else if (root.editingAccount) root.revealRequested(String(root.editingAccount.id))
        }
      }
    }

    Column {
      visible: root.revealedUri !== ""
      width: parent.width
      spacing: Style.space(4)

      Text {
        textFormat: Text.PlainText
        text: strings.t("revealWarning")
        color: Commons.Color.urgent
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        wrapMode: Text.WordWrap
        width: parent.width
      }

      TextField {
        width: parent.width
        readOnly: true
        text: root.revealedUri
        foreground: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
      }

      Button {
        text: root.uriCopied ? strings.t("uriCopied") : strings.t("copyUri")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(8)
        verticalPadding: Style.space(4)
        bordered: true
        width: parent.width
        onClicked: root.copyUriRequested(root.revealedUri)
      }
    }

    Text {
      visible: root.formErrorCode !== ""
      textFormat: Text.PlainText
      text: root.errorText(root.formErrorCode)
      color: Commons.Color.urgent
      font.family: root.fontFamily
      font.pixelSize: Style.font.bodySmall
      wrapMode: Text.WordWrap
      width: parent.width
    }

    RowLayout {
      width: parent.width
      spacing: Style.space(8)

      Button {
        text: strings.t("cancel")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(10)
        verticalPadding: Style.space(5)
        bordered: true
        enabled: !root.busy
        Layout.fillWidth: true
        onClicked: root.editCancelled()
      }

      Button {
        text: root.busy ? strings.t("saving") : strings.t("saveAction")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(10)
        verticalPadding: Style.space(5)
        bordered: true
        active: true
        enabled: !root.busy && root.editingAccount !== null
        Layout.fillWidth: true
        onClicked: {
          if (root.editingAccount) {
            root.editSubmitted(
              String(root.editingAccount.id),
              editIssuerField.text,
              editLabelField.text,
              editMatchHintsField.text,
              editTagsField.text,
              root.editNoAutofillValue,
              editNotesField.text
            )
          }
        }
      }
    }
  }

  // ==================== QR CODE DISPLAY VIEW ====================
  Column {
    id: qrColumn
    width: parent.width
    spacing: Style.space(8)
    visible: root.page === "qr"

    RowLayout {
      width: parent.width
      spacing: Style.space(4)

      PanelActionButton {
        iconText: "󰁍"
        tooltipText: strings.t("back")
        foreground: root.foreground
        fontFamily: root.fontFamily
        size: Style.space(26)
        onClicked: root.qrBackRequested()
      }

      Text {
        textFormat: Text.PlainText
        text: strings.t("qrTitle")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.subtitle
        font.bold: true
        elide: Text.ElideRight
        Layout.fillWidth: true
      }
    }

    Text {
      textFormat: Text.PlainText
      text: strings.t("qrWarning")
      color: Commons.Color.urgent
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      wrapMode: Text.WordWrap
      width: parent.width
    }

    Rectangle {
      anchors.horizontalCenter: parent.horizontalCenter
      width: Style.space(220)
      height: Style.space(220)
      radius: Style.cornerRadius
      color: "#ffffff"

      Canvas {
        id: qrCanvas
        anchors.fill: parent
        anchors.margins: Style.space(10)
        onPaint: {
          var ctx = getContext("2d")
          ctx.fillStyle = "#ffffff"
          ctx.fillRect(0, 0, width, height)
          var rows = root.qrRows
          var n = root.qrSize
          if (!rows || n <= 0) return
          var quiet = 2
          var cell = Math.floor(Math.min(width, height) / (n + quiet * 2))
          if (cell < 1) cell = 1
          var ox = Math.floor((width - cell * n) / 2)
          var oy = Math.floor((height - cell * n) / 2)
          ctx.fillStyle = "#000000"
          for (var r = 0; r < n; r++) {
            var row = String(rows[r] || "")
            for (var c = 0; c < n; c++) {
              if (row.charAt(c) === "1") {
                ctx.fillRect(ox + c * cell, oy + r * cell, cell, cell)
              }
            }
          }
        }
      }
    }

    Text {
      textFormat: Text.PlainText
      text: Model.displayTitle(root.editingAccount)
      color: root.foreground
      font.family: root.fontFamily
      font.pixelSize: Style.font.bodySmall
      font.bold: true
      horizontalAlignment: Text.AlignHCenter
      width: parent.width
    }

    Button {
      iconText: "󰆓"
      text: strings.t("saveQrPng")
      foreground: root.foreground
      fontFamily: root.fontFamily
      fontSize: Style.font.bodySmall
      horizontalPadding: Style.space(10)
      verticalPadding: Style.space(5)
      bordered: true
      enabled: !root.busy && root.editingAccount !== null
      width: parent.width
      onClicked: {
        if (root.editingAccount) root.saveQrPngRequested(String(root.editingAccount.id))
      }
    }

    Text {
      visible: root.qrStatusText !== ""
      textFormat: Text.PlainText
      text: root.qrStatusText
      color: Commons.Color.accent
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      wrapMode: Text.WordWrap
      width: parent.width
    }
  }

  // ==================== IMPORT VIEW ====================
  Column {
    id: importColumn
    width: parent.width
    spacing: Style.space(8)
    visible: root.page === "import"

    RowLayout {
      width: parent.width
      spacing: Style.space(4)

      PanelActionButton {
        iconText: "󰁍"
        tooltipText: strings.t("back")
        foreground: root.foreground
        fontFamily: root.fontFamily
        size: Style.space(26)
        enabled: !root.busy
        onClicked: root.importCancelled()
      }

      Text {
        textFormat: Text.PlainText
        text: strings.t("importTitle")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.subtitle
        font.bold: true
        elide: Text.ElideRight
        Layout.fillWidth: true
      }
    }

    Text {
      textFormat: Text.PlainText
      text: strings.t("importHint")
      color: root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.bodySmall
      wrapMode: Text.WordWrap
      width: parent.width
    }

    Text {
      textFormat: Text.PlainText
      text: strings.t("googleHint")
      color: root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      wrapMode: Text.WordWrap
      width: parent.width
    }

    BorderSurface {
      id: importBox
      width: parent.width
      height: Style.space(116)
      color: Style.controlFill(importArea.activeFocus || qrDropArea.containsDrag, false, root.foreground, Commons.Color.accent)
      borderSpec: Border.controlSpec(
        (importArea.activeFocus || qrDropArea.containsDrag) ? "focus" : "normal",
        root.foreground,
        Commons.Color.accent
      )
      radius: Style.cornerRadius

      ScrollView {
        id: importScroll
        anchors.fill: parent
        anchors.margins: Style.space(8) + importBox.borderLeft
        clip: true

        ScrollBar.vertical: ScrollBar {
          policy: ScrollBar.AsNeeded
        }

        TextArea {
          id: importArea
          placeholderText: strings.t("importPlaceholder")
          color: root.foreground
          placeholderTextColor: Qt.darker(root.foreground, 1.6)
          selectionColor: Style.selectionFillFor(root.foreground, Commons.Color.accent)
          selectedTextColor: root.foreground
          font.family: root.fontFamily
          font.pixelSize: Style.font.bodySmall
          wrapMode: TextEdit.Wrap
          background: null
          inputMethodHints: Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText | Qt.ImhSensitiveData | Qt.ImhMultiLine
          enabled: !root.busy

          Keys.onPressed: function(event) {
            if ((event.key === Qt.Key_Return || event.key === Qt.Key_Enter)
                && (event.modifiers & Qt.ControlModifier)) {
              root.importSubmitted(importArea.text)
              event.accepted = true
            } else if (event.key === Qt.Key_Escape) {
              root.importCancelled()
              event.accepted = true
            }
          }
        }
      }

      DropArea {
        id: qrDropArea
        anchors.fill: parent
        onDropped: function(drop) {
          if (drop.hasUrls && drop.urls.length > 0) {
            root.importQrFile(String(drop.urls[0]))
            drop.acceptProposedAction()
          }
        }
      }
    }

    Text {
      textFormat: Text.PlainText
      text: strings.t("dropQrHint")
      color: root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      wrapMode: Text.WordWrap
      width: parent.width
    }

    Text {
      visible: root.importErrorCode !== ""
      textFormat: Text.PlainText
      text: root.errorText(root.importErrorCode)
      color: Commons.Color.urgent
      font.family: root.fontFamily
      font.pixelSize: Style.font.bodySmall
      wrapMode: Text.WordWrap
      width: parent.width
    }

    Column {
      visible: root.importDone
      width: parent.width
      spacing: Style.space(4)

      Text {
        visible: root.importAdded > 0
        textFormat: Text.PlainText
        text: strings.tn("importAdded", root.importAdded).arg(Commons.I18n.formatNumber(root.importAdded))
        color: Commons.Color.accent
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        wrapMode: Text.WordWrap
        width: parent.width
      }

      Text {
        visible: root.importDuplicates > 0
        textFormat: Text.PlainText
        text: strings.tn("importDuplicates", root.importDuplicates).arg(Commons.I18n.formatNumber(root.importDuplicates))
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        wrapMode: Text.WordWrap
        width: parent.width
      }

      Text {
        visible: root.importFailed > 0
        textFormat: Text.PlainText
        text: strings.tn("importFailed", root.importFailed).arg(Commons.I18n.formatNumber(root.importFailed))
        color: Commons.Color.urgent
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        wrapMode: Text.WordWrap
        width: parent.width
      }

      Text {
        visible: root.importFailed > 0 && root.importFirstErrorCode !== ""
        textFormat: Text.PlainText
        text: root.errorText(root.importFirstErrorCode)
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        wrapMode: Text.WordWrap
        width: parent.width
      }

      Text {
        visible: root.importBatchSize > 1
        textFormat: Text.PlainText
        text: strings.t("importBatchHint")
          .arg(Commons.I18n.formatNumber(root.importBatchIndex + 1))
          .arg(Commons.I18n.formatNumber(root.importBatchSize))
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        wrapMode: Text.WordWrap
        width: parent.width
      }
    }

    RowLayout {
      width: parent.width
      spacing: Style.space(6)

      Button {
        iconText: "󰐳"
        text: strings.t("scanQr")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(8)
        verticalPadding: Style.space(5)
        bordered: true
        enabled: !root.busy
        Layout.fillWidth: true
        onClicked: root.importQrRequested()
      }

      Button {
        iconText: "󰹑"
        text: strings.t("scanScreenQr")
        tooltipText: root.screenQrAvailable ? "" : strings.t("scanScreenQrMissing")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(8)
        verticalPadding: Style.space(5)
        bordered: true
        enabled: !root.busy && root.screenQrAvailable
        Layout.fillWidth: true
        onClicked: root.importScreenQrRequested()
      }
    }

    RowLayout {
      width: parent.width
      spacing: Style.space(8)

      Button {
        text: root.importDone ? strings.t("done") : strings.t("cancel")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(10)
        verticalPadding: Style.space(5)
        bordered: true
        enabled: !root.busy
        Layout.fillWidth: true
        onClicked: root.importCancelled()
      }

      Button {
        text: root.busy ? strings.t("importing") : strings.t("importAction")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.bodySmall
        horizontalPadding: Style.space(10)
        verticalPadding: Style.space(5)
        bordered: true
        active: true
        enabled: !root.busy
        Layout.fillWidth: true
        onClicked: root.importSubmitted(importArea.text)
      }
    }

    Text {
      textFormat: Text.PlainText
      text: strings.t("storageNote")
      color: root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      wrapMode: Text.WordWrap
      width: parent.width
    }
  }

  // ==================== EXPORT & BACKUP VIEW ====================
  Column {
    id: exportColumn
    width: parent.width
    spacing: Style.space(8)
    visible: root.page === "export"

    RowLayout {
      width: parent.width
      spacing: Style.space(4)

      PanelActionButton {
        iconText: "󰁍"
        tooltipText: strings.t("back")
        foreground: root.foreground
        fontFamily: root.fontFamily
        size: Style.space(26)
        enabled: !root.busy
        onClicked: root.exportBackRequested()
      }

      Text {
        textFormat: Text.PlainText
        text: strings.t("exportTitle")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.subtitle
        font.bold: true
        elide: Text.ElideRight
        Layout.fillWidth: true
      }
    }

    Text {
      textFormat: Text.PlainText
      text: strings.t("exportWarning")
      color: Commons.Color.urgent
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      wrapMode: Text.WordWrap
      width: parent.width
    }

    Button {
      iconText: "󰆏"
      text: root.exportUrisCopied ? strings.t("exportUrisCopied") : strings.t("exportCopyUris")
      foreground: root.foreground
      fontFamily: root.fontFamily
      fontSize: Style.font.bodySmall
      horizontalPadding: Style.space(10)
      verticalPadding: Style.space(5)
      bordered: true
      enabled: !root.busy && root.accounts.length > 0
      width: parent.width
      onClicked: root.exportUrisRequested()
    }

    Text {
      textFormat: Text.PlainText
      text: strings.t("exportPassphraseLabel")
      color: root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.bodySmall
    }

    TextField {
      id: exportPassphraseField
      width: parent.width
      password: true
      placeholderText: strings.t("exportPassphrasePlaceholder")
      foreground: root.foreground
      font.family: root.fontFamily
      enabled: !root.busy
    }

    Button {
      iconText: "󰆓"
      text: strings.t("exportEncryptedAction")
      foreground: root.foreground
      fontFamily: root.fontFamily
      fontSize: Style.font.bodySmall
      horizontalPadding: Style.space(10)
      verticalPadding: Style.space(5)
      bordered: true
      active: true
      enabled: !root.busy && root.accounts.length > 0
      width: parent.width
      onClicked: root.exportEncryptedRequested(exportPassphraseField.text)
    }

    Text {
      textFormat: Text.PlainText
      text: strings.t("restoreBackupTitle")
      color: root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.bodySmall
    }

    TextField {
      id: restorePathField
      width: parent.width
      placeholderText: strings.t("restoreBackupPathPlaceholder")
      foreground: root.foreground
      font.family: root.fontFamily
      enabled: !root.busy
    }

    TextField {
      id: restorePassphraseField
      width: parent.width
      password: true
      placeholderText: strings.t("exportPassphrasePlaceholder")
      foreground: root.foreground
      font.family: root.fontFamily
      enabled: !root.busy
    }

    Button {
      text: strings.t("restoreBackupAction")
      foreground: root.foreground
      fontFamily: root.fontFamily
      fontSize: Style.font.bodySmall
      horizontalPadding: Style.space(10)
      verticalPadding: Style.space(5)
      bordered: true
      enabled: !root.busy
      width: parent.width
      onClicked: root.restoreBackupRequested(restorePathField.text, restorePassphraseField.text)
    }

    Text {
      visible: root.exportErrorCode !== ""
      textFormat: Text.PlainText
      text: root.errorText(root.exportErrorCode)
      color: Commons.Color.urgent
      font.family: root.fontFamily
      font.pixelSize: Style.font.bodySmall
      wrapMode: Text.WordWrap
      width: parent.width
    }

    Text {
      visible: root.exportStatusText !== ""
      textFormat: Text.PlainText
      text: root.exportStatusText
      color: Commons.Color.accent
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      wrapMode: Text.WordWrap
      width: parent.width
    }
  }

  // ==================== SECURITY & SETTINGS VIEW ====================
  Column {
    id: settingsColumn
    width: parent.width
    spacing: Style.space(8)
    visible: root.page === "settings"

    RowLayout {
      width: parent.width
      spacing: Style.space(4)

      PanelActionButton {
        iconText: "󰁍"
        tooltipText: strings.t("back")
        foreground: root.foreground
        fontFamily: root.fontFamily
        size: Style.space(26)
        enabled: !root.busy
        onClicked: root.settingsBackRequested()
      }

      Text {
        textFormat: Text.PlainText
        text: strings.t("settings")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.subtitle
        font.bold: true
        elide: Text.ElideRight
        Layout.fillWidth: true
      }
    }

    RowLayout {
      width: parent.width
      spacing: Style.space(8)

      Text {
        textFormat: Text.PlainText
        text: strings.t("closeOnCopyLabel")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        Layout.fillWidth: true
      }

      ToggleSwitch {
        checked: root.closeOnCopy
        busy: root.busy
        onToggled: root.saveSettingsRequested(!root.closeOnCopy, root.autoLockMinutes, root.lockOnSleep, root.promptOnOtpWindow, root.clipboardClearSeconds)
      }
    }

    RowLayout {
      width: parent.width
      spacing: Style.space(8)

      Text {
        textFormat: Text.PlainText
        text: strings.t("lockOnSleepLabel")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        Layout.fillWidth: true
      }

      ToggleSwitch {
        checked: root.lockOnSleep
        busy: root.busy
        onToggled: root.saveSettingsRequested(root.closeOnCopy, root.autoLockMinutes, !root.lockOnSleep, root.promptOnOtpWindow, root.clipboardClearSeconds)
      }
    }

    RowLayout {
      width: parent.width
      spacing: Style.space(8)

      Text {
        textFormat: Text.PlainText
        text: strings.t("promptOnOtpWindowLabel")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        Layout.fillWidth: true
      }

      ToggleSwitch {
        checked: root.promptOnOtpWindow
        busy: root.busy
        onToggled: root.saveSettingsRequested(root.closeOnCopy, root.autoLockMinutes, root.lockOnSleep, !root.promptOnOtpWindow, root.clipboardClearSeconds)
      }
    }

    Column {
      width: parent.width
      spacing: Style.space(4)

      Text {
        textFormat: Text.PlainText
        text: strings.t("autoLockLabel")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
      }

      RowLayout {
        width: parent.width
        spacing: Style.space(4)

        Repeater {
          model: [0, 5, 15, 60]
          delegate: Button {
            required property int modelData
            text: modelData === 0
              ? strings.t("autoLockNever")
              : strings.t("autoLockMinutes").arg(Commons.I18n.formatNumber(modelData))
            foreground: root.foreground
            fontFamily: root.fontFamily
            fontSize: Style.font.caption
            horizontalPadding: Style.space(6)
            verticalPadding: Style.space(4)
            bordered: true
            active: root.autoLockMinutes === modelData
            enabled: !root.busy
            Layout.fillWidth: true
            onClicked: root.saveSettingsRequested(root.closeOnCopy, modelData, root.lockOnSleep, root.promptOnOtpWindow, root.clipboardClearSeconds)
          }
        }
      }
    }

    Column {
      width: parent.width
      spacing: Style.space(4)

      Text {
        textFormat: Text.PlainText
        text: strings.t("clipboardClearLabel")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
      }

      RowLayout {
        width: parent.width
        spacing: Style.space(4)

        Repeater {
          model: [15, 30, 60, 120]
          delegate: Button {
            required property int modelData
            text: strings.t("secondsShort").arg(Commons.I18n.formatNumber(modelData))
            foreground: root.foreground
            fontFamily: root.fontFamily
            fontSize: Style.font.caption
            horizontalPadding: Style.space(6)
            verticalPadding: Style.space(4)
            bordered: true
            active: root.clipboardClearSeconds === modelData
            enabled: !root.busy
            Layout.fillWidth: true
            onClicked: root.saveSettingsRequested(root.closeOnCopy, root.autoLockMinutes, root.lockOnSleep, root.promptOnOtpWindow, modelData)
          }
        }
      }
    }

    Column {
      width: parent.width
      spacing: Style.space(4)

      Text {
        textFormat: Text.PlainText
        text: strings.t("browserAutofillTitle")
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        font.bold: true
      }

      Text {
        textFormat: Text.PlainText
        text: root.browserBridgeConnected
          ? strings.t("browserStatusConnected")
          : (root.browserHostInstalled ? strings.t("browserStatusInstalled") : strings.t("browserStatusNotInstalled"))
        color: root.browserBridgeConnected ? Commons.Color.accent : root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        wrapMode: Text.WordWrap
        width: parent.width
      }

      Text {
        visible: root.extensionDir !== ""
        textFormat: Text.PlainText
        text: strings.t("browserExtensionPathLabel").arg(root.extensionDir)
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        wrapMode: Text.WrapAnywhere
        width: parent.width
      }

      Text {
        visible: root.firefoxExtensionDir !== ""
        textFormat: Text.PlainText
        text: strings.t("firefoxExtensionPathLabel").arg(root.firefoxExtensionDir)
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        wrapMode: Text.WrapAnywhere
        width: parent.width
      }

      Button {
        iconText: "󰖟"
        text: strings.t("installBrowserHostAction")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.caption
        horizontalPadding: Style.space(8)
        verticalPadding: Style.space(5)
        bordered: true
        enabled: !root.busy
        width: parent.width
        onClicked: root.installBrowserHostRequested()
      }
    }

    Text {
      textFormat: Text.PlainText
      text: strings.t("vaultModeLabel") + ": " + (
        root.vaultMode === "passphrase" ? strings.t("vaultModePassphrase")
        : root.vaultMode === "keyring" ? strings.t("vaultModeKeyring")
        : strings.t("vaultModeNone")
      )
      color: root.foreground
      font.family: root.fontFamily
      font.pixelSize: Style.font.bodySmall
      font.bold: true
      width: parent.width
    }

    TextField {
      id: currentPassphraseField
      visible: root.vaultMode === "passphrase"
      width: parent.width
      password: true
      placeholderText: strings.t("currentPassphrasePlaceholder")
      foreground: root.foreground
      font.family: root.fontFamily
      enabled: !root.busy
    }

    TextField {
      id: newPassphraseField
      width: parent.width
      password: true
      placeholderText: strings.t("newPassphrasePlaceholder")
      foreground: root.foreground
      font.family: root.fontFamily
      enabled: !root.busy
    }

    RowLayout {
      width: parent.width
      spacing: Style.space(6)

      Button {
        text: strings.t("usePassphraseMode")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.caption
        horizontalPadding: Style.space(6)
        verticalPadding: Style.space(5)
        bordered: true
        enabled: !root.busy
        Layout.fillWidth: true
        onClicked: root.vaultSetupRequested("passphrase", newPassphraseField.text, currentPassphraseField.text)
      }

      Button {
        text: strings.t("useKeyringMode")
        foreground: root.foreground
        fontFamily: root.fontFamily
        fontSize: Style.font.caption
        horizontalPadding: Style.space(6)
        verticalPadding: Style.space(5)
        bordered: true
        enabled: !root.busy && root.keyringAvailable
        Layout.fillWidth: true
        onClicked: root.vaultSetupRequested("keyring", "", currentPassphraseField.text)
      }
    }

    Button {
      visible: root.vaultMode !== "none"
      text: strings.t("disableEncryption")
      foreground: Commons.Color.urgent
      fontFamily: root.fontFamily
      fontSize: Style.font.caption
      horizontalPadding: Style.space(8)
      verticalPadding: Style.space(4)
      bordered: true
      enabled: !root.busy
      width: parent.width
      onClicked: root.vaultSetupRequested("none", "", currentPassphraseField.text)
    }

    Text {
      visible: root.settingsErrorCode !== ""
      textFormat: Text.PlainText
      text: root.errorText(root.settingsErrorCode)
      color: Commons.Color.urgent
      font.family: root.fontFamily
      font.pixelSize: Style.font.bodySmall
      wrapMode: Text.WordWrap
      width: parent.width
    }

    Text {
      visible: root.settingsStatusText !== ""
      textFormat: Text.PlainText
      text: root.settingsStatusText
      color: Commons.Color.accent
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      wrapMode: Text.WordWrap
      width: parent.width
    }
  }
}
