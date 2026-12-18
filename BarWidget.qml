import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// Authenticator bar widget. The bar shows a shield-key icon; the popup lists
// current TOTP/HOTP codes and can add, edit, pin, reorder, import, export, or
// lock accounts. The Python helper owns the secret file and cryptographic work.
BarWidget {
  id: root
  moduleName: "manyeeter.authenticator"

  readonly property string helperPath: String(Qt.resolvedUrl("authenticator.py")).replace(/^file:\/\//, "")
  readonly property string extensionDir: String(Qt.resolvedUrl("browser-extension")).replace(/^file:\/\//, "")
  readonly property string firefoxExtensionDir: String(Qt.resolvedUrl("browser-extension-firefox")).replace(/^file:\/\//, "")
  readonly property string pythonPath: {
    var envPy = String(Quickshell.env("OMARCHY_AUTHENTICATOR_PYTHON") || "").trim()
    if (envPy !== "") return envPy
    return "python3"
  }
  readonly property bool offscreenMode: String(Quickshell.env("QT_QPA_PLATFORM") || "") === "offscreen"
  readonly property string helperSocketPath: {
    var rt = String(Quickshell.env("OMARCHY_AUTHENTICATOR_RUNTIME") || "").trim()
    if (rt !== "") return rt + "/helper.sock"
    var xdg = String(Quickshell.env("XDG_RUNTIME_DIR") || "").trim()
    if (xdg !== "") return xdg + "/omarchy-authenticator/helper.sock"
    return ""
  }

  property bool popupOpen: false
  readonly property bool opened: popupOpen
  property var accounts: []
  property var codesById: ({})
  property int codesRevision: 0
  property string page: "list"
  property bool loading: false
  property bool busy: false
  property string copiedId: ""
  property string listErrorCode: ""
  property string formErrorCode: ""
  property real nowSec: Date.now() / 1000
  property real fetchedNowSec: 0
  property real clockBase: 0
  property real clockReceivedAt: 0
  property real lastTickWallMs: 0
  property real lastBoundaryRefreshMs: 0
  property real lastNextCodeRefreshMs: 0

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
  property bool hyprlandAvailable: false
  property bool browserHostInstalled: false
  property bool browserBridgeConnected: false

  property var activeContext: null
  property var suggestedMatches: []
  property var pendingOpenContext: null
  property var pendingFillPayload: null
  property bool contextStreamDone: false
  property bool contextExitDone: false
  property int contextExit: -1
  property string contextOut: ""
  property bool contextSettled: true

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

  property string pendingCopyCode: ""
  property string pendingCopyId: ""
  property string pendingCopyType: "totp"
  property string pendingCopyKind: "account"
  property string clipboardHeld: ""
  property string pendingAutoTypeCode: ""

  property bool codesStreamDone: false
  property bool codesExitDone: false
  property int codesExit: -1
  property string codesOut: ""
  property string codesErr: ""
  property bool codesSettled: true
  property bool refreshPending: false
  property string codesMode: "codes"

  property bool addStreamDone: false
  property bool addExitDone: false
  property int addExit: -1
  property string addOut: ""
  property string addErr: ""
  property bool addSettled: true

  property bool removeStreamDone: false
  property bool removeExitDone: false
  property int removeExit: -1
  property string removeOut: ""
  property string removeErr: ""
  property bool removeSettled: true
  property string removeTargetId: ""

  property string importErrorCode: ""
  property bool importDone: false
  property int importAdded: 0
  property int importDuplicates: 0
  property int importFailed: 0
  property string importFirstErrorCode: ""
  property int importBatchIndex: 0
  property int importBatchSize: 0

  property bool importStreamDone: false
  property bool importExitDone: false
  property int importExit: -1
  property string importOut: ""
  property string importErr: ""
  property bool importSettled: true

  property string actionKind: ""
  property bool actionStreamDone: false
  property bool actionExitDone: false
  property int actionExit: -1
  property string actionOut: ""
  property string actionErr: ""
  property bool actionSettled: true

  property int sockReqCounter: 0
  property var sockCallbacks: ({})

  Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  Component.onCompleted: {
    if (!offscreenMode) {
      Qt.callLater(function() {
        statusProc.running = true
      })
    }
  }

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  function open() {
    popupOpen = true
  }

  function close() {
    popupOpen = false
  }

  function toggle() {
    popupOpen = !popupOpen
  }

  function closeForPopoutSwitch() {
    close()
  }

  function openWithContextJson(contextJson) {
    var parsed = null
    if (contextJson && String(contextJson).trim() !== "") {
      try {
        var obj = JSON.parse(String(contextJson))
        if (obj && typeof obj === "object" && !Array.isArray(obj)) parsed = obj
      } catch (e) {}
    }
    pendingOpenContext = parsed
    if (popupOpen) {
      refreshContext(parsed)
    } else {
      open()
    }
  }

  function triggerGlobalAutofill() {
    if (!globalAutofillProc.running) globalAutofillProc.running = true
  }

  function resetImportState() {
    importErrorCode = ""
    importDone = false
    importAdded = 0
    importDuplicates = 0
    importFailed = 0
    importFirstErrorCode = ""
    importBatchIndex = 0
    importBatchSize = 0
  }

  function resetSubpageState() {
    formErrorCode = ""
    unlockErrorCode = ""
    exportErrorCode = ""
    exportStatusText = ""
    exportUrisCopied = false
    settingsErrorCode = ""
    settingsStatusText = ""
    revealedUri = ""
    uriCopied = false
    qrSize = 0
    qrRows = []
    qrStatusText = ""
    editingAccount = null
  }

  function clearUndoState() {
    pendingUndo = null
    undoTimer.stop()
  }

  function applySettingsFromObj(rawSettings) {
    if (!rawSettings) return
    var s = Model.sanitizeSettings(rawSettings)
    if (closeOnCopy !== s.closeOnCopy) closeOnCopy = s.closeOnCopy
    if (autoLockMinutes !== s.autoLockMinutes) autoLockMinutes = s.autoLockMinutes
    if (lockOnSleep !== s.lockOnSleep) lockOnSleep = s.lockOnSleep
    if (promptOnOtpWindow !== s.promptOnOtpWindow) promptOnOtpWindow = s.promptOnOtpWindow
    if (clipboardClearSeconds !== s.clipboardClearSeconds) clipboardClearSeconds = s.clipboardClearSeconds
  }

  function applyCapabilitiesFromObj(rawCaps) {
    if (!rawCaps) return
    var c = Model.sanitizeCapabilities(rawCaps)
    if (screenQrAvailable !== c.screenQr) screenQrAvailable = c.screenQr
    if (autoTypeAvailable !== c.autoType) autoTypeAvailable = c.autoType
    if (keyringAvailable !== c.keyring) keyringAvailable = c.keyring
    if (hyprlandAvailable !== c.hyprland) hyprlandAvailable = c.hyprland
    if (browserHostInstalled !== c.browserHostInstalled) browserHostInstalled = c.browserHostInstalled
    if (c.hasBrowserBridge && browserBridgeConnected !== c.browserBridgeConnected)
      browserBridgeConnected = c.browserBridgeConnected
  }

  function ensureHelperDaemon() {
    if (offscreenMode || helperSocketPath === "") return
    if (!helperSocket.connected && !serveProc.running) {
      serveProc.running = true
    }
    if (!helperSocket.connected) {
      helperConnectTimer.restart()
    }
  }

  function sendHelperSocket(command, payload, callback) {
    if (offscreenMode || !helperSocket.connected) return false
    var reqId = ++sockReqCounter
    sockCallbacks[reqId] = callback
    try {
      helperSocket.write(JSON.stringify({ requestId: reqId, command: command, payload: payload || {} }) + "\n")
      helperSocket.flush()
      return true
    } catch (e) {
      delete sockCallbacks[reqId]
      return false
    }
  }

  onPopupOpenChanged: {
    if (popupOpen) {
      page = "list"
      listErrorCode = ""
      copiedId = ""
      resetImportState()
      resetSubpageState()
      accounts = []
      codesById = ({})
      codesRevision = 0
      fetchedNowSec = 0
      loading = true
      nowSec = Date.now() / 1000
      activeContext = null
      suggestedMatches = []
      popupContent.resetSearch()
      popupContent.resetForm()
      popupContent.resetImportForm()
      popupContent.resetUnlockForm()
      ensureHelperDaemon()
      var openCtx = pendingOpenContext
      pendingOpenContext = null
      refreshSession(openCtx)
      Qt.callLater(function() {
        if (root.popupOpen) popupContent.focusRoot()
      })
    } else {
      page = "list"
      listErrorCode = ""
      copiedId = ""
      activeContext = null
      suggestedMatches = []
      pendingOpenContext = null
      resetImportState()
      resetSubpageState()
      clearUndoState()
      loading = false
      boundaryTimer.stop()
      popupContent.resetSearch()
      popupContent.resetForm()
      popupContent.resetImportForm()
      popupContent.resetUnlockForm()
    }
  }

  function showList() {
    page = "list"
    resetSubpageState()
    Qt.callLater(function() {
      if (root.popupOpen) popupContent.focusRoot()
    })
  }

  function showAddForm() {
    page = "add"
    formErrorCode = ""
    popupContent.resetForm()
    popupContent.focusAddForm()
  }

  function cancelAdd() {
    showList()
    popupContent.resetForm()
  }

  function showImportForm() {
    page = "import"
    formErrorCode = ""
    resetImportState()
    popupContent.resetImportForm()
    popupContent.focusImportForm()
  }

  function cancelImport() {
    showList()
    resetImportState()
    popupContent.resetImportForm()
  }

  function showEditForm(account) {
    if (!account) return
    editingAccount = account
    revealedUri = ""
    uriCopied = false
    formErrorCode = ""
    page = "edit"
    popupContent.loadEditAccount(account)
  }

  function showQrPage(account) {
    if (!account) return
    editingAccount = account
    qrSize = 0
    qrRows = []
    qrStatusText = ""
    formErrorCode = ""
    page = "qr"
    runAction("qr", "qr", { id: String(account.id) })
  }

  function showExportPage() {
    exportErrorCode = ""
    exportStatusText = ""
    exportUrisCopied = false
    popupContent.resetExportForm()
    page = "export"
  }

  function showSettingsPage() {
    settingsErrorCode = ""
    settingsStatusText = ""
    popupContent.resetSettingsForm()
    page = "settings"
  }

  function runAction(kind, command, payload) {
    if (busy) return
    busy = true
    actionKind = kind
    if (sendHelperSocket(command, payload, function(data) {
      handleActionData(kind, data)
    })) {
      return
    }
    actionSettled = false
    actionStreamDone = false
    actionExitDone = false
    actionExit = -1
    actionOut = ""
    actionErr = ""
    actionProc.payload = payload ? JSON.stringify(payload) : "{}"
    actionProc.stdinEnabled = true
    actionProc.command = [pythonPath, helperPath, command]
    actionProc.running = true
  }

  function finishAction() {
    if (actionSettled || !actionStreamDone || !actionExitDone) return
    actionSettled = true
    var kind = actionKind
    actionKind = ""
    var data = Model.parseResponse(actionOut)
    if (actionExit !== 0 && Model.errorCode(data.error) === "bad_response")
      data = { ok: false, error: { code: "helper_failed" } }
    handleActionData(kind, data)
  }

  function handleActionData(kind, data) {
    busy = false
    if (actionKind === kind) actionKind = ""
    if (!popupOpen && kind !== "lock") return

    if (kind === "unlock") {
      if (data.ok === true) {
        vaultLocked = false
        unlockErrorCode = ""
        popupContent.resetUnlockForm()
        refreshSession(activeContext)
      } else {
        unlockErrorCode = Model.errorCode(data.error)
      }
      return
    }

    if (kind === "lock") {
      if (data.ok === true) {
        vaultLocked = (data.status === "locked")
        accounts = []
        codesById = ({})
        codesRevision++
        clearUndoState()
        if (popupOpen) {
          showList()
          refreshCodes()
        }
      }
      return
    }

    if (kind === "update") {
      if (data.ok === true) {
        showList()
        refreshCodes()
      } else {
        formErrorCode = Model.errorCode(data.error)
      }
      return
    }

    if (kind === "restore-undo") {
      if (data.ok === true) {
        clearUndoState()
        refreshCodes()
      } else {
        listErrorCode = Model.errorCode(data.error)
      }
      return
    }

    if (kind === "toggle-pin" || kind === "reorder" || kind === "advance-hotp") {
      if (data.ok === true) refreshCodes()
      else listErrorCode = Model.errorCode(data.error)
      return
    }

    if (kind === "reveal") {
      if (data.ok === true) {
        revealedUri = String(data.uri || "")
        formErrorCode = ""
      } else {
        formErrorCode = Model.errorCode(data.error)
      }
      return
    }

    if (kind === "qr") {
      if (data.ok === true) {
        qrSize = Number(data.size) || 0
        qrRows = Array.isArray(data.rows) ? data.rows : []
        formErrorCode = ""
      } else {
        formErrorCode = Model.errorCode(data.error)
      }
      return
    }

    if (kind === "qr-png") {
      if (data.ok === true) {
        formErrorCode = ""
        qrStatusText = strings.t("qrSaved").arg(String(data.path || ""))
      } else {
        formErrorCode = Model.errorCode(data.error)
      }
      return
    }

    if (kind === "export-uri") {
      if (data.ok === true) {
        exportErrorCode = ""
        copySensitiveText(String(data.text || ""), "export-uri")
      } else {
        exportErrorCode = Model.errorCode(data.error)
      }
      return
    }

    if (kind === "export-encrypted") {
      if (data.ok === true) {
        exportErrorCode = ""
        exportStatusText = strings.t("exportSaved").arg(String(data.path || ""))
      } else {
        exportErrorCode = Model.errorCode(data.error)
      }
      return
    }

    if (kind === "import-backup") {
      if (data.ok === true) {
        var summary = Model.sanitizeImportResult(data)
        exportErrorCode = ""
        var msg = strings.tn("importAdded", summary.added).arg(Commons.I18n.formatNumber(summary.added))
        if (summary.partial) {
          msg += " " + strings.tn("importFailed", summary.failed).arg(Commons.I18n.formatNumber(summary.failed))
        }
        exportStatusText = msg
        refreshCodes()
      } else {
        exportErrorCode = Model.errorCode(data.error)
      }
      return
    }

    if (kind === "vault-setup") {
      if (data.ok === true) {
        settingsErrorCode = ""
        vaultMode = String(data.vaultMode || "none")
        vaultLocked = (data.status === "locked")
        settingsStatusText = strings.t("settingsSaved")
        popupContent.resetSettingsForm()
        refreshCodes()
      } else {
        settingsErrorCode = Model.errorCode(data.error)
      }
      return
    }

    if (kind === "set-settings") {
      if (data.ok === true) {
        applySettingsFromObj(data.settings)
        settingsErrorCode = ""
        settingsStatusText = strings.t("settingsSaved")
      } else {
        settingsErrorCode = Model.errorCode(data.error)
      }
      return
    }

    if (kind === "install-browser-host") {
      if (data.ok === true) {
        browserHostInstalled = true
        settingsErrorCode = ""
        settingsStatusText = strings.t("browserHostInstalledMsg")
      } else {
        settingsErrorCode = Model.errorCode(data.error)
      }
      return
    }
  }

  function startImport(command, payload) {
    if (busy) return
    importErrorCode = ""
    importDone = false
    busy = true
    importSettled = false
    importStreamDone = false
    importExitDone = false
    importExit = -1
    importOut = ""
    importErr = ""
    importProc.payload = JSON.stringify(payload)
    importProc.stdinEnabled = true
    importProc.command = [pythonPath, helperPath, command]
    importProc.running = true
  }

  function submitImport(text) {
    if (busy) return
    var raw = String(text === undefined || text === null ? "" : text).trim()
    if (raw === "") {
      importDone = false
      importErrorCode = "empty_import"
      return
    }
    if (raw.length > Model.MAX_IMPORT_TEXT) {
      importDone = false
      importErrorCode = "import_too_large"
      return
    }
    startImport("import", { text: raw })
  }

  function scanImportQr() {
    startImport("import-qr", { source: "clipboard" })
  }

  function scanScreenQr() {
    startImport("import-qr", { source: "screen" })
  }

  function importQrFile(path) {
    var clean = String(path || "").trim()
    if (!clean) return
    startImport("import-qr", { source: "file", path: clean })
  }

  function finishImport() {
    if (importSettled || !importStreamDone || !importExitDone) return
    importSettled = true
    busy = false
    if (!popupOpen || page !== "import") return
    var data = Model.parseResponse(importOut)
    if (importExit !== 0 && Model.errorCode(data.error) === "bad_response")
      data = { ok: false, error: { code: "helper_failed" } }
    if (data.ok === true) {
      var summary = Model.sanitizeImportResult(data)
      importAdded = summary.added
      importDuplicates = summary.duplicates
      importFailed = summary.failed
      importFirstErrorCode = summary.firstError
      importBatchIndex = summary.batchIndex
      importBatchSize = summary.batchSize
      importDone = true
      importErrorCode = ""
      if (importAdded > 0) refreshCodes()
    } else {
      var err = Model.errorCode(data.error)
      importDone = false
      importErrorCode = err === "qr_cancelled" ? "" : err
    }
  }

  function scheduleBoundaryTimer() {
    boundaryTimer.stop()
    if (!popupOpen || vaultLocked || accounts.length === 0 || listErrorCode !== "") return
    var ms = Model.earliestBoundaryMs(nowSec, accounts)
    if (ms > 0) {
      boundaryTimer.interval = Math.max(80, ms + 80)
      boundaryTimer.restart()
    }
  }

  function scheduleAlignedTick() {
    var nowMs = Date.now()
    var ms = 1000 - (nowMs % 1000)
    if (ms < 50) ms += 1000
    codeTick.interval = ms
  }

  function refreshSession(explicitContext) {
    if (sendHelperSocket("session", (explicitContext && typeof explicitContext === "object") ? explicitContext : {}, function(data) {
      loading = false
      if (popupOpen) handleCodesOrSessionData(data)
    })) {
      return
    }
    if (codesProc.running) {
      refreshPending = true
      return
    }
    refreshPending = false
    listErrorCode = ""
    if (accounts.length === 0) loading = true
    codesMode = "session"
    codesSettled = false
    codesStreamDone = false
    codesExitDone = false
    codesExit = -1
    codesOut = ""
    codesErr = ""
    codesProc.payload = (explicitContext && typeof explicitContext === "object")
      ? JSON.stringify(explicitContext)
      : "{}"
    codesProc.stdinEnabled = true
    codesProc.command = [pythonPath, helperPath, "session"]
    codesProc.running = true
  }

  function refreshCodes() {
    if (sendHelperSocket("codes", {}, function(data) {
      loading = false
      if (popupOpen) handleCodesOrSessionData(data)
    })) {
      return
    }
    if (codesProc.running) {
      refreshPending = true
      return
    }
    refreshPending = false
    listErrorCode = ""
    if (accounts.length === 0) loading = true
    codesMode = "codes"
    codesSettled = false
    codesStreamDone = false
    codesExitDone = false
    codesExit = -1
    codesOut = ""
    codesErr = ""
    codesProc.payload = ""
    codesProc.stdinEnabled = false
    codesProc.command = [pythonPath, helperPath, "codes"]
    codesProc.running = true
  }

  function finishCodes() {
    if (codesSettled || !codesStreamDone || !codesExitDone) return
    codesSettled = true
    loading = false
    if (!popupOpen) {
      refreshPending = false
      return
    }
    var again = refreshPending
    refreshPending = false
    if (again) {
      loading = accounts.length === 0
      refreshCodes()
      return
    }
    var data = Model.parseResponse(codesOut)
    if (codesExit !== 0 && Model.errorCode(data.error) === "bad_response")
      data = { ok: false, error: { code: "helper_failed" } }
    handleCodesOrSessionData(data)
  }

  function handleCodesOrSessionData(data) {
    if (data.limits) Model.applyLimits(data.limits)
    if (data.ok !== true) {
      accounts = []
      codesById = ({})
      codesRevision++
      fetchedNowSec = 0
      listErrorCode = Model.errorCode(data.error)
      boundaryTimer.stop()
      return
    }
    vaultMode = String(data.vaultMode || "none")
    vaultLocked = (data.status === "locked" || data.locked === true)
    applySettingsFromObj(data.settings)
    applyCapabilitiesFromObj(data.capabilities)

    if (data.context !== undefined) {
      activeContext = Model.sanitizeContext(data.context)
      suggestedMatches = Model.sanitizeMatches(data.matches)
    }

    if (vaultLocked) {
      accounts = []
      codesById = ({})
      codesRevision++
      fetchedNowSec = 0
      listErrorCode = ""
      clearUndoState()
      boundaryTimer.stop()
      Qt.callLater(function() {
        if (root.popupOpen) popupContent.focusUnlockForm()
      })
      return
    }
    var list = Model.sanitizeAccounts(data.accounts)
    var fetched = Number(data.now)
    if (!isFinite(fetched) || fetched < 0) fetched = Date.now() / 1000
    codesById = Model.buildCodesById(list)
    codesRevision++
    var merged = Model.mergeCodesInPlace(accounts, list)
    if (merged !== accounts) accounts = merged
    fetchedNowSec = fetched
    clockBase = fetched
    var nowMs = Date.now()
    clockReceivedAt = nowMs
    lastTickWallMs = nowMs
    nowSec = fetched
    listErrorCode = ""
    scheduleAlignedTick()
    scheduleBoundaryTimer()
  }

  function submitAdd(name, secret) {
    if (busy) return
    var cleanName = String(name === undefined || name === null ? "" : name).trim()
    var cleanSecret = String(secret === undefined || secret === null ? "" : secret).trim()
    if (cleanSecret === "") {
      formErrorCode = "missing_secret"
      return
    }
    if (cleanName === "" && !/^otpauth:\/\//i.test(cleanSecret)) {
      formErrorCode = "missing_name"
      return
    }
    formErrorCode = ""
    busy = true
    var payload = Model.formPayload(cleanName, cleanSecret)
    if (sendHelperSocket("add", payload, function(data) {
      handleAddData(data)
    })) {
      return
    }
    addSettled = false
    addStreamDone = false
    addExitDone = false
    addExit = -1
    addOut = ""
    addErr = ""
    addProc.payload = JSON.stringify(payload)
    addProc.stdinEnabled = true
    addProc.command = [pythonPath, helperPath, "add"]
    addProc.running = true
  }

  function finishAdd() {
    if (addSettled || !addStreamDone || !addExitDone) return
    addSettled = true
    var data = Model.parseResponse(addOut)
    if (addExit !== 0 && Model.errorCode(data.error) === "bad_response")
      data = { ok: false, error: { code: "helper_failed" } }
    handleAddData(data)
  }

  function handleAddData(data) {
    busy = false
    if (!popupOpen) return
    if (data.ok === true) {
      showList()
      popupContent.resetForm()
      refreshCodes()
    } else {
      formErrorCode = Model.errorCode(data.error)
    }
  }

  function removeAccount(id) {
    if (busy) return
    var target = String(id || "")
    if (target === "") return
    busy = true
    removeTargetId = target
    var payload = { id: target, includeUndo: true }
    if (sendHelperSocket("remove", payload, function(data) {
      handleRemoveData(data)
    })) {
      return
    }
    removeSettled = false
    removeStreamDone = false
    removeExitDone = false
    removeExit = -1
    removeOut = ""
    removeErr = ""
    removeProc.payload = JSON.stringify(payload)
    removeProc.stdinEnabled = true
    removeProc.command = [pythonPath, helperPath, "remove"]
    removeProc.running = true
  }

  function finishRemove() {
    if (removeSettled || !removeStreamDone || !removeExitDone) return
    removeSettled = true
    var data = Model.parseResponse(removeOut)
    if (removeExit !== 0 && Model.errorCode(data.error) === "bad_response")
      data = { ok: false, error: { code: "helper_failed" } }
    handleRemoveData(data)
  }

  function handleRemoveData(data) {
    busy = false
    var target = removeTargetId
    removeTargetId = ""
    if (!popupOpen) return
    if (data.ok === true) {
      if (copiedId === target) copiedId = ""
      if (data.undo && typeof data.undo === "object") {
        pendingUndo = data.undo
        undoTimer.restart()
      }
      refreshCodes()
    } else {
      var code = Model.errorCode(data.error)
      if (code === "not_found") refreshCodes()
      else listErrorCode = code
    }
  }

  function undoDelete() {
    if (!pendingUndo || busy) return
    var undoPayload = pendingUndo
    runAction("restore-undo", "add", undoPayload)
  }

  function liveAccountField(account, field) {
    if (!account) return ""
    var entry = codesById && codesById[account.id]
    if (entry && entry[field] !== undefined) return String(entry[field] || "")
    return String(account[field] || "")
  }

  function copyAccount(account, useNext) {
    if (!account || typeof account !== "object" || copyProc.running) return
    var liveNext = liveAccountField(account, "next_code")
    var liveCode = liveAccountField(account, "code")
    var rawCode = (useNext && liveNext) ? liveNext : liveCode
    var code = String(rawCode || "")
    if (!/^[0-9]{6,8}$/.test(code)) return
    pendingCopyCode = code
    pendingCopyId = String(account.id || "")
    pendingCopyType = String(account.type || "totp")
    pendingCopyKind = "account"
    copyProc.running = false
    copyProc.payload = code
    copyProc.stdinEnabled = true
    copyProc.command = ["wl-copy", "--sensitive"]
    copyProc.running = true
  }

  function copySensitiveText(text, kind) {
    var clean = String(text || "")
    if (!clean || copyProc.running) return
    pendingCopyCode = clean
    pendingCopyId = ""
    pendingCopyType = ""
    pendingCopyKind = kind || "uri"
    copyProc.running = false
    copyProc.payload = clean
    copyProc.stdinEnabled = true
    copyProc.command = ["wl-copy", "--sensitive"]
    copyProc.running = true
  }

  function autoTypeAccount(account, useNext) {
    if (!account || typeof account !== "object") return
    var ctx = activeContext
    var canBrowser = ctx && ctx.tabId > 0 && browserBridgeConnected
    if (!canBrowser && !autoTypeAvailable) return
    var liveNext = liveAccountField(account, "next_code")
    var liveCode = liveAccountField(account, "code")
    var rawCode = (useNext && liveNext) ? liveNext : liveCode
    var code = String(rawCode || "")
    if (!/^[0-9]{6,8}$/.test(code)) return
    if (canBrowser || (ctx && ctx.windowAddress)) {
      pendingFillPayload = {
        id: String(account.id || ""),
        useNext: !!useNext,
        tabId: ctx.tabId || 0,
        windowAddress: String(ctx.windowAddress || ""),
        browser: String(ctx.browser || "")
      }
      pendingAutoTypeCode = ""
    } else {
      pendingFillPayload = null
      pendingAutoTypeCode = code
    }
    close()
    autoTypeTimer.restart()
  }

  function refreshContext(explicitContext) {
    var reqPayload = (explicitContext && typeof explicitContext === "object") ? explicitContext : {}
    if (sendHelperSocket("context", reqPayload, function(data) {
      if (popupOpen && data && data.ok === true) {
        activeContext = Model.sanitizeContext(data.context)
        suggestedMatches = Model.sanitizeMatches(data.matches)
        applyCapabilitiesFromObj(data.capabilities)
      }
    })) {
      return
    }
    if (contextProc.running) return
    contextSettled = false
    contextStreamDone = false
    contextExitDone = false
    contextExit = -1
    contextOut = ""
    contextProc.payload = JSON.stringify(reqPayload)
    contextProc.stdinEnabled = true
    contextProc.command = [pythonPath, helperPath, "context"]
    contextProc.running = true
  }

  function finishContext() {
    if (contextSettled || !contextStreamDone || !contextExitDone) return
    contextSettled = true
    if (!popupOpen) return
    var data = Model.parseResponse(contextOut)
    if (contextExit !== 0 || data.ok !== true) return
    activeContext = Model.sanitizeContext(data.context)
    suggestedMatches = Model.sanitizeMatches(data.matches)
    applyCapabilitiesFromObj(data.capabilities)
  }

  function clearClipboard() {
    clipboardClear.running = false
    clipboardClear.command = ["wl-copy", "--clear"]
    clipboardClear.running = true
  }

  function checkClipboardClear() {
    if (clipboardHeld === "" || clipboardCheck.running) return
    clipboardCheck.running = false
    clipboardCheck.running = true
  }

  Timer {
    id: codeTick
    interval: 1000
    repeat: true
    running: root.popupOpen && !root.vaultLocked && root.accounts.length > 0 && root.listErrorCode === ""
    onTriggered: {
      var nowMs = Date.now()
      var wallJump = root.lastTickWallMs > 0 && (nowMs - root.lastTickWallMs) > 5000
      root.lastTickWallMs = nowMs
      root.nowSec = root.clockBase + (nowMs - root.clockReceivedAt) / 1000
      root.scheduleAlignedTick()
      if (wallJump || Model.needsRefresh(root.nowSec, root.fetchedNowSec, root.accounts)) {
        root.refreshCodes()
      } else if (Model.needsNextCodeRefresh(root.nowSec, root.accounts, root.codesById)
          && (nowMs - root.lastNextCodeRefreshMs) > 1500) {
        root.lastNextCodeRefreshMs = nowMs
        root.refreshCodes()
      }
    }
  }

  Timer {
    id: boundaryTimer
    interval: 1000
    repeat: false
    onTriggered: {
      if (!root.popupOpen || root.vaultLocked || root.accounts.length === 0) return
      var nowMs = Date.now()
      if ((nowMs - root.lastBoundaryRefreshMs) < 900) return
      root.lastBoundaryRefreshMs = nowMs
      root.nowSec = root.clockBase + (nowMs - root.clockReceivedAt) / 1000
      root.refreshCodes()
    }
  }

  Timer {
    id: undoTimer
    interval: 30000
    repeat: false
    onTriggered: root.pendingUndo = null
  }

  Timer {
    id: copyBadgeTimer
    interval: 1800
    repeat: false
    onTriggered: {
      root.copiedId = ""
      root.uriCopied = false
      root.exportUrisCopied = false
    }
  }

  Timer {
    id: closeOnCopyTimer
    interval: 400
    repeat: false
    onTriggered: root.close()
  }

  Timer {
    id: autoTypeTimer
    interval: 120
    repeat: false
    onTriggered: {
      if (root.pendingFillPayload !== null && !fillContextProc.running) {
        fillContextProc.payload = JSON.stringify(root.pendingFillPayload)
        root.pendingFillPayload = null
        fillContextProc.stdinEnabled = true
        fillContextProc.command = [root.pythonPath, root.helperPath, "fill-context"]
        fillContextProc.running = true
      } else if (root.pendingAutoTypeCode !== "" && !autoTypeProc.running) {
        autoTypeProc.payload = root.pendingAutoTypeCode
        root.pendingAutoTypeCode = ""
        autoTypeProc.stdinEnabled = true
        autoTypeProc.command = ["wtype", "-"]
        autoTypeProc.running = true
      }
    }
  }

  Timer {
    id: copyClearTimer
    interval: Math.max(15000, root.clipboardClearSeconds * 1000)
    repeat: false
    onTriggered: root.checkClipboardClear()
  }

  Timer {
    id: helperConnectTimer
    interval: 80
    repeat: false
    onTriggered: {
      if (!root.offscreenMode && root.helperSocketPath !== "" && !helperSocket.connected) {
        helperSocket.connected = true
      }
    }
  }

  Socket {
    id: helperSocket
    path: root.helperSocketPath
    parser: SplitParser {
      onRead: function(line) {
        var data = Model.parseResponse(String(line || ""))
        var reqId = data.requestId
        if (reqId !== undefined && root.sockCallbacks[reqId]) {
          var cb = root.sockCallbacks[reqId]
          delete root.sockCallbacks[reqId]
          cb(data)
        }
      }
    }
    onConnectionStateChanged: {
      if (!connected) {
        var cbs = root.sockCallbacks
        root.sockCallbacks = ({})
        for (var k in cbs) {
          if (Object.prototype.hasOwnProperty.call(cbs, k)) {
            cbs[k]({ ok: false, error: { code: "helper_failed" } })
          }
        }
      }
    }
  }

  Process {
    id: serveProc
    running: false
    command: [root.pythonPath, root.helperPath, "serve"]
  }

  ShellIpc {
    target: "manyeeter.authenticator"
    function open(): void { root.open() }
    function close(): void { root.close() }
    function toggle(): void { root.toggle() }
    function autofill(): void { root.triggerGlobalAutofill() }
    function openWithContext(contextJson: string): void { root.openWithContextJson(contextJson) }
  }

  Process {
    id: statusProc
    running: false
    command: [root.pythonPath, root.helperPath, "status"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var data = Model.parseResponse(String(text || ""))
        if (data.ok !== true) return
        if (data.limits) Model.applyLimits(data.limits)
        root.vaultMode = String(data.vaultMode || "none")
        root.vaultLocked = (data.status === "locked" || data.locked === true)
        root.applySettingsFromObj(data.settings)
        root.applyCapabilitiesFromObj(data.capabilities)
      }
    }
  }

  Process {
    id: windowWatcher
    running: root.promptOnOtpWindow && root.hyprlandAvailable && !root.offscreenMode
    command: [root.pythonPath, root.helperPath, "watch-windows"]
  }

  Process {
    id: sessionWatcher
    running: root.hyprlandAvailable && root.vaultMode !== "none"
      && (root.lockOnSleep || root.autoLockMinutes > 0)
      && !root.offscreenMode
    command: [root.pythonPath, root.helperPath, "watch-session"]
    stdout: SplitParser {
      onRead: function(line) {
        var ev = Model.parseResponse(String(line || ""))
        if (ev.event === "locked") {
          root.vaultLocked = true
          root.accounts = []
          root.codesById = ({})
          root.codesRevision++
          root.clearUndoState()
        }
      }
    }
  }

  Process {
    id: sleepWatcher
    running: root.vaultMode === "passphrase" && root.lockOnSleep && !root.offscreenMode
    command: ["gdbus", "monitor", "--system", "--dest", "org.freedesktop.login1", "--object-path", "/org/freedesktop/login1"]
    stdout: SplitParser {
      onRead: function(line) {
        if (/\bPrepareForSleep\s*\(\s*true\b/.test(String(line || ""))) {
          root.runAction("lock", "lock", {})
        }
      }
    }
  }

  Process {
    id: sessionLogin1Watcher
    running: root.vaultMode !== "none" && root.lockOnSleep && !root.offscreenMode
    command: ["gdbus", "monitor", "--system", "--dest", "org.freedesktop.login1", "--object-path", "/org/freedesktop/login1/session/auto"]
    stdout: SplitParser {
      onRead: function(line) {
        var s = String(line || "")
        if (s.indexOf("org.freedesktop.login1.Session.Lock") >= 0
            || (s.indexOf("LockedHint") >= 0 && s.indexOf("true") >= 0)) {
          root.runAction("lock", "lock", {})
        }
      }
    }
  }

  Process {
    id: codesProc
    property string payload: ""
    running: false
    stdinEnabled: false
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        root.codesOut = String(text || "")
        root.codesStreamDone = true
        root.finishCodes()
      }
    }
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.codesErr = String(text || "")
    }
    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: function(exitCode) {
      root.codesExit = exitCode
      root.codesExitDone = true
      root.finishCodes()
    }
  }

  Process {
    id: addProc
    property string payload: ""
    running: false
    stdinEnabled: true
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        root.addOut = String(text || "")
        root.addStreamDone = true
        root.finishAdd()
      }
    }
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.addErr = String(text || "")
    }
    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: function(exitCode) {
      root.addExit = exitCode
      root.addExitDone = true
      root.finishAdd()
    }
  }

  Process {
    id: removeProc
    property string payload: ""
    running: false
    stdinEnabled: true
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        root.removeOut = String(text || "")
        root.removeStreamDone = true
        root.finishRemove()
      }
    }
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.removeErr = String(text || "")
    }
    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: function(exitCode) {
      root.removeExit = exitCode
      root.removeExitDone = true
      root.finishRemove()
    }
  }

  Process {
    id: importProc
    property string payload: ""
    running: false
    stdinEnabled: true
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        root.importOut = String(text || "")
        root.importStreamDone = true
        root.finishImport()
      }
    }
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.importErr = String(text || "")
    }
    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: function(exitCode) {
      root.importExit = exitCode
      root.importExitDone = true
      root.finishImport()
    }
  }

  Process {
    id: actionProc
    property string payload: ""
    running: false
    stdinEnabled: true
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        root.actionOut = String(text || "")
        root.actionStreamDone = true
        root.finishAction()
      }
    }
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.actionErr = String(text || "")
    }
    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: function(exitCode) {
      root.actionExit = exitCode
      root.actionExitDone = true
      root.finishAction()
    }
  }

  Process {
    id: copyProc
    property string payload: ""
    running: false
    stdinEnabled: true
    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: function(exitCode) {
      if (exitCode !== 0) return
      root.clipboardHeld = root.pendingCopyCode
      if (root.pendingCopyKind === "account") {
        root.copiedId = root.pendingCopyId
        if (root.closeOnCopy) closeOnCopyTimer.restart()
        if (root.pendingCopyType === "hotp" && root.pendingCopyId !== "") {
          root.runAction("advance-hotp", "advance-hotp", { id: root.pendingCopyId })
        }
      } else if (root.pendingCopyKind === "uri") {
        root.uriCopied = true
      } else if (root.pendingCopyKind === "export-uri") {
        root.exportUrisCopied = true
      }
      copyBadgeTimer.restart()
      copyClearTimer.restart()
    }
  }

  Process {
    id: autoTypeProc
    property string payload: ""
    running: false
    stdinEnabled: true
    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
  }

  Process {
    id: fillContextProc
    property string payload: ""
    property string outText: ""
    running: false
    stdinEnabled: true
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: fillContextProc.outText = String(text || "")
    }
    onStarted: {
      outText = ""
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: function(exitCode) {
      var data = Model.parseResponse(fillContextProc.outText)
      if (exitCode !== 0 || data.ok !== true) {
        root.listErrorCode = Model.errorCode(data.error)
      }
    }
  }

  Process {
    id: globalAutofillProc
    running: false
    command: [root.pythonPath, root.helperPath, "autofill"]
  }

  Process {
    id: contextProc
    property string payload: ""
    running: false
    stdinEnabled: true
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        root.contextOut = String(text || "")
        root.contextStreamDone = true
        root.finishContext()
      }
    }
    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: function(exitCode) {
      root.contextExit = exitCode
      root.contextExitDone = true
      root.finishContext()
    }
  }

  Process {
    id: clipboardCheck
    running: false
    command: ["wl-paste", "--no-newline"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var current = String(text || "")
        var held = root.clipboardHeld
        root.clipboardHeld = ""
        if (held !== "" && current === held) root.clearClipboard()
      }
    }
  }

  Process {
    id: clipboardClear
    running: false
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: root.vaultLocked ? "󰌾" : "󰯄"
    active: root.popupOpen
    tooltipText: root.popupOpen ? "" : strings.t("tooltip")
    onPressed: function(button) {
      if (button === Qt.LeftButton) root.toggle()
    }
  }

  KeyboardPanel {
    id: popup
    anchorItem: button
    bar: root.bar
    owner: root
    open: root.popupOpen
    focusTarget: popupContent
    contentWidth: popup.fittedContentWidth(Style.space(360))
    contentHeight: popup.fittedContentHeight(popupContent.implicitHeight, Style.space(560))

    PopupContent {
      id: popupContent
      anchors.fill: parent
      accounts: root.accounts
      codesById: root.codesById
      codesRevision: root.codesRevision
      nowSec: root.nowSec
      page: root.page
      copiedId: root.copiedId
      listErrorCode: root.listErrorCode
      formErrorCode: root.formErrorCode
      loading: root.loading
      busy: root.busy
      vaultLocked: root.vaultLocked
      vaultMode: root.vaultMode
      unlockErrorCode: root.unlockErrorCode
      closeOnCopy: root.closeOnCopy
      autoLockMinutes: root.autoLockMinutes
      lockOnSleep: root.lockOnSleep
      promptOnOtpWindow: root.promptOnOtpWindow
      clipboardClearSeconds: root.clipboardClearSeconds
      screenQrAvailable: root.screenQrAvailable
      autoTypeAvailable: root.autoTypeAvailable
      keyringAvailable: root.keyringAvailable
      browserHostInstalled: root.browserHostInstalled
      browserBridgeConnected: root.browserBridgeConnected
      extensionDir: root.extensionDir
      firefoxExtensionDir: root.firefoxExtensionDir
      activeContext: root.activeContext
      suggestedMatches: root.suggestedMatches
      editingAccount: root.editingAccount
      revealedUri: root.revealedUri
      uriCopied: root.uriCopied
      qrSize: root.qrSize
      qrRows: root.qrRows
      qrStatusText: root.qrStatusText
      exportErrorCode: root.exportErrorCode
      exportStatusText: root.exportStatusText
      exportUrisCopied: root.exportUrisCopied
      settingsErrorCode: root.settingsErrorCode
      settingsStatusText: root.settingsStatusText
      pendingUndo: root.pendingUndo
      importErrorCode: root.importErrorCode
      importDone: root.importDone
      importAdded: root.importAdded
      importDuplicates: root.importDuplicates
      importFailed: root.importFailed
      importFirstErrorCode: root.importFirstErrorCode
      importBatchIndex: root.importBatchIndex
      importBatchSize: root.importBatchSize

      onCloseRequested: root.close()
      onAddRequested: root.showAddForm()
      onAddCancelled: root.cancelAdd()
      onAddSubmitted: function(name, secret) { root.submitAdd(name, secret) }
      onImportRequested: root.showImportForm()
      onImportCancelled: root.cancelImport()
      onImportSubmitted: function(text) { root.submitImport(text) }
      onImportQrRequested: root.scanImportQr()
      onImportScreenQrRequested: root.scanScreenQr()
      onImportQrFileRequested: function(path) { root.importQrFile(path) }
      onCopyRequested: function(account, useNext) { root.copyAccount(account, useNext) }
      onAutoTypeRequested: function(account, useNext) { root.autoTypeAccount(account, useNext) }
      onRemoveRequested: function(id) { root.removeAccount(id) }
      onUndoRequested: root.undoDelete()
      onDismissUndoRequested: root.clearUndoState()
      onRetryRequested: root.refreshCodes()
      onEditRequested: function(account) { root.showEditForm(account) }
      onEditCancelled: root.showList()
      onEditSubmitted: function(id, issuer, label, matchHints, tags, noAutofill, notes) {
        root.runAction("update", "update", {
          id: id,
          issuer: issuer,
          label: label,
          matchHints: matchHints,
          tags: tags,
          noAutofill: noAutofill,
          notes: notes
        })
      }
      onPinRequested: function(id) { root.runAction("toggle-pin", "toggle-pin", { id: id }) }
      onReorderRequested: function(id, dir) { root.runAction("reorder", "reorder", { id: id, direction: dir }) }
      onAdvanceHotpRequested: function(id) { root.runAction("advance-hotp", "advance-hotp", { id: id }) }
      onRevealRequested: function(id) { root.runAction("reveal", "reveal", { id: id }) }
      onCopyUriRequested: function(uri) { root.copySensitiveText(uri, "uri") }
      onQrRequested: function(account) { root.showQrPage(account) }
      onSaveQrPngRequested: function(id) { root.runAction("qr-png", "qr-png", { id: id, format: "png", save: true }) }
      onQrBackRequested: root.showEditForm(root.editingAccount)
      onExportRequested: root.showExportPage()
      onExportBackRequested: root.showList()
      onExportUrisRequested: root.runAction("export-uri", "export", { format: "uri" })
      onExportEncryptedRequested: function(passphrase) { root.runAction("export-encrypted", "export", { format: "encrypted", passphrase: passphrase }) }
      onRestoreBackupRequested: function(path, passphrase) { root.runAction("import-backup", "import-backup", { path: path, passphrase: passphrase }) }
      onSettingsRequested: root.showSettingsPage()
      onSettingsBackRequested: root.showList()
      onSaveSettingsRequested: function(closeCopy, autoLock, lockSleep, promptOtp, clipClear) {
        root.runAction("set-settings", "set-settings", {
          closeOnCopy: closeCopy,
          autoLockMinutes: autoLock,
          lockOnSleep: lockSleep,
          promptOnOtpWindow: promptOtp,
          clipboardClearSeconds: clipClear
        })
      }
      onInstallBrowserHostRequested: root.runAction("install-browser-host", "install-browser-host", {})
      onVaultSetupRequested: function(mode, passphrase, currentPassphrase) {
        root.runAction("vault-setup", "vault-setup", {
          mode: mode,
          passphrase: passphrase,
          currentPassphrase: currentPassphrase
        })
      }
      onUnlockRequested: function(passphrase) { root.runAction("unlock", "unlock", { passphrase: passphrase }) }
      onLockRequested: root.runAction("lock", "lock", {})
    }
  }
}
