import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import "Model.js" as Model

// Exercises the real BarWidget offscreen with a fixture store and stub
// clipboard commands. The helper runs for real, so loading, add, copy, remove,
// URI parsing, markup labels, and error mapping are all checked end to end.
ShellRoot {
  id: harness

  property int failures: 0
  property int step: 0
  property int waited: 0
  property bool finished: false
  property var firstAccount: null

  function check(name, got, want) {
    if (String(got) === String(want)) {
      console.log("  ok   " + name)
    } else {
      failures++
      console.log("  FAIL " + name + ": got " + JSON.stringify(got)
                  + ", wanted " + JSON.stringify(want))
    }
  }

  function advance(next) {
    step = next
    waited = 0
  }

  function fail(message) {
    failures++
    console.log("  FAIL " + message)
    finish()
  }

  function finish() {
    finished = true
    driver.stop()
    console.log(failures === 0 ? "ALL OK" : failures + " FAILED")
  }

  function tick() {
    if (finished) return
    waited++
    if (waited > 150) {
      fail("timeout at step " + step)
      return
    }

    if (step === 0) {
      console.log("initial state and pure model")
      check("starts closed", widget.opened, false)
      check("starts on the list", widget.page, "list")
      check("no accounts before open", widget.accounts.length, 0)
      check("6-digit grouping", Model.groupCode("012345"), "012 345")
      check("8-digit grouping", Model.groupCode("01234567"), "0123 4567")
      check("short code stays whole", Model.groupCode("1234"), "1234")
      check("first second remaining", Model.remainingSeconds(59, 30), 1)
      check("rollover remaining", Model.remainingSeconds(60, 30), 30)
      check("invalid period has no progress", Model.remainingSeconds(59, 0), 0)
      check("title uses issuer", Model.displayTitle({ issuer: "GitHub", label: "me" }), "GitHub")
      check("no subtitle without issuer", Model.displaySubtitle({ issuer: "", label: "me" }), "")
      check("subtitle is account", Model.displaySubtitle({ issuer: "GitHub", label: "me" }), "me")
      check("bad JSON is rejected", Model.parseResponse("not json").ok, false)
      check("non-object JSON is rejected", Model.parseResponse("[]").ok, false)
      check("bad error code is generic", Model.errorKey({ code: "../bad" }), "error.generic")
      check("good error code is kept", Model.errorKey({ code: "invalid_secret" }), "error.invalid_secret")
      check("account is sanitized", Model.sanitizeAccounts([
        { id: "0123456789abcdef", issuer: "A", label: "B", code: "123456", digits: 6, period: 30, algorithm: "SHA1" }
      ]).length, 1)
      check("bad account is dropped", Model.sanitizeAccounts([{ id: "x", code: "12" }]).length, 0)
      check("URI form payload", Model.formPayload("ignored", "otpauth://totp/x?secret=A").uri, "otpauth://totp/x?secret=A")
      check("manual form payload trims", Model.formPayload(" GitHub: me ", " ABC ").label, "GitHub: me")
      var badImport = Model.sanitizeImportResult({
        added: -1, duplicates: "2", failed: "x", batchIndex: 5, batchSize: 2,
        errors: [{ code: "invalid_secret" }]
      })
      check("import model clamps negative counts", badImport.added, 0)
      check("import model reads numeric strings", badImport.duplicates, 2)
      check("import model drops a bad batch", badImport.batchSize, 0)
      check("import model keeps first error code", badImport.firstError, "invalid_secret")
      var goodImport = Model.sanitizeImportResult({
        added: 2, duplicates: 1, failed: 1, batchIndex: 0, batchSize: 2,
        errors: [{ code: "invalid_line" }]
      })
      check("import model keeps batch index", goodImport.batchIndex, 0)
      check("import model keeps batch size", goodImport.batchSize, 2)
      var sampleList = [
        { id: "0123456789abcdef", issuer: "GitHub", label: "me@gh.com", code: "123456", next_code: "654321", digits: 6, period: 30, algorithm: "SHA1", pinned: true, order: 0 },
        { id: "fedcba9876543210", issuer: "ACME Widget", label: "ops@acme.com", code: "111222", digits: 6, period: 30, algorithm: "SHA1", pinned: false, order: 1 }
      ]
      check("filter matches substring", Model.filterAccounts(sampleList, "git").length, 1)
      check("filter handles zero matches", Model.filterAccounts(sampleList, "zzz").length, 0)
      check("known issuer gets glyph", Model.serviceBadge("GitHub", "").glyph !== "", true)
      check("unknown issuer gets monogram", Model.serviceBadge("ACME Widget", "").monogram, "AW")
      check("sanitize keeps next_code and pinned", Model.sanitizeAccounts(sampleList)[0].next_code, "654321")
      check("sanitize matchHints normalizes", Model.formatMatchHints(["GitHub.com", "github.com", "sso.acme.io"]), "github.com, sso.acme.io")
      check("sanitize settings defaults promptOnOtpWindow", Model.sanitizeSettings({}).promptOnOtpWindow, true)
      check("sanitize settings defaults clipboardClearSeconds", Model.sanitizeSettings({}).clipboardClearSeconds, 60)
      check("sanitize settings accepts clipboardClearSeconds 120", Model.sanitizeSettings({ clipboardClearSeconds: 120 }).clipboardClearSeconds, 120)
      check("sanitize settings rejects invalid clipboardClearSeconds", Model.sanitizeSettings({ clipboardClearSeconds: 99 }).clipboardClearSeconds, 60)
      check("contextLabel prefers hostname", Model.contextLabel({ hostname: "github.com", title: "GitHub - Google Chrome" }), "github.com")
      check("contextLabel strips browser suffix", Model.contextLabel({ title: "Two-factor · GitHub - Google Chrome" }), "Two-factor · GitHub")
      check("sanitizeMatches keeps valid ids", Model.sanitizeMatches([{ id: "0123456789abcdef", issuer: "GitHub", label: "me", score: 80 }, { id: "bad", issuer: "X" }]).length, 1)
      var tagList = [
        { id: "0123456789abcdef", type: "totp", counter: 0, issuer: "GitHub", label: "me", code: "123456", next_code: "", digits: 6, period: 30, algorithm: "SHA1", pinned: false, order: 0, matchHints: ["sso.acme.io"], tags: ["work"], noAutofill: false, notes: "", color: "" },
        { id: "fedcba9876543210", type: "hotp", counter: 3, issuer: "Legacy", label: "tok", code: "654321", next_code: "", digits: 6, period: 30, algorithm: "SHA1", pinned: false, order: 1, matchHints: [], tags: ["home"], noAutofill: false, notes: "", color: "" }
      ]
      check("filter matches matchHints", Model.filterAccounts(tagList, "sso.acme.io").length, 1)
      check("filter matches tag syntax", Model.filterAccounts(tagList, "tag:work").length, 1)
      check("needsRefresh ignores HOTP", Model.needsRefresh(100, 50, [tagList[1]]), false)
      var mergedSame = Model.mergeCodesInPlace(tagList, [
        { id: "0123456789abcdef", type: "totp", counter: 0, issuer: "GitHub", label: "me", code: "999888", next_code: "", digits: 6, period: 30, algorithm: "SHA1", pinned: false, order: 0, matchHints: ["sso.acme.io"], tags: ["work"], noAutofill: false, notes: "", color: "" },
        { id: "fedcba9876543210", type: "hotp", counter: 3, issuer: "Legacy", label: "tok", code: "654321", next_code: "", digits: 6, period: 30, algorithm: "SHA1", pinned: false, order: 1, matchHints: [], tags: ["home"], noAutofill: false, notes: "", color: "" }
      ])
      check("mergeCodesInPlace keeps array reference", mergedSame === tagList, true)
      check("mergeCodesInPlace updates code in place", tagList[0].code, "999888")
      widget.open()
      check("open sets opened", widget.opened, true)
      advance(1)
      return
    }

    if (step === 1) {
      if (widget.loading) return
      console.log("empty list")
      check("empty load has no error", widget.listErrorCode, "")
      check("empty load has no accounts", widget.accounts.length, 0)
      widget.showAddForm()
      check("add form opens", widget.page, "add")
      widget.submitAdd("GitHub: me@example.com", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
      check("add marks busy", widget.busy, true)
      advance(2)
      return
    }

    if (step === 2) {
      if (widget.busy) return
      console.log("add returns to list")
      check("add returns to list", widget.page, "list")
      check("add has no form error", widget.formErrorCode, "")
      advance(3)
      return
    }

    if (step === 3) {
      if (widget.loading || widget.accounts.length !== 1) return
      console.log("loaded account")
      var account = widget.accounts[0]
      firstAccount = account
      check("issuer split from name", account.issuer, "GitHub")
      check("account label", account.label, "me@example.com")
      check("code matches RFC vector at now=59", account.code, "287082")
      check("code is six digits", account.digits, 6)
      widget.copyAccount(account)
      advance(4)
      return
    }

    if (step === 4) {
      clipLog.reread()
      if (widget.copiedId === "" || String(clipLog.text).indexOf("argv=--sensitive stdin=287082") < 0) return
      console.log("copy")
      check("copied id marks the row", widget.copiedId, firstAccount.id)
      check("wl-copy got the sensitive code via stdin", String(clipLog.text).indexOf("argv=--sensitive stdin=287082") >= 0, true)
      widget.showAddForm()
      widget.submitAdd("Bad", "not-base32")
      advance(5)
      return
    }

    if (step === 5) {
      if (widget.busy) return
      console.log("validation error")
      check("bad key stays on the form", widget.page, "add")
      check("bad key reports invalid_secret", widget.formErrorCode, "invalid_secret")
      check("bad key did not add an account", widget.accounts.length, 1)
      var uri = "otpauth://totp/ACME%20Co:%3Cimg%20src%3D%22https%3A%2F%2Fexample.invalid%2Ftracker%22%3E"
        + "?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60"
      widget.showAddForm()
      widget.submitAdd("", uri)
      advance(6)
      return
    }

    if (step === 6) {
      if (widget.busy) return
      check("URI add returns to list", widget.page, "list")
      check("URI add has no error", widget.formErrorCode, "")
      advance(7)
      return
    }

    if (step === 7) {
      if (widget.loading || widget.accounts.length !== 2) return
      console.log("URI account and markup label")
      var markup = null
      for (var i = 0; i < widget.accounts.length; i++) {
        if (widget.accounts[i].issuer === "ACME Co") markup = widget.accounts[i]
      }
      check("URI account exists", markup !== null, true)
      if (!markup) {
        finish()
        return
      }
      check("URI markup label stays literal", markup.label, '<img src="https://example.invalid/tracker">')
      check("URI algorithm is SHA256", markup.algorithm, "SHA256")
      check("URI digits are 8", markup.digits, 8)
      check("URI period is 60", markup.period, 60)
      check("8-digit code is numeric", /^[0-9]{8}$/.test(markup.code), true)
      check("8-digit grouping", Model.groupCode(markup.code).length, 9)
      widget.removeAccount(firstAccount.id)
      check("remove marks busy", widget.busy, true)
      advance(8)
      return
    }

    if (step === 8) {
      if (widget.busy) return
      advance(9)
      return
    }

    if (step === 9) {
      if (widget.loading || widget.accounts.length !== 1) return
      console.log("remove and bulk import")
      check("removed account is gone", widget.accounts[0].issuer, "ACME Co")
      widget.showImportForm()
      check("import form opens", widget.page, "import")
      widget.submitImport("   ")
      check("empty import is rejected", widget.importErrorCode, "empty_import")
      check("empty import is not busy", widget.busy, false)
      var bulk = "otpauth://totp/Bulk%20One:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n"
        + "Bulk Two: bob@example.com | JBSWY3DPEHPK3PXP\n"
        + "Bulk Two: bob@example.com | JBSWY3DPEHPK3PXP\n"
        + "Broken | not-base32"
      widget.submitImport(bulk)
      check("bulk import marks busy", widget.busy, true)
      advance(10)
      return
    }

    if (step === 10) {
      if (widget.busy) return
      console.log("bulk import result")
      check("bulk import stays on import page", widget.page, "import")
      check("bulk import reports success", widget.importDone, true)
      check("bulk import has no fatal error", widget.importErrorCode, "")
      check("bulk import added two", widget.importAdded, 2)
      check("bulk import skipped one duplicate", widget.importDuplicates, 1)
      check("bulk import failed one line", widget.importFailed, 1)
      check("bulk import reports first error", widget.importFirstErrorCode, "invalid_secret")
      if (widget.loading || widget.accounts.length !== 3) return
      check("bulk import refreshed the list", widget.accounts.length, 3)
      widget.scanImportQr()
      check("QR scan marks busy", widget.busy, true)
      advance(11)
      return
    }

    if (step === 11) {
      if (widget.busy) return
      console.log("QR import result")
      check("QR import stays on import page", widget.page, "import")
      check("QR import reports success", widget.importDone, true)
      check("QR import has no fatal error", widget.importErrorCode, "")
      check("QR import added two", widget.importAdded, 2)
      check("QR import has no duplicates", widget.importDuplicates, 0)
      check("QR import has no failed entries", widget.importFailed, 0)
      check("QR import exposes batch index", widget.importBatchIndex, 0)
      check("QR import exposes batch size", widget.importBatchSize, 2)
      if (widget.loading || widget.accounts.length !== 5) return
      console.log("QR accounts and plain list")
      var qrGithub = null
      var qrCloudflare = null
      for (var j = 0; j < widget.accounts.length; j++) {
        if (widget.accounts[j].issuer === "GitHub") qrGithub = widget.accounts[j]
        if (widget.accounts[j].issuer === "Cloudflare") qrCloudflare = widget.accounts[j]
      }
      check("QR GitHub account exists", qrGithub !== null, true)
      check("QR Cloudflare account exists", qrCloudflare !== null, true)
      if (!qrGithub || !qrCloudflare) {
        finish()
        return
      }
      check("QR GitHub label", qrGithub.label, "alice@example.com")
      check("QR GitHub code matches RFC vector", qrGithub.code, "287082")
      check("QR Cloudflare label", qrCloudflare.label, "ops@example.com")
      check("QR Cloudflare uses SHA256", qrCloudflare.algorithm, "SHA256")
      check("QR Cloudflare uses 8 digits", qrCloudflare.digits, 8)
      check("QR Cloudflare code is 8 digits", /^[0-9]{8}$/.test(qrCloudflare.code), true)
      widget.cancelImport()
      check("import back returns to list", widget.page, "list")
      advance(12)
      return
    }

    if (step === 12) {
      console.log("pin and edit flow")
      check("list still has imported accounts", widget.accounts.length, 5)
      widget.runAction("toggle-pin", "toggle-pin", { id: widget.accounts[1].id })
      advance(120)
      return
    }

    if (step === 120) {
      if (widget.busy || (!widget.accounts[0].pinned && waited < 40)) return
      check("pinned account moves to top", widget.accounts[0].pinned, true)
      widget.close()
      check("close clears opened", widget.opened, false)
      corruptStore.running = true
      advance(13)
      return
    }

    if (step === 13) {
      if (corruptStore.running) return
      widget.open()
      advance(14)
      return
    }

    if (step === 14) {
      if (widget.loading) return
      console.log("corrupt store")
      check("corrupt store reports an error", widget.listErrorCode, "store_corrupt")
      check("corrupt store shows no stale codes", widget.accounts.length, 0)
      widget.close()
      finish()
      return
    }
  }

  AuthWidget {
    id: widget
  }

  Commons.WatchedFile {
    id: clipLog
    path: Quickshell.env("AUTH_CLIP_LOG") || ""
  }

  Process {
    id: corruptStore
    running: false
    command: ["/bin/bash", "-c",
      "cp -- \"$OMARCHY_AUTHENTICATOR_STORE\" \"$OMARCHY_AUTHENTICATOR_STORE.valid\" && printf '{broken' > \"$OMARCHY_AUTHENTICATOR_STORE\""]
  }

  Timer {
    id: driver
    interval: 100
    repeat: true
    running: true
    onTriggered: harness.tick()
  }
}
