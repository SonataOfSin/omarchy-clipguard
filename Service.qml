import QtQuick
import Quickshell
import Quickshell.Io
import "Model.js" as Model

Item {
  id: root

  property var shell: null
  property var settings: ({})
  property var manifest: ({})
  property string omarchyPath: Quickshell.env("OMARCHY_PATH") || ""

  readonly property string watcherPath: String(Qt.resolvedUrl("bin/clipguard-watch")).replace(/^file:\/\//, "")
  readonly property string stateDir: (Quickshell.env("XDG_STATE_HOME") || (Quickshell.env("HOME") + "/.local/state")) + "/omarchy"
  readonly property string configPath: stateDir + "/clipguard.json"

  property string watcherState: "starting"
  property string watcherMessage: "Starting ClipGuard watcher\u2026"
  property bool armed: false
  property string activeRuleId: ""
  property string activeLabel: ""
  property string activeMaskedPreview: ""
  property string activeHash: ""
  property double activeDetectedAt: 0
  property int remainingSeconds: 0
  property int activeTotalSeconds: Model.DEFAULT_TIMEOUT_SECONDS

  // Persisted non-secret settings (stored in ~/.local/state/omarchy/clipguard.json)
  property int timeoutSeconds: Model.DEFAULT_TIMEOUT_SECONDS
  property bool dangerZoneAlerts: true
  property var dangerZoneClasses: Model.DEFAULT_DANGER_CLASSES
  property var ignoredRules: []

  // Ephemeral session-only state (never written to clipguard.json)
  property var sessionIgnoredHashes: ({})
  property var scratchSlots: []
  property string statusBanner: ""

  property var _dangerAlertCooldowns: ({})
  property bool _configLoaded: false
  property bool _pendingSave: false
  property bool _shuttingDown: false
  property int _restartAttempts: 0

  function sanitizeBannerText(text) {
    return String(text === undefined || text === null ? "" : text)
      .replace(/[\x00-\x1f\x7f]/g, " ")
      .trim()
      .slice(0, 120)
  }

  function showBanner(text) {
    root.statusBanner = root.sanitizeBannerText(text)
    if (root.statusBanner !== "") bannerTimer.restart()
  }

  function disarmLocal() {
    countdownTimer.stop()
    root.armed = false
    root.activeRuleId = ""
    root.activeLabel = ""
    root.activeMaskedPreview = ""
    root.activeHash = ""
    root.activeDetectedAt = 0
    root.remainingSeconds = 0
  }

  function sendDaemonCommand(obj) {
    if (!daemonProcess.running) return false
    daemonProcess.write(JSON.stringify(obj) + "\n")
    return true
  }

  function startDaemonIfNeeded() {
    if (root._shuttingDown || daemonProcess.running) return
    daemonProcess.running = true
  }

  function applyConfig(raw) {
    var cfg = Model.parseConfig(raw)
    root.timeoutSeconds = cfg.timeoutSeconds
    root.dangerZoneAlerts = cfg.dangerZoneAlerts
    root.dangerZoneClasses = cfg.dangerZoneClasses
    root.ignoredRules = cfg.ignoredRules
    root._configLoaded = true
    startupFallbackTimer.stop()
    root.startDaemonIfNeeded()
  }

  function saveConfig() {
    if (saveConfigProcess.running) {
      root._pendingSave = true
      return
    }
    var payload = Model.serializeConfig({
      version: 1,
      timeoutSeconds: root.timeoutSeconds,
      dangerZoneAlerts: root.dangerZoneAlerts,
      dangerZoneClasses: root.dangerZoneClasses,
      ignoredRules: root.ignoredRules
    })
    saveConfigProcess.payload = payload
    saveConfigProcess.stdinEnabled = true
    saveConfigProcess.command = [
      "sh", "-c",
      "umask 077 && mkdir -p \"$1\" && tmp=\"$2.tmp.$$\" && cat > \"$tmp\" && mv -f \"$tmp\" \"$2\"",
      "clipguard-save-config",
      root.stateDir,
      root.configPath
    ]
    saveConfigProcess.running = true
  }

  function wipeNow() {
    var targetHash = root.activeHash
    root.disarmLocal()
    sensitiveBackstopTimer.stop()
    root.sendDaemonCommand({
      cmd: "wipe",
      hash: targetHash,
      clearActive: true
    })
  }

  function addThirtySeconds() {
    if (!root.armed) return
    var next = Math.min(Model.MAX_TIMEOUT_SECONDS * 2, root.remainingSeconds + 30)
    root.remainingSeconds = next
    root.activeTotalSeconds = Math.max(root.activeTotalSeconds, next)
    root.showBanner("Extended countdown (+30s)")
  }

  function keepOnce() {
    if (!root.armed || !root.activeHash) return
    var nextIgnored = {}
    for (var k in root.sessionIgnoredHashes) nextIgnored[k] = root.sessionIgnoredHashes[k]
    nextIgnored[root.activeHash] = true
    root.sessionIgnoredHashes = nextIgnored
    root.disarmLocal()
    root.showBanner("Kept secret for current session")
  }

  function ignoreActiveRule() {
    if (!root.armed || !root.activeRuleId) return
    var ruleId = root.activeRuleId
    if (root.ignoredRules.indexOf(ruleId) === -1) {
      var next = root.ignoredRules.slice()
      next.push(ruleId)
      root.ignoredRules = next
      root.saveConfig()
    }
    root.disarmLocal()
    root.showBanner("Ignored rule: " + Model.ruleLabel(ruleId))
  }

  function unignoreRule(ruleId) {
    var target = String(ruleId || "")
    if (!target) return
    var next = []
    for (var i = 0; i < root.ignoredRules.length; i++) {
      if (root.ignoredRules[i] !== target) next.push(root.ignoredRules[i])
    }
    root.ignoredRules = next
    root.saveConfig()
    root.showBanner("Re-enabled rule: " + Model.ruleLabel(target))
  }

  function pinCurrentToScratch() {
    if (!root.armed || !root.activeHash) return
    root.sendDaemonCommand({ cmd: "pin", hash: root.activeHash })
  }

  function copyScratchOnce(hash) {
    var target = String(hash || "")
    if (!target) return
    root.sendDaemonCommand({ cmd: "copy_slot", hash: target })
  }

  function unpinScratch(hash) {
    var target = String(hash || "")
    if (!target) return
    root.sendDaemonCommand({ cmd: "unpin", hash: target })
  }

  function clearScratchSlots() {
    root.sendDaemonCommand({ cmd: "clear_slots" })
  }

  function setTimeoutSeconds(value) {
    var clamped = Model.clampTimeout(value)
    if (clamped === root.timeoutSeconds) return
    root.timeoutSeconds = clamped
    root.saveConfig()
    root.showBanner("Auto-scrub timeout: " + clamped + "s")
  }

  function adjustTimeout(delta) {
    root.setTimeoutSeconds(root.timeoutSeconds + (parseInt(delta, 10) || 0))
  }

  function cycleTimeoutPreset() {
    root.setTimeoutSeconds(Model.nextTimeoutPreset(root.timeoutSeconds))
  }

  function toggleDangerZoneAlerts() {
    root.dangerZoneAlerts = !root.dangerZoneAlerts
    root.saveConfig()
    root.showBanner("Danger-zone alerts: " + (root.dangerZoneAlerts ? "On" : "Off"))
  }

  function retryWatcher() {
    if (!daemonProcess.running) {
      root._restartAttempts = 0
      root.watcherState = "starting"
      root.watcherMessage = "Starting ClipGuard watcher\u2026"
      root.startDaemonIfNeeded()
      return
    }
    root.sendDaemonCommand({ cmd: "retry_watch" })
  }

  function emitDangerZoneNotice(windowClass) {
    var nowMs = Date.now()
    var key = root.activeHash + ":" + String(windowClass || "").toLowerCase()
    var lastMs = Number(root._dangerAlertCooldowns[key] || 0)
    if (nowMs - lastMs < 10000) return

    var nextCooldowns = {}
    for (var k in root._dangerAlertCooldowns) nextCooldowns[k] = root._dangerAlertCooldowns[k]
    nextCooldowns[key] = nowMs
    root._dangerAlertCooldowns = nextCooldowns

    var title = "ClipGuard: Secret Armed (" + Model.formatCountdown(root.remainingSeconds) + ")"
    var body = root.activeMaskedPreview + " (" + root.activeLabel + ") is still on clipboard while focusing " + windowClass
    Quickshell.execDetached([
      "sh", "-c",
      "if command -v omarchy-notification-send >/dev/null 2>&1; then exec omarchy-notification-send --app-name ClipGuard -u normal -t 4500 --transient \"$1\" \"$2\"; elif command -v notify-send >/dev/null 2>&1; then exec notify-send -a ClipGuard -u normal -t 4500 -h int:transient:1 \"$1\" \"$2\"; fi",
      "clipguard-notify",
      title,
      body
    ])
  }

  function handleDaemonLine(rawLine) {
    var line = String(rawLine || "").trim()
    if (!line) return

    var ev = null
    try {
      ev = JSON.parse(line)
    } catch (e) {
      return
    }
    if (!ev || typeof ev !== "object") return

    var kind = String(ev.event || "")

    if (kind === "status") {
      root.watcherState = String(ev.state || "error")
      root.watcherMessage = root.sanitizeBannerText(ev.message || "")
      if (root.watcherState === "watching") root._restartAttempts = 0
      return
    }

    if (kind === "secret_detected") {
      sensitiveBackstopTimer.stop()
      var ruleId = String(ev.ruleId || "contextual_secret")
      var hash = String(ev.hash || "")
      if (!hash) return

      if (root.ignoredRules.indexOf(ruleId) !== -1 || root.sessionIgnoredHashes[hash] === true) {
        if (root.armed && root.activeHash && root.activeHash !== hash) {
          root.sendDaemonCommand({ cmd: "wipe", hash: root.activeHash, clearActive: false })
          root.disarmLocal()
        }
        return
      }

      if (root.armed && root.activeHash && root.activeHash !== hash) {
        root.sendDaemonCommand({ cmd: "wipe", hash: root.activeHash, clearActive: false })
      }

      root.activeRuleId = ruleId
      root.activeLabel = Model.ruleLabel(ruleId, ev.label)
      root.activeMaskedPreview = Model.sanitizeMaskedPreview(ev.maskedPreview)
      root.activeHash = hash
      root.activeDetectedAt = Number(ev.detectedAt) || Math.floor(Date.now() / 1000)
      root.activeTotalSeconds = root.timeoutSeconds
      root.remainingSeconds = root.timeoutSeconds
      root.armed = true
      countdownTimer.restart()
      return
    }

    if (kind === "clipboard_clean" || kind === "clipboard_cleared" || kind === "clipboard_sensitive") {
      sensitiveBackstopTimer.stop()
      if (root.armed && root.activeHash) {
        root.sendDaemonCommand({ cmd: "wipe", hash: root.activeHash, clearActive: false })
        root.disarmLocal()
      }
      return
    }

    if (kind === "wiped") {
      var purgedCount = parseInt(ev.purgedCount, 10) || 0
      if (purgedCount > 0) {
        root.showBanner("Scrubbed clipboard & " + purgedCount + " history " + (purgedCount === 1 ? "entry" : "entries"))
      } else if (ev.clearActive !== false) {
        root.showBanner("Scrubbed active clipboard")
      }
      return
    }

    if (kind === "scratch_updated") {
      var rawSlots = Array.isArray(ev.slots) ? ev.slots : []
      var sanitized = []
      for (var i = 0; i < rawSlots.length && i < Model.MAX_SCRATCH_SLOTS; i++) {
        var slot = rawSlots[i]
        if (!slot || typeof slot !== "object") continue
        var slotHash = String(slot.hash || "")
        if (!slotHash) continue
        sanitized.push({
          hash: slotHash,
          ruleId: String(slot.ruleId || ""),
          label: Model.ruleLabel(slot.ruleId, slot.label),
          maskedPreview: Model.sanitizeMaskedPreview(slot.maskedPreview),
          pinnedAt: Number(slot.pinnedAt) || 0
        })
      }
      root.scratchSlots = sanitized
      root.showBanner(
        sanitized.length > 0
          ? "Ephemeral vault (" + sanitized.length + "/" + Model.MAX_SCRATCH_SLOTS + ")"
          : "Ephemeral vault cleared"
      )
      return
    }

    if (kind === "pin_failed") {
      root.showBanner(ev.reason || "Vault operation failed")
      return
    }

    if (kind === "slot_copied") {
      if (ev.pasteOnce === true) {
        root.showBanner("Copied once (sensitive \u00B7 auto-clears on paste)")
      } else {
        root.showBanner("Copied sensitive (auto-clears in " + root.timeoutSeconds + "s)")
        sensitiveBackstopTimer.interval = root.timeoutSeconds * 1000
        sensitiveBackstopTimer.restart()
      }
      return
    }

    if (kind === "active_window") {
      var winClass = String(ev.windowClass || "").trim()
      if (winClass && root.armed && root.dangerZoneAlerts
          && Model.isDangerZoneWindow(winClass, root.dangerZoneClasses)) {
        root.emitDangerZoneNotice(winClass)
      }
    }
  }

  FileView {
    id: configFile
    path: root.configPath
    printErrors: false
    onLoaded: root.applyConfig(text())
    onLoadFailed: root.applyConfig("")
  }

  Timer {
    id: startupFallbackTimer
    interval: 500
    running: true
    repeat: false
    onTriggered: {
      if (!root._configLoaded) root.applyConfig("")
    }
  }

  Timer {
    id: countdownTimer
    interval: 1000
    repeat: true
    running: false
    onTriggered: {
      if (!root.armed) {
        countdownTimer.stop()
        return
      }
      if (root.remainingSeconds <= 1) {
        root.wipeNow()
      } else {
        root.remainingSeconds -= 1
      }
    }
  }

  Timer {
    id: sensitiveBackstopTimer
    interval: 30000
    repeat: false
    running: false
    onTriggered: {
      root.sendDaemonCommand({ cmd: "wipe", hash: "", clearActive: true })
    }
  }

  Timer {
    id: bannerTimer
    interval: 3500
    repeat: false
    running: false
    onTriggered: root.statusBanner = ""
  }

  Timer {
    id: daemonRestartTimer
    interval: 1500
    repeat: false
    running: false
    onTriggered: root.startDaemonIfNeeded()
  }

  Process {
    id: daemonProcess
    running: false
    stdinEnabled: true
    command: ["python3", root.watcherPath, "--daemon"]
    stdout: SplitParser {
      onRead: function(data) { root.handleDaemonLine(data) }
    }
    stderr: SplitParser {
      onRead: function(data) {
        var msg = root.sanitizeBannerText(data)
        if (msg) root.watcherMessage = msg
      }
    }
    onExited: function(exitCode) {
      if (root._shuttingDown) return
      root._restartAttempts += 1
      if (root._restartAttempts <= 5) {
        root.watcherState = "error"
        root.watcherMessage = "Watcher exited (" + exitCode + "), restarting\u2026"
        daemonRestartTimer.restart()
      } else {
        root.watcherState = "error"
        root.watcherMessage = "Watcher stopped (exit " + exitCode + "). Click Retry to restart."
      }
    }
  }

  Process {
    id: saveConfigProcess
    property string payload: ""
    running: false
    stdinEnabled: false
    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: {
      if (root._pendingSave) {
        root._pendingSave = false
        root.saveConfig()
      }
    }
  }

  Component.onDestruction: {
    root._shuttingDown = true
    countdownTimer.stop()
    sensitiveBackstopTimer.stop()
    daemonRestartTimer.stop()
    if (daemonProcess.running) {
      root.sendDaemonCommand({ cmd: "quit" })
      daemonProcess.running = false
    }
  }
}
