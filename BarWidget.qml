import QtQuick
import QtQuick.Layouts
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "CertModel.js" as Model

// CertLens: Pure-Python TLS/SSL certificate expiry, SANs, and SHA-256 fingerprint monitor for Omarchy.
BarWidget {
  id: root

  property bool popupOpen: false
  property string activeTab: "endpoints" // "endpoints" | "alerts" | "inspect"
  property bool demoMode: false
  property string previewBarDisplay: ""

  readonly property string barDisplayMode: previewBarDisplay || String(setting("barDisplay", "icon") || "icon")
  readonly property int refreshIntervalMin: Math.max(5, Math.min(360, Math.round(Number(setting("refreshIntervalMin", 30)) || 30)))
  readonly property int warnDays: Math.max(3, Math.min(90, Math.round(Number(setting("warnDays", 21)) || 21)))
  readonly property int critDays: Math.max(1, Math.min(30, Math.round(Number(setting("critDays", 7)) || 7)))
  readonly property bool desktopNotifications: setting("desktopNotifications", false) === true

  property var endpointsList: []
  property var alertsList: []
  property var sshSuggestions: []
  property var summaryInfo: ({ total: 0, alertCount: 0, criticalCount: 0, changedCount: 0, expiredCount: 0, expiringCount: 0, unverifiedCount: 0, errorCount: 0, minDaysLeft: -1 })
  property var inspectResult: null
  property string lastNotifySignature: ""

  property bool loadingCheck: false
  property bool mutating: false
  property bool inspecting: false
  property string lastError: ""
  property string toastText: ""
  property bool toastIsError: false

  readonly property var demoData: demoMode ? Model.buildDemoState() : null
  readonly property var effectiveEndpoints: (demoMode && demoData) ? demoData.endpoints : endpointsList
  readonly property var effectiveAlerts: (demoMode && demoData) ? demoData.alerts : alertsList
  readonly property var effectiveSummary: (demoMode && demoData) ? demoData.summary : summaryInfo
  readonly property var effectiveInspect: (demoMode && demoData) ? demoData.inspectResult : inspectResult

  readonly property string barState: Model.computeBarState(effectiveSummary)
  readonly property bool showBarPill: barDisplayMode === "pill" && !vertical && (effectiveSummary && Number(effectiveSummary.total) > 0)

  readonly property string pluginDir: {
    var u = String(Qt.resolvedUrl("."))
    if (u.indexOf("file://") === 0) u = u.slice(7)
    return u.replace(/\/+$/, "")
  }
  readonly property string helperPath: pluginDir + "/helpers/cert_helper.py"

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  Commons.Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n").toString()
  }

  function _showToast(msg, isErr) {
    toastText = Model.truncateText(msg, 140)
    toastIsError = Boolean(isErr)
    if (toastText) toastTimer.restart()
  }

  function _persistPatch(patch) {
    var next = Model.mergeInlineSettings(root.settings, patch)
    next.id = root.moduleName
    root.settings = next
    if (root.bar && root.bar.shell && typeof root.bar.shell.updateEntryInline === "function") {
      root.bar.shell.updateEntryInline(root.moduleName, next)
    }
  }

  function setBarDisplay(mode) {
    var next = mode === "pill" ? "pill" : "icon"
    if (demoMode) {
      previewBarDisplay = next
      return
    }
    _persistPatch({ barDisplay: next })
  }

  function _applyCheckData(d) {
    root.endpointsList = d.endpoints || []
    root.alertsList = d.alerts || []
    if (d.summary) root.summaryInfo = d.summary
    root.lastError = ""
    if (root.desktopNotifications && !root.demoMode && d.summary) {
      var chg = Number(d.summary.changedCount) || 0
      var exp = Number(d.summary.expiredCount) || 0
      var crit = Number(d.summary.criticalCount) || 0
      var sig = chg > 0 ? ("chg:" + chg) : (exp > 0 ? ("exp:" + exp) : (crit > 0 ? ("crit:" + crit) : ""))
      if (sig && sig !== root.lastNotifySignature) {
        root.lastNotifySignature = sig
        var body = chg > 0
          ? strings.t("notify.changed").arg(chg)
          : strings.t("notify.expiring").arg(Math.max(exp, crit))
        Quickshell.execDetached(["notify-send", "--app-name=CertLens", "--", strings.t("plugin.name"), Model.truncateText(body, 140)])
      } else if (!sig) {
        root.lastNotifySignature = ""
      }
    }
  }

  function open(tab) {
    if (tab) activeTab = tab
    popupOpen = true
    if (!demoMode) refreshAll()
  }

  function close() {
    popupOpen = false
  }

  function refreshAll() {
    if (demoMode || checkProc.running) return
    loadingCheck = true
    checkProc.buf = ""
    checkProc.command = [
      "python3", "-B", helperPath, "check-all",
      "--warn-days", String(warnDays),
      "--crit-days", String(critDays)
    ]
    checkProc.running = true
    checkWatchdog.restart()
  }

  function _runMutation(cmdName, payloadObj, toastKind) {
    if (demoMode || mutProc.running) return
    mutating = true
    lastError = ""
    mutProc.buf = ""
    mutProc.toastKind = toastKind
    mutProc.payload = JSON.stringify(payloadObj) + "\n"
    mutProc.stdinEnabled = true
    mutProc.command = [
      "python3", "-B", helperPath, cmdName,
      "--warn-days", String(warnDays),
      "--crit-days", String(critDays)
    ]
    mutProc.running = true
    mutWatchdog.restart()
  }

  function addEndpoint(spec) {
    var s = String(spec || "").trim()
    if (!s) return
    if (demoMode) {
      _showToast(strings.t("toast.added").arg(s), false)
      return
    }
    _runMutation("add", { spec: s }, "added")
  }

  function removeEndpoint(eid) {
    if (!eid) return
    if (demoMode) {
      _showToast(strings.t("toast.removed").arg(eid), false)
      return
    }
    _runMutation("remove", { id: eid }, "removed")
  }

  function pinEndpoint(eid, sha256) {
    if (!eid || !sha256) return
    if (demoMode) {
      _showToast(strings.t("toast.pinned").arg(eid), false)
      return
    }
    _runMutation("pin", { id: eid, sha256: sha256 }, "pinned")
  }

  function inspectHost(spec) {
    var s = String(spec || "").trim()
    if (!s || demoMode || inspectProc.running) return
    inspecting = true
    lastError = ""
    inspectProc.buf = ""
    inspectProc.payload = JSON.stringify({ spec: s }) + "\n"
    inspectProc.stdinEnabled = true
    inspectProc.command = [
      "python3", "-B", helperPath, "inspect",
      "--warn-days", String(warnDays),
      "--crit-days", String(critDays)
    ]
    inspectProc.running = true
    inspectWatchdog.restart()
  }

  function suggestSshHosts() {
    if (demoMode || sshProc.running) return
    sshProc.buf = ""
    sshProc.command = ["python3", "-B", helperPath, "suggest-ssh"]
    sshProc.running = true
  }

  function copyFingerprint(fp) {
    var s = String(fp || "").trim()
    if (!s) return
    if (demoMode) {
      _showToast(strings.t("toast.copied"), false)
      return
    }
    if (wlCopyProc.running) {
      wlCopyProc.payload = ""
      wlCopyProc.stdinEnabled = false
      wlCopyProc.running = false
    }
    wlCopyProc.payload = s
    wlCopyProc.stdinEnabled = true
    wlCopyProc.command = ["wl-copy"]
    wlCopyProc.running = true
  }

  Component.onCompleted: {
    if (!demoMode) refreshAll()
  }

  Component.onDestruction: {
    checkWatchdog.stop()
    mutWatchdog.stop()
    inspectWatchdog.stop()
    if (checkProc.running) checkProc.running = false
    if (mutProc.running) { mutProc.payload = ""; mutProc.stdinEnabled = false; mutProc.running = false }
    if (inspectProc.running) { inspectProc.payload = ""; inspectProc.stdinEnabled = false; inspectProc.running = false }
    if (sshProc.running) sshProc.running = false
    if (wlCopyProc.running) { wlCopyProc.payload = ""; wlCopyProc.stdinEnabled = false; wlCopyProc.running = false }
  }

  Timer {
    id: pollTimer
    interval: root.refreshIntervalMin * 60 * 1000
    repeat: true
    running: !root.demoMode
    onTriggered: root.refreshAll()
  }

  Timer {
    id: checkWatchdog
    interval: 15000
    onTriggered: {
      if (checkProc.running) {
        checkProc.running = false
        checkProc.buf = ""
        root.loadingCheck = false
        root.lastError = strings.t("error.requestFailed")
      }
    }
  }

  Timer {
    id: mutWatchdog
    interval: 15000
    onTriggered: {
      if (mutProc.running) {
        mutProc.payload = ""
        mutProc.stdinEnabled = false
        mutProc.running = false
        mutProc.buf = ""
        root.mutating = false
        root.lastError = strings.t("error.requestFailed")
      }
    }
  }

  Timer {
    id: inspectWatchdog
    interval: 12000
    onTriggered: {
      if (inspectProc.running) {
        inspectProc.payload = ""
        inspectProc.stdinEnabled = false
        inspectProc.running = false
        inspectProc.buf = ""
        root.inspecting = false
        root.lastError = strings.t("error.requestFailed")
      }
    }
  }

  Timer {
    id: toastTimer
    interval: 3000
    onTriggered: {
      root.toastText = ""
      root.toastIsError = false
    }
  }

  Process {
    id: checkProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { checkProc.buf += line } }
    onExited: function() {
      checkWatchdog.stop()
      root.loadingCheck = false
      if (!checkProc.buf) return
      try {
        var d = JSON.parse(checkProc.buf)
        if (d && d.ok) root._applyCheckData(d)
        else if (d) root.lastError = String(d.error || strings.t("error.requestFailed"))
      } catch (e) {}
    }
  }

  Process {
    id: mutProc
    property string buf: ""
    property string payload: ""
    property string toastKind: ""
    stdout: SplitParser { onRead: function(line) { mutProc.buf += line } }
    onStarted: {
      if (stdinEnabled && payload) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: function() {
      mutWatchdog.stop()
      root.mutating = false
      if (!mutProc.buf) return
      try {
        var d = JSON.parse(mutProc.buf)
        if (d && d.ok) {
          root._applyCheckData(d)
          if (mutProc.toastKind === "added" && d.addedId) root._showToast(strings.t("toast.added").arg(d.addedId), false)
          else if (mutProc.toastKind === "removed" && d.removedId) root._showToast(strings.t("toast.removed").arg(d.removedId), false)
          else if (mutProc.toastKind === "pinned" && d.pinnedId) root._showToast(strings.t("toast.pinned").arg(d.pinnedId), false)
        } else if (d) {
          root.lastError = String(d.error || strings.t("error.requestFailed"))
        }
      } catch (e) {}
    }
  }

  Process {
    id: inspectProc
    property string buf: ""
    property string payload: ""
    stdout: SplitParser { onRead: function(line) { inspectProc.buf += line } }
    onStarted: {
      if (stdinEnabled && payload) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: function() {
      inspectWatchdog.stop()
      root.inspecting = false
      if (!inspectProc.buf) return
      try {
        var d = JSON.parse(inspectProc.buf)
        if (d && d.ok && d.result) {
          root.inspectResult = d.result
          root.lastError = ""
        } else if (d) {
          root.lastError = String(d.error || strings.t("error.requestFailed"))
        }
      } catch (e) {}
    }
  }

  Process {
    id: sshProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { sshProc.buf += line } }
    onExited: function() {
      if (!sshProc.buf) return
      try {
        var d = JSON.parse(sshProc.buf)
        if (d && d.ok) root.sshSuggestions = d.hosts || []
      } catch (e) {}
    }
  }

  Process {
    id: wlCopyProc
    property string payload: ""
    onStarted: {
      if (stdinEnabled && payload) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: function(code) {
      if (code === 0) root._showToast(strings.t("toast.copied"), false)
    }
  }

  // ==================== COMPACT / PILL BAR INDICATOR ====================
  WidgetButton {
    id: button
    bar: root.bar
    text: ""
    labelVisible: false
    hasVisualContent: true
    fixedWidth: root.vertical ? -1 : Math.ceil(barContent.implicitWidth + (root.showBarPill ? Style.spaceReal(12) : Style.spaceReal(9)))
    fixedHeight: root.vertical ? Math.ceil(barContent.implicitHeight + Style.spaceReal(7)) : -1
    tooltipText: Model.buildBarTooltip(root.effectiveSummary, {
      title: strings.t("plugin.name"),
      empty: strings.t("tooltip.empty"),
      ok: strings.t("tooltip.ok"),
      attention: strings.t("tooltip.attention"),
      hint: strings.t("tooltip.hint")
    })

    onPressed: function(mouseButton) {
      if (mouseButton === Qt.MiddleButton) {
        root.refreshAll()
      } else if (mouseButton === Qt.RightButton) {
        if (root.popupOpen && root.activeTab === "inspect") root.close()
        else root.open("inspect")
      } else {
        if (root.popupOpen) root.close()
        else root.open("endpoints")
      }
    }

    Item {
      id: barContent
      anchors.centerIn: parent
      implicitWidth: root.showBarPill ? certPill.implicitWidth : barIcon.width
      implicitHeight: root.showBarPill ? certPill.implicitHeight : barIcon.height

      readonly property color stateCol: {
        if (root.barState === "critical") return Commons.Color.urgent
        if (root.barState === "warning") return Commons.Color.warning
        if (root.barState === "ok") return Commons.Color.accent
        return root.bar ? root.bar.barForeground : Commons.Color.foreground
      }

      CertLensIcon {
        id: barIcon
        visible: !root.showBarPill
        anchors.centerIn: parent
        width: Math.max(15, Math.round(Style.font.body + 2))
        height: width
        iconColor: barContent.stateCol
      }

      Rectangle {
        id: certPill
        visible: root.showBarPill
        anchors.centerIn: parent
        radius: Math.min(Style.cornerRadius > 0 ? Style.cornerRadius : Style.space(4), Style.space(6))
        color: Qt.rgba(barContent.stateCol.r, barContent.stateCol.g, barContent.stateCol.b, 0.16)
        border.width: Style.spacing.hairline
        border.color: Qt.rgba(barContent.stateCol.r, barContent.stateCol.g, barContent.stateCol.b, 0.55)
        implicitWidth: pillRow.implicitWidth + Style.space(10)
        implicitHeight: Style.space(20)

        Row {
          id: pillRow
          anchors.centerIn: parent
          spacing: Style.space(4)

          CertLensIcon {
            width: Math.max(13, Math.round(Style.font.bodySmall + 2))
            height: width
            iconColor: barContent.stateCol
            anchors.verticalCenter: parent.verticalCenter
          }

          PlainText {
            text: {
              var s = root.effectiveSummary || {}
              var al = Number(s.alertCount) || 0
              if (al === 1) return strings.t("bar.alerts").arg(1)
              if (al > 1) return strings.t("bar.alertsPlural").arg(al)
              var md = Number(s.minDaysLeft)
              return md >= 0 ? strings.t("bar.minDays").arg(md) : strings.t("bar.empty")
            }
            color: root.bar ? root.bar.barForeground : Commons.Color.foreground
            font.family: root.bar ? root.bar.fontFamily : Style.font.family
            font.pixelSize: Math.max(10, Math.round(Style.font.bodySmall))
            font.bold: true
            anchors.verticalCenter: parent.verticalCenter
          }
        }
      }
    }
  }

  // ==================== 3-TAB KEYBOARD DASHBOARD PANEL ====================
  KeyboardPanel {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    focusTarget: panel.defaultFocusTarget
    contentWidth: popup.fittedContentWidth(Style.space(556))
    contentHeight: popup.fittedContentHeight(panel.implicitHeight)

    CertPanelContent {
      id: panel
      width: parent.width
      open: root.popupOpen
      strings: strings
      activeTab: root.activeTab
      barDisplayMode: root.barDisplayMode
      endpointsList: root.effectiveEndpoints
      alertsList: root.effectiveAlerts
      sshSuggestions: root.sshSuggestions
      summaryInfo: root.effectiveSummary
      inspectResult: root.effectiveInspect
      loadingCheck: root.loadingCheck
      mutating: root.mutating
      inspecting: root.inspecting
      lastError: root.lastError
      toastText: root.toastText
      toastIsError: root.toastIsError

      onTabSelected: function(tab) { root.activeTab = tab }
      onBarDisplayChanged: function(mode) { root.setBarDisplay(mode) }
      onCloseRequested: root.close()
      onRefreshRequested: root.refreshAll()
      onAddRequested: function(spec) { root.addEndpoint(spec) }
      onRemoveRequested: function(eid) { root.removeEndpoint(eid) }
      onPinRequested: function(eid, sha) { root.pinEndpoint(eid, sha) }
      onInspectRequested: function(spec) { root.inspectHost(spec) }
      onSuggestSshRequested: root.suggestSshHosts()
      onCopyFpRequested: function(fp) { root.copyFingerprint(fp) }
    }
  }
}
