import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "CertModel.js" as Model

// 3-tab TLS/SSL Certificate Expiry, SANs & SHA-256 Fingerprint Monitor hosted inside KeyboardPanel:
//   1. Endpoints — monitored host[:port] list with expiry countdown, issuer, TLS version, pin & remove
//   2. Alerts    — expiring, expired, unreachable, and unexpected fingerprint-change alerts
//   3. Inspect   — on-demand 1-shot TLS certificate inspector for any host[:port]
Item {
  id: popup

  required property var strings
  property bool open: false
  property string activeTab: "endpoints"
  property string barDisplayMode: "icon"

  property var endpointsList: []
  property var alertsList: []
  property var sshSuggestions: []
  property var summaryInfo: ({ total: 0, alertCount: 0, criticalCount: 0, changedCount: 0, expiredCount: 0, expiringCount: 0, unverifiedCount: 0, errorCount: 0, minDaysLeft: -1 })
  property var inspectResult: null
  property string expandedEndpointId: ""

  property bool loadingCheck: false
  property bool mutating: false
  property bool inspecting: false
  property string lastError: ""
  property string toastText: ""
  property bool toastIsError: false

  signal tabSelected(string tab)
  signal barDisplayChanged(string mode)
  signal closeRequested()
  signal refreshRequested()
  signal addRequested(string spec)
  signal removeRequested(string eid)
  signal pinRequested(string eid, string sha256)
  signal inspectRequested(string spec)
  signal suggestSshRequested()
  signal copyFpRequested(string fp)

  implicitWidth: Style.space(556)
  implicitHeight: mainCol.implicitHeight
  readonly property alias defaultFocusTarget: keySink

  readonly property color fg: Commons.Color.popups.text
  readonly property color muted: Commons.Color.muted
  readonly property color accent: Commons.Color.accent
  readonly property color warnCol: Commons.Color.warning
  readonly property color critCol: Commons.Color.urgent
  readonly property color okCol: "#34d399"
  readonly property color cardBg: Qt.rgba(fg.r, fg.g, fg.b, 0.04)
  readonly property color cardBorder: Qt.rgba(fg.r, fg.g, fg.b, 0.11)
  readonly property color inputBg: Qt.rgba(fg.r, fg.g, fg.b, 0.06)

  function _cardRadius() {
    var cr = Style.cornerRadius
    if (cr <= 0) return Style.space(4)
    return Math.min(cr, Style.space(8))
  }

  function _statusColor(st) {
    if (st === "changed" || st === "expired" || st === "error") return critCol
    if (st === "expiring" || st === "selfSigned") return warnCol
    return okCol
  }

  function _statusLabel(st) {
    if (st === "changed") return strings.t("status.changed")
    if (st === "expired") return strings.t("status.expired")
    if (st === "expiring") return strings.t("status.expiring")
    if (st === "selfSigned") return strings.t("status.selfSigned")
    if (st === "error") return strings.t("status.error")
    return strings.t("status.valid")
  }

  Item {
    id: keySink
    focus: popup.open && !addInput.activeFocus && !inspectInput.activeFocus
    Keys.onPressed: function(event) {
      if (event.key === Qt.Key_Escape) {
        popup.closeRequested(); event.accepted = true
      } else if (event.key === Qt.Key_1) {
        popup.tabSelected("endpoints"); event.accepted = true
      } else if (event.key === Qt.Key_2) {
        popup.tabSelected("alerts"); event.accepted = true
      } else if (event.key === Qt.Key_3) {
        popup.tabSelected("inspect"); event.accepted = true
      } else if (event.key === Qt.Key_R && !(event.modifiers & Qt.ControlModifier)) {
        popup.refreshRequested(); event.accepted = true
      }
    }
  }

  Column {
    id: mainCol
    width: parent.width
    spacing: Style.space(8)

    // ==================== HEADER ====================
    RowLayout {
      width: parent.width
      spacing: Style.space(6)

      CertLensIcon {
        Layout.preferredWidth: Style.space(18)
        Layout.preferredHeight: Style.space(18)
        iconColor: {
          var st = Model.computeBarState(popup.summaryInfo)
          if (st === "critical") return popup.critCol
          if (st === "warning") return popup.warnCol
          if (st === "ok") return popup.accent
          return popup.fg
        }
        Layout.alignment: Qt.AlignVCenter
      }

      Column {
        Layout.fillWidth: true
        Layout.minimumWidth: Style.space(100)
        spacing: 1
        PlainText {
          width: parent.width
          elide: Text.ElideRight
          text: strings.t("plugin.name")
          color: popup.fg
          font.family: Style.font.family
          font.pixelSize: Style.font.body
          font.bold: true
        }
        PlainText {
          width: parent.width
          elide: Text.ElideRight
          text: {
            var s = popup.summaryInfo || {}
            var tot = Number(s.total) || 0
            if (tot === 0) return strings.t("header.empty")
            if (Number(s.alertCount) > 0) return strings.t("header.alerts").arg(Number(s.alertCount)).arg(tot)
            return strings.t("header.ok").arg(tot).arg(Math.max(0, Number(s.minDaysLeft) || 0))
          }
          color: popup.muted
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
        }
      }

      // 3-tab strip
      Rectangle {
        radius: popup._cardRadius()
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder
        implicitWidth: tabRow.implicitWidth + Style.space(4)
        implicitHeight: Style.space(26)

        Row {
          id: tabRow
          anchors.centerIn: parent
          spacing: Style.space(2)

          Repeater {
            model: [
              { id: "endpoints", glyph: "󰒃", label: strings.t("tab.endpoints") },
              { id: "alerts", glyph: "󰀨", label: strings.t("tab.alerts") },
              { id: "inspect", glyph: "󰍉", label: strings.t("tab.inspect") }
            ]
            delegate: Rectangle {
              required property var modelData
              readonly property bool active: popup.activeTab === modelData.id
              radius: Math.max(2, popup._cardRadius() - 2)
              color: active ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.22) : "transparent"
              implicitWidth: tabLblRow.implicitWidth + Style.space(9)
              implicitHeight: Style.space(22)

              Row {
                id: tabLblRow
                anchors.centerIn: parent
                spacing: Style.space(4)
                PlainText { text: modelData.glyph; color: active ? popup.accent : popup.muted; font.family: Style.font.family; font.pixelSize: Style.font.caption; anchors.verticalCenter: parent.verticalCenter }
                PlainText { text: modelData.label; color: active ? popup.fg : popup.muted; font.family: Style.font.family; font.pixelSize: Style.font.caption; font.bold: active; anchors.verticalCenter: parent.verticalCenter }
              }

              MouseArea {
                anchors.fill: parent
                cursorShape: Qt.PointingHandCursor
                onClicked: popup.tabSelected(modelData.id)
              }
            }
          }
        }
      }

      // Inline Icon / Pill toggle
      Rectangle {
        radius: Math.max(2, popup._cardRadius() - 2)
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder
        implicitWidth: bdTxt.implicitWidth + Style.space(9)
        implicitHeight: Style.space(24)
        PlainText {
          id: bdTxt
          anchors.centerIn: parent
          text: popup.barDisplayMode === "pill" ? strings.t("action.barPill") : strings.t("action.barIcon")
          color: popup.muted
          font.family: Style.font.family
          font.pixelSize: Math.max(9, Style.font.caption - 1)
          font.bold: true
        }
        MouseArea {
          anchors.fill: parent
          cursorShape: Qt.PointingHandCursor
          onClicked: popup.barDisplayChanged(popup.barDisplayMode === "pill" ? "icon" : "pill")
        }
      }

      Button {
        text: ""
        iconText: "󰑐"
        iconSize: Style.font.bodySmall
        bordered: true
        horizontalPadding: Style.space(6)
        verticalPadding: Style.space(3)
        tooltipText: Model.neutralizeMarkup(strings.t("action.refresh"))
        foreground: popup.loadingCheck ? popup.accent : popup.muted
        accent: popup.accent
        onClicked: popup.refreshRequested()
      }
    }

    // ==================== TOAST / ERROR BANNER ====================
    Rectangle {
      visible: Boolean(popup.toastText || popup.lastError)
      width: parent.width
      implicitHeight: bannerTxt.implicitHeight + Style.space(10)
      radius: popup._cardRadius()
      color: (popup.toastIsError || (!popup.toastText && popup.lastError))
        ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.14)
        : Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.14)
      border.width: Style.spacing.hairline
      border.color: (popup.toastIsError || (!popup.toastText && popup.lastError))
        ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.45)
        : Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.45)

      PlainText {
        id: bannerTxt
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        anchors.margins: Style.space(8)
        wrapMode: Text.WordWrap
        text: popup.toastText || popup.lastError
        color: popup.fg
        font.family: Style.font.family
        font.pixelSize: Style.font.caption
      }
    }

    // ==================== TAB 1: ENDPOINTS ====================
    Column {
      visible: popup.activeTab === "endpoints"
      width: parent.width
      spacing: Style.space(6)

      RowLayout {
        width: parent.width
        spacing: Style.space(6)
        Rectangle {
          Layout.fillWidth: true
          implicitHeight: Style.space(26)
          radius: Math.max(2, popup._cardRadius() - 2)
          color: popup.inputBg
          border.width: Style.spacing.hairline
          border.color: addInput.activeFocus ? popup.accent : popup.cardBorder
          TextInput {
            id: addInput
            anchors.fill: parent
            anchors.leftMargin: Style.space(8)
            anchors.rightMargin: Style.space(8)
            verticalAlignment: TextInput.AlignVCenter
            color: popup.fg
            selectionColor: popup.accent
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            clip: true
            Keys.onReturnPressed: {
              if (text.trim()) {
                popup.addRequested(text.trim())
                text = ""
              }
            }
            PlainText {
              visible: !addInput.text
              anchors.verticalCenter: parent.verticalCenter
              text: strings.t("endpoints.placeholder")
              color: popup.muted
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
            }
          }
        }
        Button {
          text: strings.t("action.sshHosts")
          fontSize: Math.max(9, Style.font.caption - 1)
          bordered: true
          horizontalPadding: Style.space(7)
          verticalPadding: Style.space(3)
          foreground: popup.muted
          accent: popup.accent
          onClicked: popup.suggestSshRequested()
        }
        Button {
          text: "+ " + strings.t("action.add")
          fontSize: Math.max(9, Style.font.caption - 1)
          bordered: true
          horizontalPadding: Style.space(9)
          verticalPadding: Style.space(3)
          foreground: popup.accent
          accent: popup.accent
          enabled: !popup.mutating && Boolean(addInput.text.trim())
          onClicked: {
            popup.addRequested(addInput.text.trim())
            addInput.text = ""
          }
        }
      }

      // On-demand ~/.ssh/config host suggestion chips (never auto-probed)
      Flow {
        visible: Model.toArray(popup.sshSuggestions).length > 0
        width: parent.width
        spacing: Style.space(4)
        Repeater {
          model: Model.toArray(popup.sshSuggestions).slice(0, 8)
          delegate: Rectangle {
            required property var modelData
            implicitWidth: shTxt.implicitWidth + Style.space(10)
            implicitHeight: Style.space(20)
            radius: Style.space(3)
            color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.14)
            border.width: Style.spacing.hairline
            border.color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.42)
            PlainText { id: shTxt; anchors.centerIn: parent; text: "+ " + String(modelData); color: popup.accent; font.family: Style.font.family; font.pixelSize: Math.max(8, Style.font.caption - 2); font.bold: true }
            MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: addInput.text = String(modelData) }
          }
        }
      }

      Rectangle {
        visible: Model.toArray(popup.endpointsList).length === 0
        width: parent.width
        implicitHeight: Style.space(66)
        radius: popup._cardRadius()
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder
        PlainText {
          anchors.centerIn: parent
          width: parent.width - Style.space(24)
          horizontalAlignment: Text.AlignHCenter
          wrapMode: Text.WordWrap
          text: strings.t("endpoints.empty")
          color: popup.muted
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
        }
      }

      Flickable {
        visible: Model.toArray(popup.endpointsList).length > 0
        width: parent.width
        height: Math.min(Style.space(300), epCol.implicitHeight)
        contentHeight: epCol.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds

        Column {
          id: epCol
          width: parent.width
          spacing: Style.space(5)

          Repeater {
            model: Model.toArray(popup.endpointsList).slice(0, 24)
            delegate: Rectangle {
              id: eCard
              required property var modelData
              readonly property color stCol: popup._statusColor(modelData.status)
              readonly property bool expanded: popup.expandedEndpointId === String(modelData.id || "")
              width: epCol.width
              implicitHeight: eCol.implicitHeight + Style.space(12)
              radius: Math.max(2, popup._cardRadius() - 2)
              color: (modelData.status === "changed" || modelData.status === "expired" || modelData.status === "error")
                ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.08)
                : (modelData.status === "expiring" ? Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.07) : popup.cardBg)
              border.width: Style.spacing.hairline
              border.color: (modelData.status === "valid")
                ? popup.cardBorder
                : Qt.rgba(eCard.stCol.r, eCard.stCol.g, eCard.stCol.b, 0.45)

              Column {
                id: eCol
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                anchors.margins: Style.space(7)
                spacing: Style.space(3)

                RowLayout {
                  width: parent.width
                  spacing: Style.space(6)

                  PlainText {
                    text: eCard.expanded ? "▾" : "▸"
                    color: popup.accent
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    MouseArea {
                      anchors.fill: parent
                      anchors.margins: -Style.space(4)
                      cursorShape: Qt.PointingHandCursor
                      onClicked: popup.expandedEndpointId = eCard.expanded ? "" : String(eCard.modelData.id || "")
                    }
                  }

                  PlainText {
                    text: eCard.modelData.id
                    color: popup.fg
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    font.bold: true
                    MouseArea {
                      anchors.fill: parent
                      cursorShape: Qt.PointingHandCursor
                      onClicked: popup.expandedEndpointId = eCard.expanded ? "" : String(eCard.modelData.id || "")
                    }
                  }

                  Rectangle {
                    radius: Style.space(3)
                    color: Qt.rgba(eCard.stCol.r, eCard.stCol.g, eCard.stCol.b, 0.16)
                    border.width: Style.spacing.hairline
                    border.color: Qt.rgba(eCard.stCol.r, eCard.stCol.g, eCard.stCol.b, 0.48)
                    implicitWidth: stLbl.implicitWidth + Style.space(8)
                    implicitHeight: Style.space(16)
                    PlainText {
                      id: stLbl
                      anchors.centerIn: parent
                      text: popup._statusLabel(eCard.modelData.status)
                      color: eCard.stCol
                      font.family: Style.font.family
                      font.pixelSize: Math.max(8, Style.font.caption - 2)
                      font.bold: true
                    }
                  }

                  PlainText {
                    visible: Boolean(eCard.modelData.ok && eCard.modelData.protocol)
                    text: eCard.modelData.protocol + (eCard.modelData.keyInfo ? " · " + eCard.modelData.keyInfo : "")
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Math.max(8, Style.font.caption - 2)
                  }

                  PlainText {
                    visible: Boolean(eCard.modelData.pinned && !eCard.modelData.fingerprintChanged)
                    text: "󰐃 " + strings.t("endpoints.pinned")
                    color: popup.accent
                    font.family: Style.font.family
                    font.pixelSize: Math.max(8, Style.font.caption - 2)
                  }

                  Item { Layout.fillWidth: true }

                  PlainText {
                    visible: Boolean(eCard.modelData.ok)
                    text: Number(eCard.modelData.daysLeft) <= 0
                      ? strings.t("endpoints.expired")
                      : strings.t("endpoints.daysLeft").arg(eCard.modelData.daysLeft)
                    color: eCard.stCol
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    font.bold: true
                  }

                  Button {
                    visible: Boolean(eCard.modelData.ok && eCard.modelData.sha256 && (!eCard.modelData.pinned || eCard.modelData.fingerprintChanged))
                    text: eCard.modelData.fingerprintChanged ? strings.t("action.ackPin") : strings.t("action.pin")
                    fontSize: Math.max(8, Style.font.caption - 2)
                    bordered: true
                    horizontalPadding: Style.space(6)
                    verticalPadding: Style.space(1)
                    foreground: eCard.modelData.fingerprintChanged ? popup.warnCol : popup.accent
                    accent: popup.accent
                    onClicked: popup.pinRequested(eCard.modelData.id, eCard.modelData.sha256)
                  }

                  Button {
                    text: "×"
                    fontSize: Style.font.caption
                    bordered: true
                    horizontalPadding: Style.space(5)
                    verticalPadding: 0
                    foreground: popup.muted
                    accent: popup.critCol
                    onClicked: popup.removeRequested(eCard.modelData.id)
                  }
                }

                RowLayout {
                  width: parent.width
                  spacing: Style.space(6)
                  PlainText {
                    Layout.fillWidth: true
                    elide: Text.ElideRight
                    text: eCard.modelData.ok
                      ? (strings.t("endpoints.issuer").arg(eCard.modelData.issuer) + (eCard.modelData.notAfterIso ? " · " + eCard.modelData.notAfterIso : ""))
                      : (eCard.modelData.error || strings.t("error.requestFailed"))
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Math.max(8, Style.font.caption - 1)
                  }
                  PlainText {
                    visible: Boolean(eCard.modelData.fingerprint)
                    text: Model.shortFingerprint(eCard.modelData.fingerprint)
                    color: popup.accent
                    font.family: Style.font.family
                    font.pixelSize: Math.max(8, Style.font.caption - 2)
                    MouseArea {
                      anchors.fill: parent
                      cursorShape: Qt.PointingHandCursor
                      onClicked: popup.copyFpRequested(eCard.modelData.fingerprint)
                    }
                  }
                }

                // Expandable v1.1.0 Cert Details Drawer (Subject, Key Algorithm, SANs, Full SHA-256)
                Column {
                  visible: eCard.expanded && Boolean(eCard.modelData.ok)
                  width: parent.width
                  spacing: Style.space(3)
                  topPadding: Style.space(4)

                  Rectangle { width: parent.width; height: Style.spacing.hairline; color: popup.cardBorder }

                  RowLayout {
                    width: parent.width
                    spacing: Style.space(8)
                    PlainText { text: strings.t("inspect.subject") + ": " + (eCard.modelData.subject || ""); color: popup.fg; font.family: Style.font.family; font.pixelSize: Math.max(8, Style.font.caption - 1); Layout.fillWidth: true; elide: Text.ElideRight }
                    PlainText { visible: Boolean(eCard.modelData.keyInfo); text: eCard.modelData.keyInfo; color: popup.accent; font.family: Style.font.family; font.pixelSize: Math.max(8, Style.font.caption - 2); font.bold: true }
                  }

                  PlainText {
                    visible: Model.toArray(eCard.modelData.sans).length > 0
                    width: parent.width
                    elide: Text.ElideRight
                    text: strings.t("inspect.sans") + ": " + Model.toArray(eCard.modelData.sans).join(", ")
                    color: popup.accent
                    font.family: Style.font.family
                    font.pixelSize: Math.max(8, Style.font.caption - 2)
                  }

                  PlainText {
                    visible: Boolean(eCard.modelData.fingerprint)
                    width: parent.width
                    wrapMode: Text.WrapAnywhere
                    text: "SHA-256: " + eCard.modelData.fingerprint
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Math.max(7, Style.font.caption - 2)
                  }
                }
              }
            }
          }
        }
      }
    }

    // ==================== TAB 2: ALERTS ====================
    Column {
      visible: popup.activeTab === "alerts"
      width: parent.width
      spacing: Style.space(5)

      Rectangle {
        visible: Model.toArray(popup.alertsList).length === 0
        width: parent.width
        implicitHeight: Style.space(58)
        radius: popup._cardRadius()
        color: Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.08)
        border.width: Style.spacing.hairline
        border.color: Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.36)
        PlainText {
          anchors.centerIn: parent
          text: strings.t("alerts.empty")
          color: popup.okCol
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
        }
      }

      Column {
        visible: Model.toArray(popup.alertsList).length > 0
        width: parent.width
        spacing: Style.space(5)
        Repeater {
          model: Model.toArray(popup.alertsList).slice(0, 8)
          delegate: Rectangle {
            id: alRow
            required property var modelData
            readonly property color col: popup._statusColor(modelData.status)
            width: parent.width
            implicitHeight: alInner.implicitHeight + Style.space(12)
            radius: Math.max(2, popup._cardRadius() - 2)
            color: Qt.rgba(col.r, col.g, col.b, 0.09)
            border.width: Style.spacing.hairline
            border.color: Qt.rgba(col.r, col.g, col.b, 0.45)

            RowLayout {
              id: alInner
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              anchors.margins: Style.space(8)
              spacing: Style.space(8)

              Column {
                Layout.fillWidth: true
                spacing: 2
                Row {
                  spacing: Style.space(6)
                  PlainText { text: alRow.modelData.id; color: popup.fg; font.family: Style.font.family; font.pixelSize: Style.font.caption; font.bold: true }
                  PlainText { text: popup._statusLabel(alRow.modelData.status); color: alRow.col; font.family: Style.font.family; font.pixelSize: Math.max(8, Style.font.caption - 2); font.bold: true }
                }
                PlainText {
                  width: parent.width
                  wrapMode: Text.WordWrap
                  text: alRow.modelData.fingerprintChanged
                    ? strings.t("alerts.changedNote")
                    : (alRow.modelData.ok
                        ? (strings.t("endpoints.daysLeft").arg(alRow.modelData.daysLeft) + " · " + alRow.modelData.notAfterIso + " · " + alRow.modelData.issuer)
                        : alRow.modelData.error)
                  color: popup.muted
                  font.family: Style.font.family
                  font.pixelSize: Math.max(8, Style.font.caption - 1)
                }
              }

              Button {
                visible: Boolean(alRow.modelData.ok && alRow.modelData.sha256 && (alRow.modelData.fingerprintChanged || !alRow.modelData.pinned))
                text: alRow.modelData.fingerprintChanged ? strings.t("action.ackPin") : strings.t("action.pin")
                fontSize: Math.max(9, Style.font.caption - 1)
                bordered: true
                horizontalPadding: Style.space(7)
                verticalPadding: Style.space(2)
                foreground: alRow.col
                accent: alRow.col
                onClicked: popup.pinRequested(alRow.modelData.id, alRow.modelData.sha256)
              }
            }
          }
        }
      }
    }

    // ==================== TAB 3: INSPECT ====================
    Column {
      visible: popup.activeTab === "inspect"
      width: parent.width
      spacing: Style.space(6)

      RowLayout {
        width: parent.width
        spacing: Style.space(6)
        Rectangle {
          Layout.fillWidth: true
          implicitHeight: Style.space(26)
          radius: Math.max(2, popup._cardRadius() - 2)
          color: popup.inputBg
          border.width: Style.spacing.hairline
          border.color: inspectInput.activeFocus ? popup.accent : popup.cardBorder
          TextInput {
            id: inspectInput
            anchors.fill: parent
            anchors.leftMargin: Style.space(8)
            anchors.rightMargin: Style.space(8)
            verticalAlignment: TextInput.AlignVCenter
            color: popup.fg
            selectionColor: popup.accent
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            clip: true
            Keys.onReturnPressed: {
              if (text.trim()) popup.inspectRequested(text.trim())
            }
            PlainText {
              visible: !inspectInput.text
              anchors.verticalCenter: parent.verticalCenter
              text: strings.t("inspect.placeholder")
              color: popup.muted
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
            }
          }
        }
        Button {
          text: strings.t("action.inspect")
          fontSize: Math.max(9, Style.font.caption - 1)
          bordered: true
          horizontalPadding: Style.space(9)
          verticalPadding: Style.space(3)
          foreground: popup.accent
          accent: popup.accent
          enabled: !popup.inspecting && Boolean(inspectInput.text.trim())
          onClicked: popup.inspectRequested(inspectInput.text.trim())
        }
      }

      Rectangle {
        visible: !popup.inspectResult
        width: parent.width
        implicitHeight: Style.space(62)
        radius: popup._cardRadius()
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder
        PlainText {
          anchors.centerIn: parent
          width: parent.width - Style.space(24)
          horizontalAlignment: Text.AlignHCenter
          wrapMode: Text.WordWrap
          text: strings.t("inspect.empty")
          color: popup.muted
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
        }
      }

      Rectangle {
        visible: Boolean(popup.inspectResult)
        width: parent.width
        implicitHeight: insCol.implicitHeight + Style.space(16)
        radius: popup._cardRadius()
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder

        Column {
          id: insCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: parent.top
          anchors.margins: Style.space(8)
          spacing: Style.space(5)

          RowLayout {
            width: parent.width
            spacing: Style.space(6)
            PlainText {
              text: (popup.inspectResult && popup.inspectResult.id) || ""
              color: popup.fg
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              font.bold: true
            }
            PlainText {
              visible: Boolean(popup.inspectResult && popup.inspectResult.ok)
              text: popup.inspectResult ? popup._statusLabel(popup.inspectResult.status) : ""
              color: popup.inspectResult ? popup._statusColor(popup.inspectResult.status) : popup.okCol
              font.family: Style.font.family
              font.pixelSize: Math.max(8, Style.font.caption - 2)
              font.bold: true
            }
            Item { Layout.fillWidth: true }
            Button {
              visible: Boolean(popup.inspectResult && popup.inspectResult.fingerprint)
              text: strings.t("action.copyFp")
              fontSize: Math.max(8, Style.font.caption - 2)
              bordered: true
              horizontalPadding: Style.space(6)
              verticalPadding: Style.space(1)
              foreground: popup.muted
              accent: popup.accent
              onClicked: popup.copyFpRequested(popup.inspectResult.fingerprint)
            }
            Button {
              visible: Boolean(popup.inspectResult && popup.inspectResult.id)
              text: "+ " + strings.t("action.monitor")
              fontSize: Math.max(8, Style.font.caption - 2)
              bordered: true
              horizontalPadding: Style.space(7)
              verticalPadding: Style.space(1)
              foreground: popup.accent
              accent: popup.accent
              onClicked: popup.addRequested(popup.inspectResult.id)
            }
          }

          GridLayout {
            visible: Boolean(popup.inspectResult && popup.inspectResult.ok)
            width: parent.width
            columns: 2
            columnSpacing: Style.space(10)
            rowSpacing: Style.space(3)

            PlainText { text: strings.t("inspect.subject"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
            PlainText { Layout.fillWidth: true; elide: Text.ElideRight; text: (popup.inspectResult && popup.inspectResult.subject) || ""; color: popup.fg; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1); font.bold: true }

            PlainText { text: strings.t("inspect.issuer"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
            PlainText { Layout.fillWidth: true; elide: Text.ElideRight; text: (popup.inspectResult && popup.inspectResult.issuer) || ""; color: popup.fg; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }

            PlainText { text: strings.t("inspect.validity"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
            PlainText {
              Layout.fillWidth: true
              text: popup.inspectResult ? (popup.inspectResult.notAfterIso + " (" + strings.t("endpoints.daysLeft").arg(popup.inspectResult.daysLeft) + ")") : ""
              color: popup.inspectResult ? popup._statusColor(popup.inspectResult.status) : popup.fg
              font.family: Style.font.family
              font.pixelSize: Math.max(9, Style.font.caption - 1)
              font.bold: true
            }

            PlainText { text: strings.t("inspect.protocol"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
            PlainText { Layout.fillWidth: true; elide: Text.ElideRight; text: popup.inspectResult ? (popup.inspectResult.protocol + (popup.inspectResult.keyInfo ? " · " + popup.inspectResult.keyInfo : "") + " · " + popup.inspectResult.cipher) : ""; color: popup.fg; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }

            PlainText { text: strings.t("inspect.sans"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
            PlainText { Layout.fillWidth: true; elide: Text.ElideRight; text: (popup.inspectResult && popup.inspectResult.sans) ? Model.toArray(popup.inspectResult.sans).join(", ") : ""; color: popup.accent; font.family: Style.font.family; font.pixelSize: Math.max(8, Style.font.caption - 1) }

            PlainText { text: strings.t("inspect.fingerprint"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
            PlainText { Layout.fillWidth: true; wrapMode: Text.WrapAnywhere; text: (popup.inspectResult && popup.inspectResult.fingerprint) || ""; color: popup.accent; font.family: Style.font.family; font.pixelSize: Math.max(8, Style.font.caption - 2) }
          }

          PlainText {
            visible: Boolean(popup.inspectResult && !popup.inspectResult.ok)
            width: parent.width
            wrapMode: Text.WordWrap
            text: (popup.inspectResult && popup.inspectResult.error) || strings.t("error.requestFailed")
            color: popup.critCol
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
          }
        }
      }
    }
  }
}
