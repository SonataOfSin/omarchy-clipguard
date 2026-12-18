import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

BarWidget {
  id: root
  moduleName: "io.github.sonataofsin.clipguard"

  readonly property var service: root.bar && root.bar.shell && typeof root.bar.shell.serviceFor === "function"
    ? root.bar.shell.serviceFor(root.moduleName) : null

  readonly property string watcherState: service ? service.watcherState : "starting"
  readonly property string watcherMessage: service ? service.watcherMessage : "Starting ClipGuard service\u2026"
  readonly property bool armed: service ? service.armed === true : false
  readonly property string activeSelection: service ? service.activeSelection : "clipboard"
  readonly property string activeRuleId: service ? service.activeRuleId : ""
  readonly property string activeLabel: service ? service.activeLabel : ""
  readonly property string activeMaskedPreview: service ? service.activeMaskedPreview : ""
  readonly property int remainingSeconds: service ? service.remainingSeconds : 0
  readonly property int activeTotalSeconds: service ? service.activeTotalSeconds : Model.DEFAULT_TIMEOUT_SECONDS
  readonly property bool wipePending: service ? service.wipePending === true : false
  readonly property string wipeError: service ? service.wipeError : ""
  readonly property int timeoutSeconds: service ? service.timeoutSeconds : Model.DEFAULT_TIMEOUT_SECONDS
  readonly property bool dangerZoneAlerts: service ? service.dangerZoneAlerts : true
  readonly property var ignoredRules: service ? service.ignoredRules : []
  readonly property var scratchSlots: service ? service.scratchSlots : []
  readonly property string statusBanner: service ? service.statusBanner : ""

  readonly property color barFg: root.bar ? root.bar.barForeground : Commons.Color.foreground
  readonly property color panelFg: root.bar ? root.bar.foreground : Commons.Color.foreground
  readonly property color dimFg: Qt.darker(panelFg, 1.45)
  readonly property color urgentColor: root.bar ? root.bar.urgent : Commons.Color.urgent
  readonly property color accentColor: Commons.Color.accent
  readonly property bool darkBarText: (0.299 * barFg.r + 0.587 * barFg.g + 0.114 * barFg.b) < 0.5
  readonly property color amberColor: darkBarText ? "#b45309" : "#e0af68"
  readonly property color redColor: urgentColor
  readonly property string fontFamily: root.bar ? root.bar.fontFamily : Style.font.family

  readonly property string phase: Model.urgencyPhase(root.armed, root.remainingSeconds, root.activeTotalSeconds, root.watcherState, root.wipeError)
  readonly property string pillText: Model.formatPillText(root.armed, root.remainingSeconds, root.watcherState, root.scratchSlots.length, root.vertical, root.wipeError, root.wipePending)
  readonly property string tooltipSummary: {
    if (root.armed) {
      if (root.wipeError !== "") {
        return root.activeLabel + " (scrub failed) \u00B7 Left-click: details \u00B7 Right-click: retry wipe"
      }
      if (root.wipePending) {
        return root.activeLabel + " (scrubbing\u2026)"
      }
      return root.activeLabel + " (" + Model.formatCountdown(root.remainingSeconds) + ") \u00B7 Left-click: panel \u00B7 Right-click: wipe now"
    }
    if (Model.isErrorWatcherState(root.watcherState)) {
      return root.watcherMessage + " \u00B7 Click for options"
    }
    if (root.scratchSlots.length > 0) {
      return "ClipGuard \u00B7 " + root.scratchSlots.length + " vaulted \u00B7 Click to open"
    }
    return "ClipGuard \u00B7 Watching clipboard offline"
  }

  readonly property var navItems: Model.buildNavItems({
    armed: root.armed,
    watcherState: root.watcherState,
    activeRuleId: root.activeRuleId,
    wipePending: root.wipePending,
    wipeError: root.wipeError,
    scratchSlots: root.scratchSlots,
    ignoredRules: root.ignoredRules,
    timeoutSeconds: root.timeoutSeconds,
    dangerZoneAlerts: root.dangerZoneAlerts
  })
  readonly property var armedNavItems: root.navItems.filter(function(item) {
    return item.kind === "action" && item.id !== "retry_watcher"
  })

  property int navIndex: 0
  property bool popoutSwitchClosing: false
  property var registeredBar: null

  readonly property bool opened: panelController.open

  onNavItemsChanged: {
    if (root.navItems.length === 0) root.navIndex = 0
    else if (root.navIndex >= root.navItems.length) root.navIndex = root.navItems.length - 1
  }

  function open() {
    root.navIndex = 0
    panelController.show()
  }

  function close() {
    panelController.hide()
  }

  function toggle() {
    if (root.opened) root.close()
    else root.open()
  }

  function closeForPopoutSwitch() {
    root.popoutSwitchClosing = true
    root.close()
    Qt.callLater(function() { root.popoutSwitchClosing = false })
  }

  function switchPanel(direction) {
    if (root.bar && typeof root.bar.switchPanelFrom === "function") {
      return root.bar.switchPanelFrom(root, direction)
    }
    return false
  }

  function navIndexFor(itemId) {
    for (var i = 0; i < root.navItems.length; i++) {
      if (root.navItems[i].id === itemId) return i
    }
    return -1
  }

  function setNavCursor(index) {
    if (index >= 0 && index < root.navItems.length) root.navIndex = index
  }

  function handleMove(dx, dy) {
    if (dy !== 0) {
      root.navIndex = Model.moveNavIndex(root.navIndex, dy, root.navItems.length)
      return
    }
    if (dx !== 0 && root.service && root.navIndex >= 0 && root.navIndex < root.navItems.length) {
      var item = root.navItems[root.navIndex]
      if (item.id === "setting_timeout") {
        root.service.adjustTimeout(dx * 5)
      } else if (item.id === "setting_danger_alerts") {
        root.service.toggleDangerZoneAlerts()
      }
    }
  }

  function handleDeleteKey() {
    if (!root.service || root.navIndex < 0 || root.navIndex >= root.navItems.length) return
    var item = root.navItems[root.navIndex]
    if (item.kind === "scratch" && item.hash) {
      root.service.unpinScratch(item.hash)
    }
  }

  function activateNavItem(index) {
    if (!root.service || index < 0 || index >= root.navItems.length) return
    var item = root.navItems[index]
    if (!item) return

    if (item.id === "wipe_now") {
      root.service.wipeNow()
    } else if (item.id === "add_30s") {
      root.service.addThirtySeconds()
    } else if (item.id === "pin_scratch") {
      root.service.pinCurrentToScratch()
    } else if (item.id === "keep_once") {
      root.service.keepOnce()
    } else if (item.id === "ignore_rule") {
      root.service.ignoreActiveRule()
    } else if (item.id === "retry_watcher") {
      root.service.retryWatcher()
    } else if (item.id === "setting_timeout") {
      root.service.cycleTimeoutPreset()
    } else if (item.id === "setting_danger_alerts") {
      root.service.toggleDangerZoneAlerts()
    } else if (item.kind === "scratch" && item.hash) {
      root.service.copyScratchOnce(item.hash)
    } else if (item.kind === "unignore" && item.ruleId) {
      root.service.unignoreRule(item.ruleId)
    }
  }

  function handlePillPress(buttonCode) {
    if (root.bar && typeof root.bar.hideTooltip === "function") {
      root.bar.hideTooltip(pillAnchor)
    }
    if (buttonCode === Qt.RightButton && root.armed && root.service) {
      root.service.wipeNow()
    } else if (buttonCode === Qt.MiddleButton && root.service) {
      root.service.retryWatcher()
    } else if (buttonCode === Qt.LeftButton || buttonCode === undefined) {
      root.toggle()
    }
  }

  function syncClickRegistration() {
    if (root.registeredBar && typeof root.registeredBar.unregisterClickTarget === "function") {
      root.registeredBar.unregisterClickTarget(pillAnchor)
    }
    root.registeredBar = root.bar
    if (root.registeredBar && typeof root.registeredBar.registerClickTarget === "function") {
      root.registeredBar.registerClickTarget(pillAnchor)
    }
  }

  implicitWidth: root.vertical
    ? root.barSize
    : (root.phase === "idle" && root.scratchSlots.length === 0
      ? Math.max(Style.space(22), pillLabel.implicitWidth + Style.space(8))
      : Math.max(Style.space(28), pillLabel.implicitWidth + Style.space(16)))
  implicitHeight: root.vertical
    ? (root.armed ? Math.max(Style.bar.iconSlot, pillLabel.implicitHeight + Style.space(12)) : Style.bar.iconSlot)
    : root.barSize

  onBarChanged: syncClickRegistration()
  Component.onCompleted: syncClickRegistration()
  Component.onDestruction: {
    if (root.registeredBar && typeof root.registeredBar.unregisterClickTarget === "function") {
      root.registeredBar.unregisterClickTarget(pillAnchor)
    }
  }

  PanelController {
    id: panelController
  }

  ShellIpc {
    target: root.moduleName

    function open(): void { root.open() }
    function close(): void { root.close() }
    function show(): void { root.open() }
    function hide(): void { root.close() }
    function toggle(): void { root.toggle() }
    function wipeNow(): void { if (root.service) root.service.wipeNow() }
  }

  Item {
    id: pillAnchor
    anchors.fill: parent
    property int heldButtons: Qt.NoButton

    function triggerPress(buttonCode) {
      root.handlePillPress(buttonCode)
    }

    Rectangle {
      id: pillChrome
      anchors.centerIn: parent
      width: root.vertical ? Math.max(Style.space(18), pillAnchor.width - Style.space(4)) : pillAnchor.width
      height: root.vertical
        ? pillAnchor.height
        : Math.max(Style.space(18), Math.min(pillAnchor.height - Style.space(4), Style.space(22)))
      radius: Style.cornerRadius > 0 ? Math.min(Style.cornerRadius, Math.round(height / 2)) : 0

      color: {
        if (root.phase === "red") return Qt.rgba(root.redColor.r, root.redColor.g, root.redColor.b, 0.26)
        if (root.phase === "amber") return Qt.rgba(root.amberColor.r, root.amberColor.g, root.amberColor.b, 0.22)
        if (root.phase === "error") return Qt.rgba(root.amberColor.r, root.amberColor.g, root.amberColor.b, 0.14)
        if (pillMouse.containsMouse || root.opened) return Style.hoverFillFor(root.barFg, root.accentColor)
        return "transparent"
      }
      border.width: root.phase === "idle" ? 0 : Math.max(1, Style.space(1))
      border.color: {
        if (root.phase === "red") return root.redColor
        if (root.phase === "amber") return root.amberColor
        if (root.phase === "error") return Qt.rgba(root.amberColor.r, root.amberColor.g, root.amberColor.b, 0.55)
        return "transparent"
      }

      Behavior on color { ColorAnimation { duration: Style.duration(120) } }

      Text {
        id: pillLabel
        anchors.centerIn: parent
        text: root.pillText
        textFormat: Text.PlainText
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
        font.family: root.fontFamily
        font.pixelSize: root.vertical && root.armed ? Style.font.caption : Style.font.bodySmall
        font.bold: root.armed
        color: {
          if (root.phase === "red") return root.redColor
          if (root.phase === "amber" || root.phase === "error") return root.amberColor
          return root.barFg
        }
        opacity: root.phase === "idle" && root.scratchSlots.length === 0 && !pillMouse.containsMouse && !root.opened
          ? 0.58 : 1.0

        Behavior on opacity { NumberAnimation { duration: Style.duration(120) } }
      }
    }

    MouseArea {
      id: pillMouse
      anchors.fill: parent
      hoverEnabled: true
      acceptedButtons: Qt.LeftButton | Qt.RightButton | Qt.MiddleButton
      cursorShape: Qt.PointingHandCursor
      onEntered: {
        if (root.bar && typeof root.bar.showTooltip === "function") {
          root.bar.showTooltip(pillAnchor, root.tooltipSummary)
        }
      }
      onExited: {
        if (root.bar && typeof root.bar.hideTooltip === "function") {
          root.bar.hideTooltip(pillAnchor)
        }
      }
      onClicked: function(mouse) {
        root.handlePillPress(mouse.button)
      }
    }
  }

  Loader {
    id: panelLoader
    active: root.bar !== null
    sourceComponent: panelComponent
  }

  Component {
    id: panelComponent

    KeyboardPanel {
      id: panel
      anchorItem: pillAnchor
      owner: root
      bar: root.bar
      open: root.opened
      focusTarget: keyCatcher
      contentWidth: panel.fittedContentWidth(Style.space(350))
      contentHeight: panel.fittedContentHeight(panelColumn.implicitHeight)

      PanelKeyCatcher {
        id: keyCatcher
        anchors.fill: parent
        onCloseRequested: root.close()
        onTabRequested: function(direction) { root.switchPanel(direction) }
        onMoveRequested: function(dx, dy) { root.handleMove(dx, dy) }
        onActivateRequested: function(_modifiers) { root.activateNavItem(root.navIndex) }
        onDeleteRequested: root.handleDeleteKey()

        Column {
          id: panelColumn
          width: parent.width
          spacing: Style.spacing.panelGap

          // Header
          Item {
            width: parent.width
            implicitHeight: Math.max(headerTextCol.implicitHeight, headerBadge.implicitHeight)

            Column {
              id: headerTextCol
              anchors.left: parent.left
              anchors.right: headerBadge.left
              anchors.rightMargin: Style.spacing.sm
              spacing: Style.space(2)

              Text {
                width: parent.width
                text: "ClipGuard"
                textFormat: Text.PlainText
                color: root.panelFg
                font.family: root.fontFamily
                font.pixelSize: Style.font.title
                font.bold: true
                elide: Text.ElideRight
              }

              Text {
                width: parent.width
                text: root.armed
                  ? (root.wipeError !== ""
                    ? "Clipboard scrub failed \u2014 secret still in " + root.activeSelection
                    : (root.wipePending
                      ? "Verifying clipboard scrub\u2026"
                      : "Secret detected \u2014 auto-scrub armed"))
                  : (Model.isErrorWatcherState(root.watcherState)
                    ? root.watcherMessage
                    : "Watching Wayland clipboard offline")
                textFormat: Text.PlainText
                color: (root.armed && root.wipeError !== "")
                  ? root.redColor
                  : (Model.isErrorWatcherState(root.watcherState) ? root.amberColor : root.dimFg)
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                wrapMode: Text.WordWrap
              }
            }

            BorderSurface {
              id: headerBadge
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              radius: Style.cornerRadius
              implicitWidth: badgeText.implicitWidth + Style.space(14)
              implicitHeight: badgeText.implicitHeight + Style.space(8)
              color: {
                if (root.phase === "red") return Qt.rgba(root.redColor.r, root.redColor.g, root.redColor.b, 0.22)
                if (root.phase === "amber") return Qt.rgba(root.amberColor.r, root.amberColor.g, root.amberColor.b, 0.20)
                if (root.phase === "error") return Qt.rgba(root.amberColor.r, root.amberColor.g, root.amberColor.b, 0.14)
                return Style.normalFill
              }
              borderSpec: Border.none()

              Text {
                id: badgeText
                anchors.centerIn: parent
                text: root.armed
                  ? (root.wipeError !== ""
                    ? "RETRY"
                    : (root.wipePending ? "SCRUB" : Model.formatCountdown(root.remainingSeconds)))
                  : (Model.isErrorWatcherState(root.watcherState) ? "OFFLINE" : "IDLE")
                textFormat: Text.PlainText
                color: {
                  if (root.phase === "red") return root.redColor
                  if (root.phase === "amber" || root.phase === "error") return root.amberColor
                  return root.dimFg
                }
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                font.bold: true
              }
            }
          }

          // Transient status feedback banner
          BorderSurface {
            visible: root.statusBanner !== ""
            width: parent.width
            implicitHeight: bannerText.implicitHeight + Style.space(12)
            radius: Style.cornerRadius
            color: Style.normalFill
            borderSpec: Border.controlSpec("normal", root.panelFg, root.accentColor)

            Text {
              id: bannerText
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              anchors.leftMargin: Style.spacing.rowPaddingX
              anchors.rightMargin: Style.spacing.rowPaddingX
              text: root.statusBanner
              textFormat: Text.PlainText
              color: root.panelFg
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              wrapMode: Text.WordWrap
            }
          }

          // Watcher recovery button when wl-paste / Wayland is missing
          CursorSurface {
            visible: Model.isErrorWatcherState(root.watcherState)
            width: parent.width
            height: Style.spacing.popupRowHeight
            foreground: root.amberColor
            accent: root.amberColor
            hasCursor: root.navIndex === root.navIndexFor("retry_watcher")
            bordered: true

            Text {
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              anchors.leftMargin: Style.spacing.rowPaddingX
              anchors.rightMargin: Style.spacing.rowPaddingX
              text: "Retry Clipboard Watcher"
              textFormat: Text.PlainText
              color: root.amberColor
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              font.bold: true
              elide: Text.ElideRight
            }

            MouseArea {
              anchors.fill: parent
              hoverEnabled: true
              cursorShape: Qt.PointingHandCursor
              onEntered: root.setNavCursor(root.navIndexFor("retry_watcher"))
              onClicked: root.activateNavItem(root.navIndexFor("retry_watcher"))
            }
          }

          // Armed secret card & action list
          Column {
            visible: root.armed
            width: parent.width
            spacing: Style.spacing.rowGap

            BorderSurface {
              width: parent.width
              implicitHeight: secretCardCol.implicitHeight + Style.space(16)
              radius: Style.cornerRadius
              color: root.phase === "red"
                ? Qt.rgba(root.redColor.r, root.redColor.g, root.redColor.b, 0.14)
                : Qt.rgba(root.amberColor.r, root.amberColor.g, root.amberColor.b, 0.14)
              borderSpec: Border.controlSpec(
                "normal",
                root.phase === "red" ? root.redColor : root.amberColor,
                root.phase === "red" ? root.redColor : root.amberColor
              )

              Column {
                id: secretCardCol
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                anchors.leftMargin: Style.spacing.rowPaddingX
                anchors.rightMargin: Style.spacing.rowPaddingX
                spacing: Style.space(4)

                Item {
                  width: parent.width
                  implicitHeight: Math.max(ruleLabelText.implicitHeight, timerHintText.implicitHeight)

                  Text {
                    id: ruleLabelText
                    anchors.left: parent.left
                    anchors.right: timerHintText.left
                    anchors.rightMargin: Style.spacing.sm
                    text: root.activeLabel
                    textFormat: Text.PlainText
                    color: root.phase === "red" ? root.redColor : root.amberColor
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                    elide: Text.ElideRight
                  }

                  Text {
                    id: timerHintText
                    anchors.right: parent.right
                    text: root.wipeError !== ""
                      ? "Scrub failed"
                      : (root.wipePending
                        ? "Verifying clear\u2026"
                        : "Scrubbing in " + Model.formatCountdown(root.remainingSeconds))
                    textFormat: Text.PlainText
                    color: root.wipeError !== "" ? root.redColor : root.dimFg
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                  }
                }

                Text {
                  width: parent.width
                  text: root.activeMaskedPreview
                  textFormat: Text.PlainText
                  color: root.panelFg
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.subtitle
                  font.bold: true
                  elide: Text.ElideRight
                }

                Text {
                  visible: root.wipeError !== ""
                  width: parent.width
                  text: root.wipeError + " \u2014 click Retry Wipe once resolved"
                  textFormat: Text.PlainText
                  color: root.redColor
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                  wrapMode: Text.WordWrap
                }
              }
            }

            Repeater {
              model: root.armedNavItems

              delegate: CursorSurface {
                id: actionRow
                required property var modelData
                readonly property int itemIndex: root.navIndexFor(modelData.id)

                width: panelColumn.width
                height: Style.spacing.popupRowHeight
                foreground: modelData.id === "wipe_now" ? root.redColor : root.panelFg
                accent: modelData.id === "wipe_now" ? root.redColor : root.accentColor
                hasCursor: root.navIndex === itemIndex
                bordered: modelData.id === "wipe_now"

                Item {
                  anchors.fill: parent
                  anchors.leftMargin: Style.spacing.rowPaddingX
                  anchors.rightMargin: Style.spacing.rowPaddingX

                  Text {
                    id: actionTitle
                    anchors.left: parent.left
                    anchors.right: actionDetail.left
                    anchors.rightMargin: Style.spacing.sm
                    anchors.verticalCenter: parent.verticalCenter
                    text: actionRow.modelData.label
                    textFormat: Text.PlainText
                    color: actionRow.modelData.id === "wipe_now" ? root.redColor : root.panelFg
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.body
                    font.bold: actionRow.modelData.id === "wipe_now"
                    elide: Text.ElideRight
                  }

                  Text {
                    id: actionDetail
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    width: Math.min(implicitWidth, parent.width * 0.48)
                    horizontalAlignment: Text.AlignRight
                    text: actionRow.modelData.detail
                    textFormat: Text.PlainText
                    color: root.dimFg
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                    elide: Text.ElideRight
                  }
                }

                MouseArea {
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onEntered: root.setNavCursor(actionRow.itemIndex)
                  onClicked: root.activateNavItem(actionRow.itemIndex)
                }
              }
            }
          }

          PanelSeparator {
            foreground: root.panelFg
          }

          // Ephemeral Scratch Vault section
          PanelSectionHeader {
            width: parent.width
            text: "Ephemeral Vault (" + root.scratchSlots.length + "/" + Model.MAX_SCRATCH_SLOTS + ")"
            foreground: root.panelFg
            fontFamily: root.fontFamily
          }

          Text {
            visible: root.scratchSlots.length === 0
            width: parent.width
            text: "No pinned secrets. Pin an active secret to keep an encrypted runtime-only copy (cleared on logout)."
            textFormat: Text.PlainText
            color: root.dimFg
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            wrapMode: Text.WordWrap
          }

          Column {
            visible: root.scratchSlots.length > 0
            width: parent.width
            spacing: Style.spacing.rowGap

            Repeater {
              model: root.scratchSlots

              delegate: CursorSurface {
                id: slotRow
                required property var modelData
                readonly property int itemIndex: root.navIndexFor("scratch:" + modelData.hash)

                width: panelColumn.width
                height: Math.max(Style.spacing.popupRowHeight, slotLabels.implicitHeight + Style.space(12))
                foreground: root.panelFg
                accent: root.accentColor
                hasCursor: root.navIndex === itemIndex
                bordered: true

                MouseArea {
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onEntered: root.setNavCursor(slotRow.itemIndex)
                  onClicked: root.activateNavItem(slotRow.itemIndex)
                }

                Item {
                  anchors.fill: parent
                  anchors.leftMargin: Style.spacing.rowPaddingX
                  anchors.rightMargin: Style.space(6)

                  Column {
                    id: slotLabels
                    anchors.left: parent.left
                    anchors.right: copyOnceHint.left
                    anchors.rightMargin: Style.spacing.sm
                    anchors.verticalCenter: parent.verticalCenter
                    spacing: Style.space(1)

                    Text {
                      width: parent.width
                      text: Model.sanitizeMaskedPreview(slotRow.modelData.maskedPreview)
                      textFormat: Text.PlainText
                      color: root.panelFg
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.body
                      font.bold: true
                      elide: Text.ElideRight
                    }

                    Text {
                      width: parent.width
                      text: Model.ruleLabel(slotRow.modelData.ruleId, slotRow.modelData.label)
                      textFormat: Text.PlainText
                      color: root.dimFg
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.caption
                      elide: Text.ElideRight
                    }
                  }

                  Text {
                    id: copyOnceHint
                    anchors.right: unpinBtn.left
                    anchors.rightMargin: Style.spacing.xs
                    anchors.verticalCenter: parent.verticalCenter
                    text: "Copy Once"
                    textFormat: Text.PlainText
                    color: root.accentColor
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                    font.bold: true
                  }

                  PanelActionButton {
                    id: unpinBtn
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    iconText: "\u2715"
                    tooltipText: "Unpin slot (x)"
                    foreground: root.dimFg
                    hoverColor: root.redColor
                    fontFamily: root.fontFamily
                    fontSize: Style.font.bodySmall
                    onHovered: function(isHovered) {
                      if (isHovered) root.setNavCursor(slotRow.itemIndex)
                    }
                    onClicked: {
                      if (root.service) root.service.unpinScratch(slotRow.modelData.hash)
                    }
                  }
                }
              }
            }
          }

          PanelSeparator {
            foreground: root.panelFg
          }

          // Settings section
          PanelSectionHeader {
            width: parent.width
            text: "Settings"
            foreground: root.panelFg
            fontFamily: root.fontFamily
          }

          Column {
            width: parent.width
            spacing: Style.spacing.rowGap

            CursorSurface {
              id: timeoutRow
              readonly property int itemIndex: root.navIndexFor("setting_timeout")

              width: parent.width
              height: Style.spacing.popupRowHeight
              foreground: root.panelFg
              accent: root.accentColor
              hasCursor: root.navIndex === itemIndex

              MouseArea {
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onEntered: root.setNavCursor(timeoutRow.itemIndex)
                onClicked: root.activateNavItem(timeoutRow.itemIndex)
              }

              Item {
                anchors.fill: parent
                anchors.leftMargin: Style.spacing.rowPaddingX
                anchors.rightMargin: Style.space(6)

                Text {
                  anchors.left: parent.left
                  anchors.right: timeoutControls.left
                  anchors.rightMargin: Style.spacing.sm
                  anchors.verticalCenter: parent.verticalCenter
                  text: "Auto-Scrub Timeout"
                  textFormat: Text.PlainText
                  color: root.panelFg
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                  elide: Text.ElideRight
                }

                Row {
                  id: timeoutControls
                  anchors.right: parent.right
                  anchors.verticalCenter: parent.verticalCenter
                  spacing: Style.space(4)

                  PanelActionButton {
                    iconText: "-"
                    tooltipText: "Decrease timeout (-5s)"
                    foreground: root.panelFg
                    fontFamily: root.fontFamily
                    fontSize: Style.font.body
                    onHovered: function(isHovered) {
                      if (isHovered) root.setNavCursor(timeoutRow.itemIndex)
                    }
                    onClicked: {
                      if (root.service) root.service.adjustTimeout(-5)
                    }
                  }

                  Text {
                    anchors.verticalCenter: parent.verticalCenter
                    width: Style.space(40)
                    horizontalAlignment: Text.AlignHCenter
                    text: root.timeoutSeconds + "s"
                    textFormat: Text.PlainText
                    color: root.panelFg
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.body
                    font.bold: true
                  }

                  PanelActionButton {
                    iconText: "+"
                    tooltipText: "Increase timeout (+5s)"
                    foreground: root.panelFg
                    fontFamily: root.fontFamily
                    fontSize: Style.font.body
                    onHovered: function(isHovered) {
                      if (isHovered) root.setNavCursor(timeoutRow.itemIndex)
                    }
                    onClicked: {
                      if (root.service) root.service.adjustTimeout(5)
                    }
                  }
                }
              }
            }

            CursorSurface {
              id: dangerRow
              readonly property int itemIndex: root.navIndexFor("setting_danger_alerts")

              width: parent.width
              height: Math.max(Style.spacing.popupRowHeight, dangerLabelCol.implicitHeight + Style.space(10))
              foreground: root.panelFg
              accent: root.accentColor
              hasCursor: root.navIndex === itemIndex

              MouseArea {
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onEntered: root.setNavCursor(dangerRow.itemIndex)
                onClicked: root.activateNavItem(dangerRow.itemIndex)
              }

              Item {
                anchors.fill: parent
                anchors.leftMargin: Style.spacing.rowPaddingX
                anchors.rightMargin: Style.spacing.rowPaddingX

                Column {
                  id: dangerLabelCol
                  anchors.left: parent.left
                  anchors.right: dangerSwitch.left
                  anchors.rightMargin: Style.spacing.sm
                  anchors.verticalCenter: parent.verticalCenter
                  spacing: Style.space(1)

                  Text {
                    width: parent.width
                    text: "Danger-Zone Alerts"
                    textFormat: Text.PlainText
                    color: root.panelFg
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.body
                    elide: Text.ElideRight
                  }

                  Text {
                    width: parent.width
                    text: "Warn when focusing browsers, Slack, or Discord"
                    textFormat: Text.PlainText
                    color: root.dimFg
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                    elide: Text.ElideRight
                  }
                }

                ToggleSwitch {
                  id: dangerSwitch
                  anchors.right: parent.right
                  anchors.verticalCenter: parent.verticalCenter
                  checked: root.dangerZoneAlerts
                  interactive: false
                  hasCursor: dangerRow.hasCursor
                  foreground: root.panelFg
                  accent: root.accentColor
                }
              }
            }
          }

          // Ignored Rules section
          Column {
            visible: root.ignoredRules.length > 0
            width: parent.width
            spacing: Style.spacing.rowGap

            PanelSeparator {
              foreground: root.panelFg
            }

            PanelSectionHeader {
              width: parent.width
              text: "Ignored Rules"
              foreground: root.panelFg
              fontFamily: root.fontFamily
            }

            Repeater {
              model: root.ignoredRules

              delegate: CursorSurface {
                id: unignoreRow
                required property string modelData
                readonly property int itemIndex: root.navIndexFor("unignore:" + modelData)

                width: panelColumn.width
                height: Style.spacing.popupRowHeight
                foreground: root.panelFg
                accent: root.accentColor
                hasCursor: root.navIndex === itemIndex

                Item {
                  anchors.fill: parent
                  anchors.leftMargin: Style.spacing.rowPaddingX
                  anchors.rightMargin: Style.spacing.rowPaddingX

                  Text {
                    anchors.left: parent.left
                    anchors.right: reenableTag.left
                    anchors.rightMargin: Style.spacing.sm
                    anchors.verticalCenter: parent.verticalCenter
                    text: Model.ruleLabel(unignoreRow.modelData)
                    textFormat: Text.PlainText
                    color: root.panelFg
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    elide: Text.ElideRight
                  }

                  Text {
                    id: reenableTag
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    text: "Re-enable"
                    textFormat: Text.PlainText
                    color: root.accentColor
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                  }
                }

                MouseArea {
                  anchors.fill: parent
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onEntered: root.setNavCursor(unignoreRow.itemIndex)
                  onClicked: root.activateNavItem(unignoreRow.itemIndex)
                }
              }
            }
          }

          PanelSeparator {
            foreground: root.panelFg
          }

          Text {
            width: parent.width
            text: "j/k navigate \u00B7 Enter run \u00B7 h/l timeout \u00B7 x unpin \u00B7 Esc close"
            textFormat: Text.PlainText
            color: root.dimFg
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            wrapMode: Text.WordWrap
          }
        }
      }
    }
  }
}
