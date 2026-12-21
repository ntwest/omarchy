import QtQuick
import Quickshell
import Quickshell.Io
import Quickshell.Wayland
import qs.Commons
import "TurnModel.js" as Model

// A cancelled flow and a remaining lock are two observations. A touch could
// authorize a different request, so this notice never asks for one.
Item {
  id: notice
  required property bool busy
  required property color background
  required property color foreground
  property string agent: ""
  property var held: []
  property int generation: 0
  property bool confirmed: false

  function stop() {
    generation++
    confirmed = false
    held = []
    agent = ""
    expiry.stop()
  }

  function check(snapshot, name) {
    stop()
    if (!snapshot.length) return
    held = snapshot
    agent = name
    expiry.start()
  }

  onBusyChanged: if (busy) stop()
  Timer { id: expiry; interval: 30000; onTriggered: notice.stop() }
  Timer {
    interval: 750
    repeat: true
    running: expiry.running
    onTriggered: {
      if (notice.busy) notice.stop()
      else if (!probe.running) {
        probe.serial = notice.generation
        probe.running = true
      }
    }
  }

  Process {
    id: probe
    property int serial: 0
    command: ["omarchy-security-fido2", "--locks"]
    stdout: StdioCollector { id: report; waitForEnd: true }
    onExited: function(code) {
      if (serial !== notice.generation) return
      var current = Model.holders(report.text)
      if (code !== 0 || !notice.held.some(h => current.includes(h))) notice.stop()
      else notice.confirmed = true
    }
  }

  PanelWindow {
    visible: notice.confirmed && !notice.busy
    anchors { top: true; right: true }
    margins { top: Style.space(12); right: Style.space(12) }
    WlrLayershell.namespace: "omarchy-key-release"
    WlrLayershell.keyboardFocus: WlrKeyboardFocus.None
    exclusionMode: ExclusionMode.Ignore
    mask: Region {}
    color: notice.background
    implicitWidth: Style.space(340)
    implicitHeight: message.implicitHeight + Style.space(24)
    Text {
      id: message
      anchors.centerIn: parent
      width: parent.width - Style.space(24)
      textFormat: Text.PlainText
      wrapMode: Text.Wrap
      color: notice.foreground
      font.family: Style.font.menuFamily
      font.pixelSize: Style.font.bodySmall
      text: (notice.agent ? I18n.t("polkit.agentCancelled").replace("%1", function() { return notice.agent })
                          : I18n.t("polkit.requestCancelled")) + "\n" + I18n.t("polkit.stillHeld")
    }
  }
}
