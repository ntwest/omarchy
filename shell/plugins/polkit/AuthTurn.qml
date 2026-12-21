import QtQuick
import Quickshell.Io
import "TurnModel.js" as Model

// One process per authentication flow. Never send a password or PIN over this pipe.
Item {
  id: session
  required property var flow
  required property string label
  required property string executable
  required property string cookie
  property var report: null
  property var waiting: []
  property bool ended: false
  property bool ready: false
  property bool spoke: false
  property bool cue: false
  property bool fallback: false
  property bool pinSent: false
  property var pending: []
  signal cancelled()
  signal stopped()

  function send(word) {
    if (ended) return
    if (ready) worker.write(word + "\n")
    else pending = pending.concat([word])
  }

  function observe(prompt, info, required, configured, failed) {
    if (ended) return
    if (!spoke && (required || info || failed)) {
      spoke = true
      send("pam")
    }
    var event = Model.promptEvent(prompt, info, required, configured)
    if (!cue && event === "key-cue") {
      cue = true
      send(event)
    } else if (!cue && !fallback && event === "key-fallback") {
      fallback = true
      send(event)
    }
    if (pinSent && (failed || (required && !/enter the pin/i.test(prompt)))) {
      pinSent = false
      send("pin-failed")
    }
  }

  function finish() {
    if (ended) return
    ended = true
    if (ready) worker.stdinEnabled = false
  }

  // Start held. Only a confirmed unlocked session may advance the waiter.
  Process {
    id: worker
    command: [session.executable, "polkit-session"]
    stdinEnabled: true
    onStarted: {
      worker.write(JSON.stringify({ cookie: session.cookie, label: session.label,
        actionId: String(session.flow?.actionId || ""), locked: true }) + "\n")
      session.ready = true
      for (var word of session.pending) worker.write(word + "\n")
      session.pending = []
      if (session.ended) worker.stdinEnabled = false
      else lockProbe.running = true
    }
    stdout: SplitParser {
      onRead: function(data) {
        var msg = Model.status(data)
        if (!msg || session.ended) return
        session.report = msg
        if (msg.state === "cancelled") session.cancelled()
      }
    }
    onExited: session.stopped()
  }

  Process {
    id: lockProbe
    command: ["omarchy-hyprland-session-locked"]
    onExited: function(code) {
      if (session.ended) return
      if (code !== 1) {
        session.cancelled()
        return
      }
      session.send("unlocked")
      session.send("shown")
    }
  }

  Process {
    id: poll
    command: [session.executable, "list", "--json"]
    stdout: StdioCollector { id: entries; waitForEnd: true }
    onExited: function(code) {
      session.waiting = code === 0 ? Model.waiting(entries.text, session.report?.token) : []
    }
  }

  Timer {
    interval: 1000
    repeat: true
    running: !session.ended
    onTriggered: {
      if (!session.flow || session.flow.isCompleted) session.finish()
      else if (!worker.running) session.stopped()
      else if (!poll.running && session.report?.state === "turn") poll.running = true
    }
  }

  Connections {
    target: session.flow
    function onIsCompletedChanged() {
      if (session.flow?.isCompleted) session.finish()
    }
  }

  Component.onCompleted: worker.running = true
}
