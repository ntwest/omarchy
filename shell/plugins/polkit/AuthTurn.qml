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
  property bool hidden: true
  property bool held: false
  property bool ended: false
  property bool cancelSent: false
  property bool ready: false
  property bool spoke: false
  property bool cue: false
  property bool fallback: false
  property bool pinSent: false
  property var pending: []
  signal cancelled()
  signal stopped()

  function send(word) {
    if (ended || cancelSent) return
    if (word === "cancel") cancelSent = true
    if (ready) worker.write(word + "\n")
    else pending = pending.concat([word])
  }

  function observe(prompt, info, required, configured, failed) {
    if (ended) return
    if (!spoke && (required || info || failed)) {
      spoke = true
      if (held) { session.cancelled(); return }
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
    if (pinSent && (failed || (required && !/\bPIN\b/i.test(prompt)))) {
      pinSent = false
      send("pin-failed")
    }
  }

  function finish() {
    if (ended) return
    ended = true
    if (ready) worker.stdinEnabled = false
  }

  // Start held. Follow the host lock probe convention once the first result arrives.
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
        if (msg.state === "cancelled" || (session.held && msg.state === "turn")) session.cancelled()
      }
    }
    onExited: session.stopped()
  }

  Process {
    id: lockProbe
    command: ["omarchy-hyprland-session-locked"]
    onExited: function(code) {
      if (session.ended) return
      var action = Model.lockAction(code, session.spoke, session.report?.state === "turn")
      if (action === "cancel") { session.cancelled(); return }
      if (action === "hold") {
        if (!session.hidden) session.send("locked")
        session.hidden = true
        session.held = true
      } else if (session.hidden) {
        session.held = false
        session.hidden = false
        session.send("unlocked")
        session.send("shown")
      }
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

  Timer {
    interval: 30000
    running: session.hidden && !session.ended
    onTriggered: session.cancelled()
  }
  Timer {
    interval: 500
    repeat: true
    running: session.ready && !session.ended
    onTriggered: if (!lockProbe.running) lockProbe.running = true
  }

  Connections {
    target: session.flow
    function onIsCompletedChanged() {
      if (session.flow?.isCompleted) session.finish()
    }
  }

  Component.onCompleted: worker.running = true
}
