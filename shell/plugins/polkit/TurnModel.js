// The companion owns the hardware read. Unknown counts must stay unknown.
function status(line) {
  try {
    var m = JSON.parse(line)
    if (!m || !["starting", "waiting", "turn", "cancelled", "done"].includes(m.state)) return null
    return {
      state: m.state,
      retries: m.state === "turn" && Number.isInteger(m.pinRetries) && m.pinRetries >= 0 && m.pinRetries < 100 ? m.pinRetries : -1,
      place: Number.isInteger(m.place) && m.place > 0 ? m.place : 0,
      token: typeof m.token === "string" ? m.token : ""
    }
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error
    return null
  }
}

function waiting(text, token) {
  try {
    var entries = JSON.parse(text)?.entries
    if (!Array.isArray(entries) || !token || !entries.some(e => e && e.token === token && e.state === "turn")) return []
    return entries.filter(e => e && e.state === "waiting" && !e.cancel_requested && !e.cancelled && e.token !== token)
      .map(e => String(e.requester || e.kind || "").replace(/[^a-zA-Z0-9 _./()+-]/g, " ").slice(0, 48))
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error
    return []
  }
}

function promptEvent(prompt, supplementary, required, configured) {
  if (!configured) return ""
  if (/touch the (device|fido)/i.test(supplementary) || /\bPIN\b/i.test(prompt)) return "key-cue"
  return required && /^password\s*:?\s*$/i.test(prompt) ? "key-fallback" : ""
}

function deviceCount(report) {
  var nodes = {}
  for (var line of report.split("\n")) {
    var node = /^\/dev\/(hidraw\d+): /.exec(line)
    if (node) nodes[node[1]] = true
  }
  return Object.keys(nodes).length
}

function hasCue(raw) {
  return raw.split("\n").some(line => /^\s*-?auth\s+.*\bpam_u2f\.so\s+(?:\S+\s+)*cue(?:\s|$)/.test(line.split("#")[0]))
}

function waitForKey(cued, expectsCue, count, queued) {
  if (queued) return true
  if (cued) return false
  return expectsCue || count < 1
}

function holders(text) {
  return text.split("\n").filter(line => /^\/dev\/hidraw\d+: holder PID [1-9]\d* \(polkit-agent-he\)$/.test(line))
}

function turnLabel(command, fallback) {
  var program = command.trim().split(/\s+/)[0]
  return program ? "Authorize running '" + program + "'" : fallback
}

if (typeof module !== "undefined") module.exports = { status, waiting, promptEvent, deviceCount, hasCue, waitForKey, holders, turnLabel, lockAction }

function lockAction(code, spoke, granted) {
  if (code === 1 || code === 2) return "show"
  if (code === 0 && !spoke && !granted) return "hold"
  return "cancel"
}
