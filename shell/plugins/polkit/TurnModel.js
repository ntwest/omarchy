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
  } catch (e) {
    return null
  }
}

function waiting(text, token) {
  try {
    var entries = JSON.parse(text).entries
    if (!Array.isArray(entries) || !token || !entries.some(e => e && e.token === token && e.state === "turn")) return []
    return entries.filter(e => e && e.state === "waiting" && !e.cancel_requested && !e.cancelled && e.token !== token)
      .map(e => String(e.requester || e.kind || "").replace(/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, " ").slice(0, 48))
  } catch (e) {
    return []
  }
}

function promptEvent(prompt, supplementary, required, configured) {
  if (!configured) return ""
  if (/touch the (device|fido)/i.test(supplementary) || /enter the pin/i.test(prompt)) return "key-cue"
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
  return raw.split("\n").some(line => /^\s*-?auth\s+.*\bpam_u2f\.so\s+.*\bcue\b/.test(line.split("#")[0]))
}

function waitForKey(cued, expectsCue, count, queued) {
  if (queued) return true
  if (cued) return false
  return expectsCue || count < 1
}

if (typeof module !== "undefined") module.exports = { status, waiting, promptEvent, deviceCount, hasCue, waitForKey }
