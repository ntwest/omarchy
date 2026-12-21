// Count distinct polkit waiters per device. A lock alone may belong to this prompt.
function keyQueues(report, requestSeconds) {
  var devices = {}, labels = {}, ages = {}
  for (var line of report.split("\n")) {
    var age = /^\/dev\/(hidraw\d+): helper PID ([1-9]\d*) age (\d+)s$/.exec(line)
    if (age) ages[age[1] + ":" + age[2]] = Number(age[3])
    var label = /^\/dev\/(hidraw\d+): ([A-Za-z0-9+_.() -]+) \(USB (\d+-\d+(?:\.\d+)*)\)$/.exec(line)
    if (label) labels[label[1]] = label[2].trim().slice(0, 28) + " (USB " + label[3] + ")"
    var match = /^\/dev\/(hidraw\d+): (holder|waiter|open) PID ([1-9]\d*) \(([^)]*)\)(?:, no visible flock for this process)?$/.exec(line)
    if (!match) continue
    var key = match[1]
    if (!devices[key]) devices[key] = { waiters: {}, openers: [] }
    var name = /^[A-Za-z0-9_.+-]{1,15}$/.test(match[4]) ? match[4] : "unknown"
    if (match[2] === "holder") {
      devices[key].holder = match[3]
      devices[key].owner = name
    } else if (match[2] === "open") {
      if (name !== "polkit-agent-he" && name !== "unknown") devices[key].openers.push(name)
    } else if (name === "polkit-agent-he") devices[key].waiters[match[3]] = true
  }
  var queues = [], notices = []
  for (var node of Object.keys(devices).sort()) {
    var device = devices[node]
    if (device.openers.length)
      notices.push({ label: labels[node] || node, open: device.openers.slice(0, 2).join(", ") })
    if (!device.holder) continue
    delete device.waiters[device.holder]
    var count = Object.keys(device.waiters).length
    if (count) queues.push({ node: node, label: labels[node] || node, count: count, owner: device.owner })
    else if (device.owner === "polkit-agent-he" && ages[node + ":" + device.holder] > requestSeconds + 1)
      queues.push({ label: labels[node] || node, older: true })
  }
  return queues.concat(notices)
}

function promptLooksFingerprint(text) {
  var s = String(text || "").toLowerCase()
  return s.indexOf("finger") !== -1 || s.indexOf("fprint") !== -1 || s.indexOf("swipe") !== -1
}

// pam_u2f's cue, sent only while a plugged-in key waits for its touch.
function promptLooksSecurityKey(text) {
  return /touch the (device|fido)/i.test(String(text || ""))
}

// A key's PIN must not be asked for as a password: a password typed there is
// spent as a failed PIN attempt, and a key locks itself after eight.
function promptLooksPin(text) {
  return /\bPIN\b/i.test(String(text || ""))
}

function fingerprintConfiguredFromPamConfig(raw) {
  // Fingerprint is available whenever pam_fprintd appears anywhere in the auth
  // stack — it need not be the first module. A clamshell gate (pam_exec) may
  // legitimately precede it to skip fingerprint while the lid is closed.
  var lines = String(raw || "").split("\n")
  for (var i = 0; i < lines.length; i++) {
    var line = lines[i].replace(/^\s+|\s+$/g, "")
    if (!line || line.charAt(0) === "#") continue
    if (!line.match(/^auth\s+/)) continue
    if (line.indexOf("pam_fprintd.so") !== -1) return true
  }
  return false
}

function securityKeyConfiguredFromPamConfig(raw) {
  return String(raw || "").split("\n").some(line => /^\s*-?auth\s+.*\bpam_u2f\.so(?:\s|$)/.test(line.split("#")[0]))
}

// pkexec's prompt, with its command line between a backtick and a quote. The
// line can hold quotes of its own, so it runs to the last one before " as".
var pkexecPrompt = /^Authentication is (?:needed|required) to run [`']([\s\S]+)[`'] as (?:the super user|user )/i

// The program a pkexec prompt asks to run, as its message names it; empty for
// any other prompt.
function promptProgram(message) {
  var match = String(message || "").match(pkexecPrompt)
  return match ? match[1] : ""
}

// pkexec's prompt cuts a command line longer than 80 bytes to its first 38
// and last 37, so one expected whole is cut the same way to match it. This
// counts characters, which are bytes for an ASCII command line.
function promptLine(line) {
  var text = String(line || "")
  return text.length > 80 ? text.slice(0, 38) + " ... " + text.slice(-37) : text
}

function matchesProgram(shown, want) {
  if (!shown || !want) return false
  if (want.charAt(0) === "/") return shown === want || shown === promptLine(want)
  var clean = want.replace(/^\.\//, "")
  var bare = "/" + clean
  if (shown.slice(-bare.length) === bare && shown.slice(0, shown.length - bare.length).indexOf(" ") === -1) return true
  if (shown.length !== 80 || shown.indexOf(" ... ") !== 38) return false
  var head = shown.slice(0, 38)
  var tail = shown.slice(-37)
  if (bare.length < 37 || tail !== bare.slice(-37)) return false
  var wantExe = "/" + clean.split(" ")[0]
  if (head.indexOf(" ") !== -1) return head.split(" ")[0].slice(-wantExe.length) === wantExe
  var lastSlash = head.lastIndexOf("/")
  return lastSlash !== -1 && wantExe.indexOf(head.slice(lastSlash)) === 0
}

// A label a command asked for its next prompt (omarchy.polkit expect), when
// this prompt is that one: pkexec running the program it named, before the
// label went stale. Empty otherwise.
function expectedLabel(message, expected, nowMs) {
  if (!expected || !expected.label || (!expected.id && nowMs >= expected.until)) return ""
  return matchesProgram(promptProgram(message), String(expected.program || "")) ? String(expected.label) : ""
}

function pendingReasons(entries, nowMs) {
  return entries.filter(entry => entry.id || entry.until > nowMs)
}

function queueReason(entries, program, label, nowMs) {
  var live = pendingReasons(entries, nowMs)
  if (!program || !label) return live
  return live.concat([{ program, label, since: nowMs, until: nowMs + 60000 }]).slice(-64)
}

function processRows(text) {
  try {
    var rows = JSON.parse(text)
    if (Array.isArray(rows)) return rows.filter(row => row && typeof row.program === "string"
      && typeof row.id === "string" && /^\d+:\d+$/.test(row.id) && Number.isFinite(row.started))
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error
  }
  return []
}

// Compare full argv here. The shortened prompt is only for matching a flow.
function matchingProcesses(entry, rows) {
  function bareMatch(full, bare) {
    if (!full.startsWith("/") || bare.startsWith("/")) return false
    var suffix = "/" + bare.replace(/^\.\//, "")
    return full.endsWith(suffix) && !full.slice(0, -suffix.length).includes(" ")
  }
  return rows.filter(row => row.program === entry.program
    || bareMatch(row.program, entry.program) || bareMatch(entry.program, row.program))
}

function refreshReasons(entries, rows, nowMs) {
  var live = []
  for (var entry of pendingReasons(entries, nowMs)) {
    var matches = matchingProcesses(entry, rows)
    if (!matches.length && !entry.id) {
      live.push(entry)
      continue
    }
    if (matches.length !== 1) continue
    var proc = matches[0]
    // Allow two clock ticks for the rounding of /proc/uptime and starttime.
    if (entry.id ? entry.id !== proc.id : proc.started < entry.since - 20) continue
    live.push(entry.id ? entry : { program: entry.program, label: entry.label, id: proc.id })
  }
  return live
}

function stillWaiting(entry, rows, message) {
  var shown = promptProgram(message)
  var matches = rows.filter(row => matchesProgram(shown, row.program))
  // The wrapper may retain a reason, but only its exec'd pkexec can show it.
  if (matches.length !== 1 || matches[0].waiting || matchingProcesses(entry, matches).length !== 1)
    return false
  var proc = matches[0]
  if (entry.id) return proc.id === entry.id
  // The prompt beat the first scan. Reject callers outside this request's
  // time window, allowing for /proc's clock resolution.
  return proc.started >= entry.since - 20 && proc.started <= entry.promptAt + 20
}

// Prompt order is not caller identity. Drop every ambiguous match together
// so a second identical prompt cannot inherit one of the discarded reasons.
function takeReason(entries, message, nowMs) {
  var remaining = []
  var reasons = []
  for (var entry of pendingReasons(entries, nowMs)) {
    var label = expectedLabel(message, entry, nowMs)
    if (label) reasons.push(entry)
    else remaining.push(entry)
  }
  var match = reasons.length === 1 ? reasons[0] : null
  return { remaining, check: match ? Object.assign({}, match, { promptAt: nowMs }) : null }
}

// Parse requester.py output ("<mark>\t<display name>\t<0|1>"); null otherwise.
function parseRequester(text) {
  var parts = String(text || "").trim().split("\t")
  if (parts.length < 2) return null
  var mark = parts[0]
  var name = parts[1].trim()
  if (!/^[a-z0-9-]+$/.test(mark) || name === "") return null
  return { mark: mark, name: name, light: parts[2] === "1" }
}

// Collapse line breaks and runs of whitespace so a multi-line command or
// message always fits on a single line in the pill above the password card.
function singleLine(text) {
  return String(text || "").replace(/\s+/g, " ").trim()
}

// A pkexec prompt names the agent it comes from, when that's known, while
// the command itself sits on the second line under it. The parts go in
// through functions, so a $ in a name stays as it is.
function authorizationLabel(message, tr, agentName) {
  var t = typeof tr === "function" ? tr : function(key, english) { return english }
  var text = String(message || "")
  var match = text.match(pkexecPrompt)
  if (match) {
    var name = singleLine(agentName)
    if (name !== "")
      return t("polkit.authorizeAgentCommand", "Authorize %1 to run command").replace("%1", function() { return name })
    return t("polkit.authorizeCommand", "Authorize running command")
  }
  var clean = singleLine(text)
  // udisks formatting a drive, named as udisks names it.
  match = clean.match(/^Authentication is required to format (.+)$/i)
  if (match) return t("polkit.authorizeFormatting", "Authorize formatting of %1").replace("%1", function() { return match[1] })
  // Fingerprint setup policy message, translated through the shell catalog.
  if (clean === "Set up fingerprint authentication")
    return t("fingerprint.authorize", "Set up fingerprint authentication")
  return clean
}

if (typeof module !== "undefined") {
  module.exports = {
    keyQueues,
    promptLooksFingerprint: promptLooksFingerprint,
    promptLooksSecurityKey: promptLooksSecurityKey,
    promptLooksPin: promptLooksPin,
    fingerprintConfiguredFromPamConfig: fingerprintConfiguredFromPamConfig,
    securityKeyConfiguredFromPamConfig: securityKeyConfiguredFromPamConfig,
    singleLine: singleLine,
    authorizationLabel: authorizationLabel,
    promptProgram: promptProgram,
    expectedLabel: expectedLabel,
    queueReason,
    takeReason,
    processRows,
    refreshReasons,
    stillWaiting,
    parseRequester: parseRequester
  }
}
