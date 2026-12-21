#!/bin/bash

set -euo pipefail

source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/base-test.sh"

run_node_test <<'JS'
const polkit = requireFromRoot('shell/plugins/polkit/PolkitModel.js')
const turns = requireFromRoot('shell/plugins/polkit/TurnModel.js')
assertEqual(turns.lockAction(2, false, false), "show", "indeterminate Hyprland reading follows host behavior")
assertEqual(turns.lockAction(0, false, false), "hold", "allow remote approval while locked")
assertEqual(turns.lockAction(0, true, false), "cancel", "no PAM conversation behind lock")
assertEqual(turns.lockAction(0, false, true), "cancel", "stop active turn on lock")
assertEqual(turns.turnLabel("/usr/bin/ls private.txt", "List files"), "Authorize running '/usr/bin/ls'", "link the program without putting arguments in the queue")
assert(turns.status('{"state":"turn","pinRetries":0}').retries === 0, 'zero retries is distinct from unknown')
assert(turns.status('{"state":"turn","pinRetries":"1"}').retries === -1, 'do not infer retries from strings')
assert(turns.status('{"state":"waiting","pinRetries":3}').retries === -1, 'waiting requests have no PIN count')
assert(!turns.status('bad json'), 'ignore broken companion messages')
const list = JSON.stringify({ entries: [
  { state: 'turn', token: 'auth-a' }, { state: 'waiting', requester: 'ssh' },
  { state: 'waiting', requester: 'cancelled', cancel_requested: true }
] })
assertEqual(turns.waiting(list, 'auth-a').join(), 'ssh', 'only live queued requests appear')
assert(!turns.waiting(list, 'auth-b').length, 'a previous queue cannot identify this prompt')
assertEqual(turns.promptEvent('Password:', '', true, true), 'key-fallback', 'track a password before a cue')
assertEqual(turns.promptEvent('Please enter the PIN:', '', true, true), 'key-cue', 'a PIN is a key interaction')
assertEqual(turns.promptEvent('Password:', '', true, false), '', 'ignore passwords without a configured key')
assert(turns.hasCue('-auth sufficient pam_u2f.so cue'), 'optional PAM auth can request a cue')
assert(!turns.hasCue('auth sufficient pam_u2f.so # cue'), 'a comment cannot promise a cue')
assert(turns.waitForKey(false, true, 1, false), 'registered hardware alone is not a touch request')
assert(turns.waitForKey(false, false, 0, false), 'no device does not show the key')
assert(!turns.waitForKey(false, false, 1, false), 'a no-cue stack still works with a connected key')
assert(!turns.waitForKey(true, true, -1, false), 'a real touch cue wins over slow discovery')
assert(turns.waitForKey(true, true, 1, true), 'a queued request cannot invite a touch')
assertEqual(turns.deviceCount('/dev/hidraw2: a\n/dev/hidraw2: b\n/dev/hidraw4: c'), 2, 'count each device only once')

const holder = '/dev/hidraw2: holder PID 101 (polkit-agent-he)'
const older = holder + '\n/dev/hidraw2: helper PID 101 age 31s'
assert(polkit.keyQueues(older, 1)[0].older, 'detect a helper older than this request without a waiter')
assert(!polkit.keyQueues(older, 30).length, 'allow for coarse process ages')
assert(!polkit.keyQueues(older.replace('101 age', '100 age'), 1).length, 'ignore another process age')
const waiter = '/dev/hidraw2: waiter PID 102 (polkit-agent-he)'
assertEqual(turns.holders([waiter, holder, holder.replace('polkit-agent-he', 'ssh')].join('\n')).join(), holder, 'only a polkit holder qualifies for a post-cancel check')
assert(polkit.keyQueues(waiter + '\n' + holder).length, 'an earlier polkit helper holds the same key')
assert(!polkit.keyQueues(holder).length, 'a single helper can be the current request')
assert(!polkit.keyQueues(holder + '\n' + waiter.replace('hidraw2', 'hidraw3')).length, 'separate keys do not contend')
const ssh = holder.replace("polkit-agent-he", "ssh")
const opener = '/dev/hidraw3: open PID 201 (browser), no visible flock for this process'
assert(polkit.keyQueues(opener)[0].open === 'browser', 'an open descriptor is advisory')
assert(!polkit.keyQueues(opener.replace('browser', 'polkit-agent-he')).length, 'ignore transient polkit opens')
assert(polkit.keyQueues([opener, holder, waiter].join('\n'))[0].count === 1, 'confirmed queues precede open descriptors')
assert(polkit.keyQueues(ssh + "\n" + waiter)[0].owner === "ssh", "show the process holding the key")
assert(!polkit.keyQueues(ssh + "\n" + waiter.replace("polkit-agent-he", "ssh")).length, "unrelated waiters do not trigger a polkit warning")
assert(polkit.keyQueues(ssh.replace("ssh", "<b>") + "\n" + waiter)[0].owner === "unknown", "unsafe names are hidden")
const pair = [holder, waiter, waiter, waiter.replace("102", "103")].join("\n")
assert(polkit.keyQueues(pair)[0].count === 2, "duplicate rows do not inflate the queue")
const labels = "/dev/hidraw2: YubiKey (USB 1-2)\n/dev/hidraw3: YubiKey (USB 1-4.1)"
const keys = polkit.keyQueues([pair, ssh.replace("hidraw2", "hidraw3"), waiter.replace("hidraw2", "hidraw3"), labels].join("\n"))
assert(keys[0].label === "YubiKey (USB 1-2)" && keys[0].count === 2 && keys[1].label === "YubiKey (USB 1-4.1)" && keys[1].count === 1, "identical products keep separate USB ports and queues")
assert(polkit.keyQueues(pair)[0].label === "hidraw2", "missing labels fall back to the device node")
assert(!polkit.keyQueues(holder + "\n" + waiter.replace("102", "101")).length, "a helper cannot block itself")

assert(polkit.promptLooksFingerprint('Swipe your finger'), 'polkit detects fingerprint prompts')
assert(polkit.promptLooksFingerprint('fprintd verification'), 'polkit detects fprint prompts')
assert(!polkit.promptLooksFingerprint('Password:'), 'polkit ignores password prompts')
for (const cue of ['Please touch the device.', 'Please touch the FIDO authenticator.'])
  assert(polkit.promptLooksSecurityKey(cue), `polkit detects the security key cue "${cue}"`)
assert(!polkit.promptLooksSecurityKey('Place your finger on the fingerprint reader'), 'a fingerprint prompt is not a security key cue')
assert(polkit.securityKeyConfiguredFromPamConfig('#%PAM-1.0\nauth sufficient pam_u2f.so cue\nauth include system-auth'), 'polkit detects a security key in a PAM config')
assert(!polkit.securityKeyConfiguredFromPamConfig('# auth sufficient pam_u2f.so cue'), 'polkit ignores a commented-out security key')
assert(polkit.promptLooksPin('Please enter the PIN: '), 'polkit detects a security key PIN prompt')
assert(!polkit.promptLooksPin('Password: '), 'a password prompt is not a PIN prompt')

assertEqual(
  polkit.authorizationLabel("Authentication is needed to run `/usr/bin/true' as the super user"),
  'Authorize running command',
  'polkit uses a heading for standard pkexec prompts while the command goes on line two'
)
assertEqual(
  polkit.authorizationLabel("Authentication is needed to run `/usr/bin/true' as the super user", undefined, 'Claude'),
  'Authorize Claude to run command',
  'polkit names the agent in the heading for pkexec prompts'
)
assertEqual(
  polkit.authorizationLabel("Authentication is needed to run `/usr/bin/true' as the super user", undefined, ''),
  'Authorize running command',
  'polkit falls back when no agent name is given'
)
assertEqual(
  polkit.authorizationLabel('Authentication is required to format Crucial X10 Pro (/dev/sda)'),
  'Authorize formatting of Crucial X10 Pro (/dev/sda)',
  'polkit says which drive udisks is formatting'
)
assertEqual(
  polkit.authorizationLabel('Authentication is required to change system settings'),
  'Authentication is required to change system settings',
  'polkit preserves custom authorization messages'
)
assertEqual(
  polkit.authorizationLabel('Set up fingerprint authentication', key => key === 'fingerprint.authorize' ? 'Opsæt fingeraftryksgodkendelse' : key),
  'Opsæt fingeraftryksgodkendelse',
  'polkit translates the fingerprint setup policy message through the shell catalog'
)
assertEqual(
  polkit.promptProgram('Set up fingerprint authentication'),
  '',
  'fingerprint setup policy message hides the command line'
)
const multilineSh = "Authentication is needed to run `/usr/bin/sh -c\nfor f in /sys/device ... [ -w \"$f\" ] && echo 1 > \"$f\"\ndone\n' as the super user"
assertEqual(
  polkit.authorizationLabel(multilineSh),
  'Authorize running command',
  'polkit keeps a single-line heading for multi-line pkexec commands'
)
assertEqual(
  polkit.authorizationLabel(multilineSh, undefined, 'Antigravity'),
  'Authorize Antigravity to run command',
  'polkit names the agent in the heading for multi-line pkexec commands'
)
assertEqual(
  polkit.authorizationLabel("Authentication is required\nto update\tfirmware\n"),
  'Authentication is required to update firmware',
  'polkit collapses embedded newlines in custom authorization messages'
)
assertEqual(
  polkit.promptProgram(multilineSh),
  "/usr/bin/sh -c\nfor f in /sys/device ... [ -w \"$f\" ] && echo 1 > \"$f\"\ndone\n",
  'promptProgram preserves raw newlines so requester matching stays exact'
)

// A command that knows what its pkexec is for labels the prompt for that
// program once, within its minute; any other prompt keeps its own.
const pacman = "Authentication is needed to run `/usr/bin/pacman' as the super user"
{
  const proc = { id: '54:193', started: 1050, program: '/usr/bin/pacman' }
  const reused = { ...proc, id: '54:200' }
  const start = polkit.queueReason([], 'pacman', 'Inspect packages', 1000)
  const scan = polkit.refreshReasons
  const wrapper = { ...proc, waiting: true }
  const held = scan(start, [wrapper], 2000)
  const delayed = polkit.takeReason(held, pacman, 121000).check
  assertEqual(delayed.label, 'Inspect packages', 'a wrapper waiting behind SSH keeps its reason')
  assert(!polkit.stillWaiting(delayed, [wrapper], pacman), 'the wrapper itself cannot label a prompt')
  assert(polkit.stillWaiting(delayed, [proc], pacman), 'exec preserves the identity across the handoff')
  assert(!polkit.stillWaiting(delayed, [reused], pacman), 'a replacement cannot claim a queued reason')
  assertEqual(scan(held, [], 3000).length, 0, 'cancelled wrapper drops its reason')
  assertEqual(scan(start, [], 61000).length, 0, 'an orphan still expires in one minute')
  assertEqual(scan(start, [{...proc, started: 500}], 2000).length, 0, 'ignore a process older than expect')
  assertEqual(scan(start, [proc, reused], 2000).length, 0, 'two identical processes cannot claim a reason')
  let waiting = start
  for (let t = 2000; t <= 121000; t += 1000) waiting = scan(waiting, [proc], t)
  const result = polkit.takeReason(waiting, pacman, 121100)
  const fast = polkit.takeReason(start, pacman, 1100).check
  assert(polkit.stillWaiting(fast, [proc], pacman), 'a fast prompt checks the process before displaying a reason')
  assert(!polkit.stillWaiting(fast, [], pacman), 'missing caller never gets a reason')
  assert(!polkit.stillWaiting(fast, [proc, reused], pacman), 'fast prompts reject simultaneous identical callers')
  assert(!polkit.stillWaiting(fast, [{...proc, started: 500}], pacman), 'ignore a caller started before expect')
  assert(!polkit.stillWaiting(fast, [{...proc, started: 1200}], pacman), 'ignore a caller started after the prompt')
  assertEqual(result.check.label, 'Inspect packages', 'two minutes in a live queue retain the reason')
  assert(polkit.stillWaiting(result.check, [proc], pacman), 'same PID and start time verify the flow')
  assert(!polkit.stillWaiting(result.check, [reused], pacman), 'PID reuse before display fails verification')
  assert(!polkit.stillWaiting(result.check, [proc, reused], pacman), 'another matching process makes display ambiguous')
  assertEqual(scan(waiting, [], 121200).length, 0, 'a cancelled process loses its reason')
  assertEqual(scan(waiting, [reused], 121200).length, 0, 'a replacement process cannot inherit the reason')
  assertEqual(polkit.processRows('garbage').length, 0, 'invalid process output cannot authorize a label')
}
{
  const first = polkit.queueReason([], 'pacman', 'Install packages', 0)
  const both = polkit.queueReason(first, '/usr/bin/true', 'Check access', 100)
  const other = polkit.takeReason(both, "Authentication is needed to run `/usr/bin/true' as the super user", 200)
  assertEqual(other.check.label, 'Check access', 'a later reason can be consumed first')
  assertEqual(polkit.takeReason(other.remaining, pacman, 300).check.label, 'Install packages', 'the earlier reason survives')
  const expired = polkit.takeReason(both, pacman, 60000)
  assertEqual(expired.check, null, 'expire after exactly one minute')
  assertEqual(expired.remaining.length, 1, 'each reason expires independently')
  const duplicate = polkit.queueReason(both, '/usr/bin/pacman', 'Another agent', 200)
  const ambiguous = polkit.takeReason(duplicate, pacman, 300)
  assertEqual(ambiguous.check, null, 'never guess between matching agents')
  assertEqual(ambiguous.remaining.length, 1, 'preserve only unrelated reasons')
  assertEqual(polkit.takeReason(ambiguous.remaining, pacman, 400).check, null, 'no ambiguous reason leaks to another request')
}
const expected = { program: '/usr/bin/pacman', label: 'Authorize installing ChatGPT Desktop', until: 1000 }
assertEqual(polkit.expectedLabel(pacman, expected, 500), 'Authorize installing ChatGPT Desktop', 'a prompt for the program a command expected says what it asked')
assertEqual(polkit.expectedLabel("Authentication is needed to run `/usr/bin/true' as the super user", expected, 500), '', 'a prompt for another program keeps its own label')
assertEqual(polkit.expectedLabel('Authentication is required to change system settings', expected, 500), '', 'a prompt that names no program keeps its own label')
assertEqual(polkit.expectedLabel(pacman, expected, 1001), '', 'a label not used within its minute is dropped')
assertEqual(polkit.expectedLabel(pacman, null, 500), '', 'with nothing expected a prompt keeps its own label')
const longLine = '/usr/bin/pacman -S --noconfirm valkey redis-cli sidekiq-dashboard postgresql-libs'
const cutPrompt = "Authentication is needed to run `" + longLine.slice(0, 38) + ' ... ' + longLine.slice(-37) + "' as the super user"
assertEqual(polkit.expectedLabel(cutPrompt, { program: longLine, label: 'Claude needs to install Valkey', until: 1000 }, 500), 'Claude needs to install Valkey', 'a long command line expected whole matches the prompt that cuts it')
assertEqual(polkit.expectedLabel("Authentication is needed to run `/usr/bin/pacman -S valkey' as the super user", { program: 'pacman -S valkey', label: 'Install Valkey', until: 1000 }, 500), 'Install Valkey', 'a bare program name matches the resolved path in the prompt')
assertEqual(polkit.expectedLabel("Authentication is needed to run `/usr/bin/unpacman -S valkey' as the super user", { program: 'pacman -S valkey', label: 'Install Valkey', until: 1000 }, 500), '', 'a bare program name does not match a different program suffix')
assertEqual(polkit.expectedLabel("Authentication is needed to run `/usr/bin/echo /usr/bin/pacman -S valkey' as the super user", { program: 'pacman -S valkey', label: 'Install Valkey', until: 1000 }, 500), '', 'a bare program name does not match when appearing inside arguments')
const longExe = '/usr/share/omarchy/bin/omarchy-setup-security-fingerprint-enroll enroll right-index-finger'
const cutExePrompt = "Authentication is needed to run `" + longExe.slice(0, 38) + ' ... ' + longExe.slice(-37) + "' as the super user"
assertEqual(
  polkit.expectedLabel(cutExePrompt, { program: 'omarchy-setup-security-fingerprint-enroll enroll right-index-finger', label: 'Set up fingerprint authentication', until: 1000 }, 500),
  'Set up fingerprint authentication',
  'a bare program name matches even when pkexec cuts inside the executable name'
)
const badPrefixExe = '/usr/share/omarchy/bin/unomarchy-setup-security-fingerprint-enroll enroll right-index-finger'
const cutBadPrefixPrompt = "Authentication is needed to run `" + badPrefixExe.slice(0, 38) + ' ... ' + badPrefixExe.slice(-37) + "' as the super user"
assertEqual(
  polkit.expectedLabel(cutBadPrefixPrompt, { program: 'omarchy-setup-security-fingerprint-enroll enroll right-index-finger', label: 'Set up fingerprint authentication', until: 1000 }, 500),
  '',
  'a bare program name cut inside the executable still rejects a different program prefix'
)
assertEqual(polkit.promptProgram(pacman), '/usr/bin/pacman', 'a pkexec prompt names the program it runs, which a label never hides')
assertEqual(polkit.promptProgram("Authentication is needed to run `/usr/bin/sh -c echo it's' as the super user"), "/usr/bin/sh -c echo it's", 'a command line holding a quote is read up to the quote that closes it')
assertEqual(JSON.stringify(polkit.parseRequester('claude\tClaude\t0\n')), JSON.stringify({ mark: 'claude', name: 'Claude', light: false }), 'parseRequester reads mark, display name, and light flag')
assertEqual(JSON.stringify(polkit.parseRequester('codex\tCodex\t1\n')), JSON.stringify({ mark: 'codex', name: 'Codex', light: true }), 'parseRequester preserves the light-variant flag')
assertEqual(polkit.parseRequester('../../x\tBad\t0'), null, 'a mark is a file name in the agents plugin, never a path')
assertEqual(polkit.parseRequester(''), null, 'empty requester output yields null')

assert(
  polkit.fingerprintConfiguredFromPamConfig(`
# comment
auth sufficient pam_fprintd.so
auth include system-auth
`),
  'polkit detects fingerprint in a PAM config'
)
assert(
  polkit.fingerprintConfiguredFromPamConfig(`
auth [success=1 default=ignore] pam_exec.so quiet /usr/bin/omarchy-hw-laptop-closed
auth sufficient pam_fprintd.so
auth required pam_unix.so
`),
  'polkit detects fingerprint even behind a clamshell gate'
)
assert(
  !polkit.fingerprintConfiguredFromPamConfig(`
account include system-auth
auth include system-auth
auth required pam_unix.so
`),
  'polkit reports no fingerprint when pam_fprintd is absent'
)
assert(
  !polkit.securityKeyConfiguredFromPamConfig(`
account required pam_u2f.so
auth include system-auth
`),
  'polkit looks for a security key only in the PAM auth stack'
)
assert(
  polkit.securityKeyConfiguredFromPamConfig(`
auth [success=1 default=ignore] pam_exec.so quiet /usr/bin/omarchy-hw-laptop-closed
auth sufficient pam_u2f.so cue
auth required pam_unix.so
`),
  'polkit detects a security key behind a clamshell gate'
)

// Auth completion, drive unlock completion, and Escape must drop the
// exclusive-focus overlay immediately instead of holding it behind a timer.
const fs = require('fs')
const vm = require('vm')
const agentSource = fs.readFileSync(path.join(root, 'shell/plugins/polkit/PolkitAgent.qml'), 'utf8')
const dialogExpr = agentSource.match(/readonly property bool dialogVisible:\s*([^\n]+)/)[1]
const labelProgramExpr = agentSource.match(/readonly property string labelProgram:\s*([^\n]+)/)[1]
const extractFn = (name, required = true) => {
  const m = agentSource.match(new RegExp(`^( *)function ${name}\\([^)]*\\)\\s*\\{([\\s\\S]*?)\\n\\1\\}`, 'm'))
  if (!m) {
    if (required) throw new Error('missing function ' + name)
    return ''
  }
  return m[0]
}
const agentProperty = name => agentSource.match(new RegExp(`readonly property \\w+ ${name}:\\s*([^\\n]+)`))[1]
const activeHandler = agentSource.match(/onIsActiveChanged:\s*\{([\s\S]*?)\n    \}/)[1]
const succeededBody = agentSource.match(/function onAuthenticationSucceeded\(\)\s*\{([\s\S]*?)\n    \}/)[0]
const cancelledBody = agentSource.match(/function onAuthenticationRequestCancelled\(\)\s*\{([\s\S]*?)\n    \}/)[0]

const makeScope = () => {
  let cancelled = 0
  const scope = {
    begunFlow: null,
    inputGuard: { restart: () => {}, running: false },
    errorTimer: { stop: () => {} },
    queued: false,
    turn: null,
    rememberCancellation: () => {},
    coordinate: false,
    polkitAgent: { isActive: true, flow: { message: '', cancelAuthenticationRequest: () => { cancelled += 1 } } },
    closing: false,
    dismissed: false,
    closeTimer: { stop: () => {}, restart: () => {} },
    requesterTimeout: { stop: () => {}, restart: () => {} },
    driveDevice: '',
    driveLabel: '',
    driveQueue: [],
    submitted: true,
    cancelRevealed: false,
    pointerGate: { reset: () => {} },
    currentMessage: 'auth',
    currentLabel: 'label',
    currentAgent: { mark: 'claude', name: 'Claude', light: false },
    requesterPending: false,
    requestSerial: 0,
    expected: [],
    flowLabels: new WeakMap(),
    PolkitModel: polkit,
    findRequester: () => {},
    currentPrompt: 'Password:',
    currentSupplementary: '',
    responseRequired: true,
    responseVisible: false,
    failed: false,
    errorFlash: false,
    passwordInput: { text: 'secret' },
    I18n: { t: key => key === 'polkit.unlockDrive' ? 'Unlock %1' : key },
    refreshLidState: () => {},
    triggerFailureFeedback: () => {},
    refocus: () => {},
    Qt: { callLater: () => {} },
    get cancelledCount() { return cancelled },
  }
  scope.root = scope
  vm.createContext(scope)
  vm.runInContext([
    extractFn('authorizationLabel'),
    extractFn('hideCancel'),
    extractFn('clearRequester'),
    extractFn('resetSnapshot'),
    extractFn('syncFromFlow'),
    extractFn('nextDrive'),
    extractFn('beginDrive'),
    extractFn('driveChecked'),
    extractFn('dismissPolkit', false),
    extractFn('beginFlow'),
    extractFn('startTurn'),
    extractFn('cancelSession'),
    extractFn('cancelRequest'),
    succeededBody,
    cancelledBody,
    `function onAgentActiveChanged(isActive) { ${activeHandler} }`,
  ].filter(Boolean).join('\n'), scope)
  scope.isDialogVisible = () => vm.runInContext(`(${dialogExpr})`, scope)
  scope.getLabelProgram = () => vm.runInContext(`(${labelProgramExpr})`, scope)
  return scope
}

{
  const s = makeScope()
  const events = []
  const other = {
    flow: { cancelAuthenticationRequest() { events.push('flow') } },
    send(word) { events.push(word); this.cancelSent = true },
  }
  s.cancelSession(other)
  s.cancelSession(other)
  assertEqual(events.join(), 'cancel,flow', 'cancel the hidden request once, notifying its companion first')
  assertEqual(s.cancelledCount, 0, 'a hidden cancellation never cancels the visible request')
  assert(s.isDialogVisible(), 'the active card survives a background cancellation')
}

{
  const s = makeScope()
  assert(s.isDialogVisible(), 'polkit dialog is visible while active')
  s.cancelRequest()
  assert(!s.isDialogVisible(), 'cancelling polkit hides the overlay immediately even while polkitd is still active')
  assertEqual(s.cancelledCount, 1, 'cancelling polkit forwards cancellation to the flow')
  s.beginFlow()
  assert(s.isDialogVisible(), 'a subsequent polkit request shows the dialog again')
}
{
  // Quickshell sets isActive before emitting authenticationRequestStarted;
  // syncing on isActive must not consume expected before beginFlow takes it.
  const s = makeScope()
  s.currentLabel = ''
  s.polkitAgent.flow.message = pacman
  s.expected = polkit.queueReason([], '/usr/bin/pacman', 'Install Valkey', Date.now())
  let check
  s.reasonCheck = { createObject: (_, args) => { check = args } }
  s.onAgentActiveChanged(true)
  s.beginFlow()
  assertEqual(s.currentLabel, '', 'no reason appears before process verification')
  assertEqual(check.entry.label, 'Install Valkey', 'beginFlow checks the pending reason after isActive fires first')
  s.flowLabels.set(check.request, check.entry.label)
  assertEqual(s.expected.length, 0, 'consuming an expected label clears it for subsequent requests')
  s.expected = polkit.queueReason([], 'pacman', 'New request', Date.now())
  s.begunFlow = null
  s.beginFlow()
  assertEqual(s.currentLabel, 'Install Valkey', 'a returning flow keeps its own reason')
  assertEqual(s.expected.length, 1, 'a returning flow does not consume the next reason')
}
{
  const s = makeScope()
  s.onAuthenticationSucceeded()
  assert(!s.isDialogVisible(), 'successful polkit auth hides the overlay immediately')
}
{
  const s = makeScope()
  s.onAuthenticationRequestCancelled()
  assert(!s.isDialogVisible(), 'remote polkit cancellation hides the overlay immediately')
}
{
  // Completing polkit with a queued drive advances to the drive prompt right
  // away and keeps it intact when polkitd finishes tearing down its flow.
  const s = makeScope()
  s.driveQueue = [{ device: '/dev/sdb1', label: 'Backup' }]
  s.cancelRequest()
  assert(s.isDialogVisible(), 'queued drive takes over immediately after polkit is cancelled')
  assertEqual(s.driveDevice, '/dev/sdb1', 'queued drive becomes active right away')
  s.onAuthenticationRequestCancelled()
  s.polkitAgent.isActive = false
  s.onAgentActiveChanged(false)
  assertEqual(s.driveDevice, '/dev/sdb1', 'delayed polkit teardown does not clear the active drive prompt')
  assertEqual(s.currentLabel, 'Unlock Backup', 'delayed polkit teardown preserves the drive label')
  s.driveChecked('/dev/sdb1', 0, '')
  assert(!s.isDialogVisible(), 'successful drive unlock hides the overlay immediately')
}
{
  // Multi-line labels and commands collapse to a single line in the pill,
  // and whitespace-only messages fall back to the default prompt.
  const s = makeScope()
  s.currentLabel = 'Apply\nGPU   workaround'
  s.currentMessage = multilineSh
  assertEqual(s.authorizationLabel(multilineSh), 'Apply GPU workaround', 'agent authorizationLabel flattens multi-line custom labels')
  assertEqual(
    s.getLabelProgram(),
    '/usr/bin/sh -c for f in /sys/device ... [ -w "$f" ] && echo 1 > "$f" done',
    'agent labelProgram flattens multi-line commands for display'
  )
  s.currentLabel = ''
  assertEqual(
    s.getLabelProgram(),
    '/usr/bin/sh -c for f in /sys/device ... [ -w "$f" ] && echo 1 > "$f" done',
    'unlabelled pkexec prompt still shows its command on the second line'
  )
  s.currentMessage = 'Authentication is required to format Crucial X10 Pro (/dev/sda)'
  assertEqual(s.getLabelProgram(), '', 'non-pkexec prompts leave the second line empty')
  s.currentLabel = '   \n  '
  assertEqual(s.authorizationLabel('  \n\t '), 'polkit.authenticationNeeded', 'whitespace-only label and message fall back to default authentication prompt')
}
{
  // Revealing the Cancel pill on one prompt never leaks into the next prompt
  // (whether advancing to a queued drive or preempting a drive with polkit).
  const s = makeScope()
  s.cancelRevealed = true
  s.driveQueue = [{ device: '/dev/sdb1', label: 'Backup' }]
  s.cancelRequest()
  assertEqual(s.cancelRevealed, false, 'cancelling polkit resets cancelRevealed before advancing to a queued drive')
  s.cancelRevealed = true
  s.beginFlow()
  assertEqual(s.cancelRevealed, false, 'preempting an active drive prompt with polkit resets cancelRevealed')
}
{
  // A security key takes the dialog the way a fingerprint reader does: the
  // key icon and no password field while PAM waits for a touch, after a PIN
  // too, and the password field the moment PAM asks for a password.
  const makeTouchScope = values => {
    const s = makeScope()
    Object.assign(s, {
      fingerprintConfigured: false,
      securityKeyConfigured: true,
      laptopClosed: false,
      submitted: false,
      responseRequired: false,
      currentPrompt: '',
      keyCatcher: { forceActiveFocus: () => {} },
      driveDevice: '',
    }, values)
    for (const name of ['dialogVisible', 'fingerprintReady', 'securityKeyCued', 'securityKeyMode', 'touchMode']) {
      const expr = agentProperty(name)
      Object.defineProperty(s, name, { get: () => vm.runInContext(`(${expr})`, s) })
    }
    const flow = s.polkitAgent.flow
    flow.submitted = []
    flow.submit = text => { flow.submitted.push(text) }
    vm.runInContext([extractFn('submitResponse'), extractFn('onSupplementaryMessageChanged')].join('\n'), s)
    // PAM moves on: set what the flow now shows and signal it as Quickshell does.
    s.pam = ({ prompt = '', supplementary = '', responseRequired = false }) => {
      Object.assign(flow, { inputPrompt: prompt, supplementaryMessage: supplementary, isResponseRequired: responseRequired })
      if (supplementary !== s.currentSupplementary) s.onSupplementaryMessageChanged()
      else s.syncFromFlow()
    }
    s.type = text => {
      s.passwordInput.text = text
      s.submitResponse()
    }
    return s
  }
  const touchCue = 'Please touch the device.'

  const guarded = makeTouchScope({ inputGuard: { running: true } })
  guarded.pam({ prompt: 'PIN: ', responseRequired: true })
  guarded.type('stale')
  assert(!guarded.polkitAgent.flow.submitted.length, 'a replacement card rejects input from the previous request')
  guarded.inputGuard.running = false
  guarded.queued = true
  guarded.type('queued')
  assert(!guarded.polkitAgent.flow.submitted.length, 'queued turns cannot submit')

  let s = makeTouchScope({})
  assert(s.touchMode && s.securityKeyMode, 'a security key without a reader shows the key from the start')

  s = makeTouchScope({})
  s.pam({ prompt: 'Password: ', responseRequired: true })
  assert(!s.touchMode, 'the password field replaces the key when PAM asks for a password')
  s.type('hunter2')
  assert(s.submitted && !s.touchMode, 'a submitted password stays on "Checking..." instead of bringing the key back')

  s = makeTouchScope({})
  s.pam({ prompt: 'Please enter the PIN: ', responseRequired: true })
  assert(!s.touchMode, 'a PIN prompt shows the field')
  s.type('123456')
  assert(s.submitted && !s.touchMode, 'a submitted PIN waits on "Checking..." until the key cues')
  s.pam({ supplementary: touchCue })
  assert(!s.submitted && s.touchMode && s.securityKeyMode, 'the key comes back after a PIN once pam_u2f cues for the touch')
  assertEqual(s.passwordInput.text, '', 'the key taking over leaves nothing in the hidden field')

  // On a later attempt the cue is unchanged, so no change is signaled after the PIN.
  s.pam({ prompt: 'Please enter the PIN: ', supplementary: touchCue, responseRequired: true })
  assert(!s.touchMode, 'a second PIN prompt shows the field again')
  s.type('123456')
  s.pam({ supplementary: touchCue })
  assert(!s.submitted && s.touchMode, 'the key comes back after a second PIN though its cue did not change')

  s = makeTouchScope({ fingerprintConfigured: true })
  assert(s.touchMode && !s.securityKeyMode, 'with both enrolled, the fingerprint shows until pam_u2f cues')
  s.pam({ supplementary: touchCue })
  assert(s.touchMode && s.securityKeyMode, 'with both enrolled, the key shows once pam_u2f cues for its touch')

  s = makeTouchScope({ fingerprintConfigured: true, laptopClosed: true })
  assert(s.touchMode && s.securityKeyMode, 'with the lid shut, the key shows from the start though a reader is enrolled')
}
JS

# requester.py finds the agent a pkexec prompt comes from in OMARCHY_PROC_ROOT:
# this user's pkexec running the prompt's command line, then up its parents.
uid=$(id -u)
proc_dir=$(mktemp -d)
trap 'rm -rf "$proc_dir"' EXIT

fake_process() { # pid ppid comm uid [arguments...]
  local pid=$1 ppid=$2 comm=$3 owner=$4
  shift 4
  mkdir -p "$proc_dir/$pid"
  printf '%s\n' "$comm" >"$proc_dir/$pid/comm"
  printf '%s (%s) S %s 0 0\n' "$pid" "$comm" "$ppid" >"$proc_dir/$pid/stat"
  printf 'Name:\t%s\nUid:\t%s\t0\t0\t0\n' "$comm" "$owner" >"$proc_dir/$pid/status"
  printf '%s\0' "$comm" "$@" >"$proc_dir/$pid/cmdline"
  : >"$proc_dir/$pid/environ"
}

requester() {
  OMARCHY_PROC_ROOT="$proc_dir" python3 "$ROOT/shell/plugins/polkit/requester.py" "$1"
}

long=(/usr/bin/pacman -S --noconfirm valkey redis-cli sidekiq-dashboard postgresql-libs)
fake_process 100 1 claude "$uid"
fake_process 101 100 bash "$uid"
fake_process 102 101 pkexec "$uid" --disable-internal-agent "${long[@]}"
shown="${long[*]}"
shown="${shown:0:38} ... ${shown: -37}"
[[ $(requester "$shown") == $'claude\tClaude\t0' ]] || fail "polkit names the agent a pkexec runs under, its command line cut as the prompt cuts it"
pass "polkit names the agent a pkexec runs under, its command line cut as the prompt cuts it"

rm -rf "${proc_dir:?}"/*
fake_process 100 1 foot "$uid"
fake_process 101 100 bash "$uid"
fake_process 102 101 pkexec "$uid" /usr/bin/true
[[ -z $(requester /usr/bin/true) ]] || fail "polkit names no agent for a pkexec from a terminal"
pass "polkit names no agent for a pkexec from a terminal"

rm -rf "${proc_dir:?}"/*
fake_process 100 1 claude "$uid"
fake_process 101 100 pkexec "$uid" /usr/bin/pacman -Syu
[[ -z $(requester "/usr/bin/rm -rf /srv") ]] || fail "polkit names no agent when no pkexec runs the prompt's command line"
pass "polkit names no agent when no pkexec runs the prompt's command line"

rm -rf "${proc_dir:?}"/*
fake_process 100 1 node "$uid"
fake_process 101 100 bash "$uid"
printf 'PATH=/usr/bin\0CLAUDECODE=1\0' >"$proc_dir/101/environ"
fake_process 102 101 pkexec "$uid" true
[[ $(requester /usr/local/bin/true) == $'claude\tClaude\t0' ]] || fail "polkit knows Claude Code by its environment, and a program given by name by the end of the line"
pass "polkit knows Claude Code by its environment, and a program given by name by the end of the line"
[[ -z $(requester "/usr/bin/echo /usr/local/bin/true") ]] || fail "polkit does not match a bare program name when it appears in arguments"
pass "polkit does not match a bare program name when it appears in arguments"

rm -rf "${proc_dir:?}"/*
fake_process 100 1 node "$uid" /usr/bin/copilot --stdio
fake_process 101 100 pkexec "$uid" -- /usr/bin/true
[[ $(requester /usr/bin/true) == $'copilot\tCopilot\t1' ]] || fail "polkit recognizes interpreter-wrapped agents and pkexec -- separator"
pass "polkit recognizes interpreter-wrapped agents and pkexec -- separator"

rm -rf "${proc_dir:?}"/*
fake_process 100 1 bash "$uid"
printf 'ANTIGRAVITY_AGENT=1\0' >"$proc_dir/100/environ"
fake_process 101 100 pkexec "$uid" /usr/bin/true
[[ $(requester /usr/bin/true) == $'agy\tAntigravity\t1' ]] || fail "polkit recognizes Antigravity from its environment"
pass "polkit recognizes Antigravity from its environment"

rm -rf "${proc_dir:?}"/*
fake_process 100 1 claude "$uid"
fake_process 101 100 pkexec "$uid" /usr/bin/true
fake_process 200 1 codex "$uid"
fake_process 201 200 pkexec "$uid" /usr/bin/pacman -Syu
fake_process 300 1 grok 4242
fake_process 301 300 pkexec 4242 /usr/bin/pacman -Syu
[[ $(requester "/usr/bin/pacman -Syu") == $'codex\tCodex\t1' ]] || fail "polkit picks the pkexec that runs the prompt's command line, of this user"
pass "polkit picks the pkexec that runs the prompt's command line, of this user"

rm -rf "${proc_dir:?}"/*
fake_process 100 1 claude "$uid"
fake_process 101 100 pkexec "$uid" /usr/bin/true
fake_process 200 1 foot "$uid"
fake_process 201 200 pkexec "$uid" /usr/bin/true
[[ -z $(requester /usr/bin/true) ]] || fail "polkit names no agent when two waiting pkexecs disagree"
pass "polkit names no agent when two waiting pkexecs disagree"

rm -rf "${proc_dir:?}"/*
multiline_script=$'for f in /sys/devices/system/cpu/cpu*/cpufreq/boost; do\n  [ -w "$f" ] && echo 1 > "$f"\ndone'
fake_process 100 1 agy "$uid"
fake_process 101 100 pkexec "$uid" /usr/bin/sh -c "$multiline_script"
multiline_raw="/usr/bin/sh -c $multiline_script"
multiline_shown="${multiline_raw:0:38} ... ${multiline_raw: -37}"
[[ $(requester "$multiline_shown") == $'agy\tAntigravity\t1' ]] || fail "polkit still recognizes the agent behind a multi-line pkexec command"
pass "polkit still recognizes the agent behind a multi-line pkexec command"
