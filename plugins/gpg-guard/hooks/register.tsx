// GPG Guard as a Claude Code mod.
//
// - `GPG 🔓` / `GPG 🔒` at the bottom right of the prompt: whether gpg-agent has your signing
//   key's passphrase cached.
// - A Bash call that would sign (git commit with commit.gpgsign, git tag -s, …) while the key
//   is locked never reaches pinentry on Claude's terminal: under herdr, tmux or Rex a pane
//   opens below, pinentry asks there, and the command runs once the key is unlocked. Elsewhere, or
//   if you cancel, the call is refused with a message telling Claude why.
// - /gpg-unlock unlocks ahead of time; /gpg-lock forgets the cached passphrases.
import { atom, read, update } from 'claude-code'
import type { EngineInterface, Register, RenderNode } from 'claude-code'

import {
  CONFIG_REGEXP, DONE, label, lockState, parseGitConfig, parseKeyinfo, signingGrips,
  unlockLine, wouldSign
} from '../src/gpg.js'
import type { SigningConfig } from '../src/gpg.js'
import type { LockState } from '../types'

type $ = EngineInterface
type Probe = { state: LockState; config: SigningConfig; grips: string[] }

const current = atom({ plugin: 'gpg-guard', key: 'state' } as const, 'unknown' as LockState)

// Between the label and whatever is drawn beside it in the footer (sub-meter uses the same)
const SEPARATOR = ' · '

/** Whether a drawing shows nothing: no node, blank text, or an engine node with no mode label. */
function isBlank (node: RenderNode | undefined): boolean {
  if (node === undefined || node === null) return true
  if (typeof node === 'string') return node.trim() === ''
  if (node.type === 'engine') return true
  return (node.type === 'Box' || node.type === 'Text') && (node.children ?? []).every(isBlank)
}

const REFRESH_MS = 30_000
const UNLOCK_TIMEOUT_MS = 120_000
const MENTIONS_GPG = /\b(git|gpg|gpg-connect-agent|gpgconf)\b/

async function run ($: $, argv: string[], timeoutMs = 10_000) {
  try {
    return await $.process.run(argv, { timeoutMs })
  } catch {
    return null
  }
}

async function readConfig ($: $): Promise<SigningConfig> {
  // With scopes, so a gpg program named by the repository itself is never run
  const res = await run($, ['git', 'config', '--show-scope', '--get-regexp', CONFIG_REGEXP])
  return parseGitConfig(res?.stdout ?? '')
}

async function cacheState ($: $, grips: string[]): Promise<LockState> {
  if (grips.length === 0) return 'unknown'
  const res = await run($, ['gpg-connect-agent', 'keyinfo --list', '/bye'])
  return res?.exitCode === 0 ? lockState(grips, parseKeyinfo(res.stdout)) : 'unknown'
}

async function probe ($: $): Promise<Probe> {
  const config = await readConfig($)
  if (!config.isOpenpgp) return { state: 'off', config, grips: [] }
  const argv = [config.program, '--batch', '--with-colons', '--with-keygrip', '--list-secret-keys']
  if (config.key) argv.push('--', config.key)
  const res = await run($, argv)
  const grips = res?.exitCode === 0 ? signingGrips(res.stdout) : []
  return { state: await cacheState($, grips), config, grips }
}

// The write redraws the footer only when the state changed
async function show ($: $, state: LockState) {
  if ((await read($, current)) !== state) await update($, current, () => state)
}

async function refresh ($: $): Promise<Probe> {
  const found = await probe($)
  await show($, found.state)
  return found
}

// For the timer and after a command: a failure here must never unload the guard
function refreshLater ($: $) {
  void refresh($).catch(() => {})
}

type Unlock = { state: LockState; reason?: 'no-multiplexer' | 'no-pane' | 'unsafe-config' | 'cancelled' | 'timeout' }

// A terminal multiplexer that can open a pane beside Claude Code's for pinentry.
type Host = {
  name: string
  // Opens a focused pane that runs `line` and closes once it is done; its id, or undefined
  open: (line: string) => Promise<string | undefined>
  // Waits about a second: 'done' once the unlock line finished, 'gone' once the pane closed
  wait: (pane: string) => Promise<'done' | 'gone' | 'pending'>
  close: (pane: string) => Promise<void>
}

// Found by the variables each sets in the panes it runs. Rex comes last: it is a terminal app, so
// herdr or tmux running inside it is the one that owns Claude Code's pane.
async function findHost ($: $): Promise<Host | undefined> {
  const herdrPane = await $.env.get('HERDR_PANE_ID')
  if (herdrPane) {
    const herdr = (await $.env.get('HERDR_BIN_PATH')) ?? 'herdr'
    return {
      name: 'herdr',
      async open (line) {
        const split = await run($, [herdr, 'pane', 'split', '--pane', herdrPane, '--direction', 'down', '--focus'])
        let pane: string | undefined
        try {
          pane = JSON.parse(split?.stdout ?? '').result?.pane?.pane_id
        } catch {}
        // `exit`: the pane's shell ends with gpg, so a passphrase typed late never lands in a shell
        if (pane) await run($, [herdr, 'pane', 'run', pane, `${line}; exit`])
        return pane
      },
      async wait (pane) {
        // wait-output doubles as the poll's sleep
        const done = await run($, [herdr, 'pane', 'wait-output', pane, '--regex', DONE, '--timeout', '1500'], 5_000)
        if (done?.exitCode === 0) return 'done'
        const alive = await run($, [herdr, 'pane', 'get', pane])
        return alive?.exitCode === 0 ? 'pending' : 'gone'
      },
      async close (pane) {
        await run($, [herdr, 'pane', 'close', pane])
      }
    }
  }

  const tmuxPane = await $.env.get('TMUX_PANE')
  if (tmuxPane && (await $.env.get('TMUX'))) {
    return {
      name: 'tmux',
      async open (line) {
        // The pane runs the line itself and closes when it exits
        const split = await run($, ['tmux', 'split-window', '-v', '-t', tmuxPane, '-P', '-F', '#{pane_id}', line])
        const pane = split?.exitCode === 0 ? split.stdout.trim() : ''
        return pane || undefined
      },
      async wait (pane) {
        await run($, ['sleep', '1'])
        const alive = await run($, ['tmux', 'display-message', '-p', '-t', pane, '#{pane_id}'])
        return alive?.exitCode === 0 && alive.stdout.trim() === pane ? 'pending' : 'gone'
      },
      async close (pane) {
        await run($, ['tmux', 'kill-pane', '-t', pane])
      }
    }
  }

  const rexBlock = await $.env.get('REX_BLOCK')
  if (rexBlock) {
    // The rex that matches the server, even when a shell startup file dropped it from PATH
    const rexDir = await $.env.get('REX_BIN_DIR')
    const rex = rexDir ? `${rexDir}/rex` : 'rex'
    return {
      name: 'Rex',
      async open (line) {
        // Rex runs an argv, not a shell line; the new block takes focus and closes when it exits
        const split = await run($, [rex, 'split', '-b', rexBlock, '--split=below', '--json', '--', 'sh', '-c', line])
        try {
          return JSON.parse(split?.stdout ?? '').block_ids?.[0]
        } catch {
          return undefined
        }
      },
      async wait (pane) {
        // Exits with the line's own status, always 0; 1 when --for runs out, or when the block
        // is closed meanwhile, which the next wait reports as 3 (not found)
        const ended = await run($, [rex, 'wait', '--for', '1s', pane], 5_000)
        if (ended?.exitCode === 0) return 'done'
        return ended?.exitCode === 1 ? 'pending' : 'gone'
      },
      async close (pane) {
        await run($, [rex, 'block', 'close', pane])
      }
    }
  }
  return undefined
}

let pending: Promise<Unlock> | null = null

// One unlock at a time: two signing calls in parallel share the same pane.
function unlock ($: $, found: Probe, why: string, signal?: AbortSignal): Promise<Unlock> {
  pending ??= unlockInPane($, found, why, signal).finally(() => { pending = null })
  return pending
}

const short = (text: string, max = 60) => {
  const line = text.replace(/\s+/g, ' ').trim()
  return line.length > max ? `${line.slice(0, max - 1)}…` : line
}

async function unlockInPane ($: $, { config, grips }: Probe, why: string, signal?: AbortSignal): Promise<Unlock> {
  const host = await findHost($)
  if (!host) return { state: 'locked', reason: 'no-multiplexer' }
  const line = unlockLine(config.program, config.key)
  if (!line) return { state: 'locked', reason: 'unsafe-config' }

  const pane = await host.open(line)
  if (!pane) return { state: 'locked', reason: 'no-pane' }

  $.ui.toast(`🔒 GPG key locked (for ${why}): enter your passphrase in the ${host.name} pane below`, { timeoutMs: 8000 })
  void $.ui.notify('Claude Code is waiting for your GPG passphrase').catch(() => {})

  let state: LockState = 'locked'
  let reason: Unlock['reason'] = 'timeout'
  try {
    const deadline = (await $.clock.now()) + UNLOCK_TIMEOUT_MS
    while ((await $.clock.now()) < deadline && !signal?.aborted) {
      const step = await host.wait(pane)
      state = await cacheState($, grips)
      if (state === 'unlocked') break
      if (step !== 'pending') { reason = 'cancelled'; break }
    }
  } finally {
    // The pane closes itself once gpg is done. It is closed here only when the person
    // interrupted Claude; on a timeout it stays, so a passphrase being typed is never cut off
    // into Claude's prompt.
    if (signal?.aborted) await host.close(pane)
    await show($, state)
  }
  return state === 'unlocked' ? { state } : { state, reason }
}

function refusal (reason: Unlock['reason']) {
  const why = reason === 'no-multiplexer'
    ? 'Unlocking it here would draw the pinentry prompt over Claude Code\'s terminal, and this session is not inside herdr, tmux or Rex, where it could open in a pane of its own.'
    : reason === 'unsafe-config'
      ? 'git\'s user.signingkey or gpg.program holds a backslash or a control character, so no unlock pane was opened.'
      : reason === 'timeout'
        ? 'A pane asked the user for the passphrase, and nobody answered in time (the pane stays open for them).'
        : 'A pane asked the user for the passphrase, and they cancelled it or closed the pane.'
  return [
    'gpg-guard: this command would sign with GPG, and the signing key is locked.',
    why,
    'Do not retry without signing (no --no-gpg-sign, no -c commit.gpgsign=false). Tell the user, and ask them to unlock the key with /gpg-unlock or from another terminal, then run the command again.'
  ].join(' ')
}

export const register: Register = on => {
  let ticker: { cancel: () => void } | undefined

  on('session.start', async ($, e, next) => {
    const started = await next(e)
    // 0.1.0 pinned its state as a status line; the footer shows it now
    $.ui.status(undefined)
    await $.command.register({ name: 'gpg-unlock', description: 'Unlock your GPG signing key in a herdr, tmux or Rex pane, so commits can sign' })
    await $.command.register({ name: 'gpg-lock', description: 'Forget the GPG passphrases gpg-agent has cached' })
    ticker?.cancel()
    ticker = $.clock.every(REFRESH_MS, () => refreshLater($))
    refreshLater($)
    return started
  })

  // Bottom right of the prompt footer, before the mode labels: `GPG 🔓` / `GPG 🔒`
  on('ui.render', { component: 'SessionMode' }, async ($, e, next) => {
    const shown = label(await read($, current))
    if (e.surface !== 'terminal' || !shown) return next(e)
    const beneath = await next(e)
    // Another plugin's drawing (sub-meter, …) or the engine's mode labels: keep them apart
    const hasBeneath = e.props.modes.length > 0 || !isBlank(beneath)
    const { Box, Text } = $.ui.resolve(e)
    return (
      <Box flexDirection="row">
        <Text color={shown.color}>{shown.text}</Text>
        {hasBeneath ? <Text dimColor>{SEPARATOR}</Text> : null}
        {beneath}
      </Box>
    )
  })

  on('command.run', { command: 'gpg-unlock' }, async $ => {
    const found = await refresh($)
    if (found.state === 'off') return { text: 'git signs with ssh or x509 here, not GPG: nothing to unlock.' }
    if (found.state === 'unknown') return { text: 'No GPG signing key found (user.signingkey, or a default secret key), or gpg-agent did not answer.' }
    if (found.state === 'unlocked') return { text: '🔓 Your GPG key is already unlocked.' }
    if (found.state === 'card') return { text: 'Your GPG key is on a smartcard; its PIN is asked when it signs.' }
    const { state, reason } = await unlock($, found, '/gpg-unlock')
    if (state === 'unlocked') return { text: '🔓 GPG key unlocked.' }
    if (reason === 'no-multiplexer') return { text: 'Not inside herdr, tmux or Rex. Unlock from another terminal: echo | gpg --sign >/dev/null' }
    if (reason === 'unsafe-config') return { text: 'user.signingkey or gpg.program holds a backslash or a control character; unlock from another terminal.' }
    return { text: `🔒 GPG key still locked (${reason ?? 'unknown'}).` }
  })

  on('command.run', { command: 'gpg-lock' }, async $ => {
    const res = await run($, ['gpg-connect-agent', 'reloadagent', '/bye'])
    await refresh($)
    return { text: res?.exitCode === 0 ? '🔒 gpg-agent forgot its cached passphrases.' : 'gpg-agent did not answer.' }
  })

  on('tool.call', { tool: 'Bash' }, async ($, e, next) => {
    const command = e.command
    const config = await readConfig($)
    if (config.isOpenpgp && wouldSign(command, config)) {
      const found = await probe($)
      if (found.state === 'locked') {
        const { state, reason } = await unlock($, found, short(command), next.signal)
        if (state !== 'unlocked') return { deny: refusal(reason) }
      }
    }
    const ran = await next(e)
    if (MENTIONS_GPG.test(command)) refreshLater($)
    return ran
  }).catch(($, e, next) =>
    // Only a command that may sign is held back when the check itself failed
    next.called || !wouldSign(e.command, { commitSign: true, tagSign: true })
      ? next(e)
      : { deny: 'gpg-guard: its check of the GPG key failed; refusing a command that would sign rather than risk pinentry drawing over Claude Code. Ask the user to unlock the key with /gpg-unlock, then retry.' }
  )
}
