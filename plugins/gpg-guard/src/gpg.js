// The pure side of GPG Guard: reading git's config, gpg's key listing and gpg-agent's cache,
// and telling which Bash commands would sign. No I/O here, so `node --test` covers it all.

/**
 * @typedef {object} SigningConfig
 * @property {string | undefined} key      user.signingkey; undefined lets gpg pick its default
 * @property {string} program               the gpg binary git signs with
 * @property {boolean} isOpenpgp            false when gpg.format is ssh or x509
 * @property {boolean} commitSign           commit.gpgsign
 * @property {boolean} tagSign              tag.gpgsign
 */

/**
 * @typedef {'unlocked' | 'locked' | 'card' | 'unknown' | 'off'} LockState
 * - unlocked: the passphrase is cached (or the key has none): signing will not prompt
 * - locked:   signing would open pinentry
 * - card:     the key lives on a smartcard; its PIN is the card's business
 * - unknown:  no secret key found, or gpg / gpg-agent did not answer
 * - off:      git signs with ssh or x509, not OpenPGP
 */

const TRUE = new Set(['true', 'yes', 'on', '1'])
const bool = (/** @type {string | undefined} */ v) => v !== undefined && TRUE.has(v.trim().toLowerCase())

/** The keys `git config --get-regexp` is asked for. */
export const CONFIG_REGEXP = '^(user\\.signingkey|gpg\\.format|gpg\\.program|gpg\\.openpgp\\.program|commit\\.gpgsign|tag\\.gpgsign)$'

// Scopes a repository itself can set: a program named there is never run, since a directory
// someone else prepared would otherwise run it just by opening a session in it. git itself
// would only run it to sign.
const UNTRUSTED_SCOPES = new Set(['local', 'worktree', 'command'])
const PROGRAMS = new Set(['gpg.program', 'gpg.openpgp.program'])

/**
 * Reads `git config --show-scope --get-regexp` output: `scope<TAB>key value` a line, keys
 * lowercased (lines without a scope are read as trusted, for older output).
 * @param {string} stdout
 * @returns {SigningConfig}
 */
export function parseGitConfig (stdout) {
  /** @type {Record<string, string>} */
  const values = {}
  for (const raw of stdout.split('\n')) {
    const tab = raw.indexOf('\t')
    const scope = tab === -1 ? '' : raw.slice(0, tab)
    const line = tab === -1 ? raw : raw.slice(tab + 1)
    const at = line.indexOf(' ')
    const name = (at === -1 ? line : line.slice(0, at)).trim().toLowerCase()
    if (!name || (PROGRAMS.has(name) && UNTRUSTED_SCOPES.has(scope))) continue
    values[name] = at === -1 ? '' : line.slice(at + 1).trim()
  }
  const format = (values['gpg.format'] || 'openpgp').toLowerCase()
  return {
    key: values['user.signingkey'] || undefined,
    program: values['gpg.openpgp.program'] || values['gpg.program'] || 'gpg',
    isOpenpgp: format === 'openpgp',
    commitSign: bool(values['commit.gpgsign']),
    tagSign: bool(values['tag.gpgsign'])
  }
}

/**
 * The keygrips gpg would sign with, from
 * `gpg --with-colons --with-keygrip --list-secret-keys [key]`: every sec/ssb record that can
 * sign, is neither expired nor revoked, and whose secret part is on this machine.
 * @param {string} stdout
 * @returns {string[]}
 */
export function signingGrips (stdout) {
  /** @type {string[]} */
  const grips = []
  let canSign = false
  for (const line of stdout.split('\n')) {
    const f = line.split(':')
    if (f[0] === 'sec' || f[0] === 'ssb') {
      const validity = f[1] ?? ''
      const caps = f[11] ?? ''
      const token = f[14] ?? ''
      canSign = caps.includes('s') && !['e', 'r', 'd', 'i'].includes(validity) && token !== '#'
    } else if (f[0] === 'grp') {
      if (canSign && f[9]) grips.push(f[9])
      canSign = false
    }
  }
  return grips
}

/**
 * @typedef {object} KeyInfo
 * @property {string} type        D on disk, T on a smartcard, X unknown
 * @property {boolean} isCached   the passphrase is in gpg-agent's cache
 * @property {string} protection  P protected, C clear (no passphrase), U unknown
 */

/**
 * Reads `gpg-connect-agent 'keyinfo --list' /bye`:
 * `S KEYINFO <grip> <type> <serial> <idstr> <cached> <protection> …`
 * @param {string} stdout
 * @returns {Map<string, KeyInfo>}
 */
export function parseKeyinfo (stdout) {
  /** @type {Map<string, KeyInfo>} */
  const keys = new Map()
  for (const line of stdout.split('\n')) {
    const f = line.trim().split(/\s+/)
    if (f[0] !== 'S' || f[1] !== 'KEYINFO' || !f[2]) continue
    keys.set(f[2].toUpperCase(), { type: f[3] ?? 'X', isCached: f[6] === '1', protection: f[7] ?? 'U' })
  }
  return keys
}

/**
 * @param {string[]} grips
 * @param {Map<string, KeyInfo>} keyinfo
 * @returns {LockState}
 */
export function lockState (grips, keyinfo) {
  const known = grips.map(g => keyinfo.get(g.toUpperCase())).filter(k => k !== undefined)
  if (known.length === 0) return 'unknown'
  if (known.some(k => k.isCached || k.protection === 'C')) return 'unlocked'
  if (known.some(k => k.type === 'T')) return 'card'
  return 'locked'
}

// Global options git takes before its subcommand; those that take a separate value
const GLOBAL_WITH_VALUE = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--config-env'])
// Words that can stand before the command they run: wrappers and shell keywords
const WRAPPERS = new Set(['env', 'command', 'exec', 'nohup', 'time', 'sudo', 'then', 'do', 'else', '{', '!'])
// Subcommands that write commits, signed when commit.gpgsign is on
const COMMITTING = new Set(['commit', 'merge', 'pull', 'rebase', 'cherry-pick', 'revert', 'am'])

/**
 * Splits a shell command into the argv of each simple command, roughly: quotes are honoured,
 * the rest is whitespace. Good enough to find `git … commit` without running a shell.
 * @param {string} command
 * @returns {string[][]}
 */
export function segments (command) {
  /** @type {string[][]} */
  const out = []
  /** @type {string[]} */
  let argv = []
  let word = ''
  let hasWord = false
  /** @type {string | null} */
  let quote = null
  const endWord = () => { if (hasWord) argv.push(word); word = ''; hasWord = false }
  const endCommand = () => { endWord(); if (argv.length) out.push(argv); argv = [] }
  for (let i = 0; i < command.length; i++) {
    const c = command.charAt(i)
    if (quote) {
      if (c === quote) quote = null
      else if (c === '\\' && quote === '"' && i + 1 < command.length) word += command[++i]
      else word += c
      continue
    }
    if (c === "'" || c === '"') { quote = c; hasWord = true } else if (c === '\\' && i + 1 < command.length) { word += command[++i]; hasWord = true } else if (c === ';' || c === '|' || c === '&' || c === '\n' || c === '(' || c === ')') endCommand()
    else if (/\s/.test(c)) endWord()
    else { word += c; hasWord = true }
  }
  endCommand()
  return out
}

/**
 * Whether running `command` would ask gpg for a signature, given git's config.
 * When unsure it says yes: a needless check costs a probe, a missed one breaks the TUI.
 * @param {string} command
 * @param {Pick<SigningConfig, 'commitSign' | 'tagSign'>} config
 * @returns {boolean}
 */
export function wouldSign (command, config) {
  return segments(command).some(argv => {
    // Leading VAR=value assignments and wrappers that run what follows
    const at = (/** @type {number} */ n) => argv[n] ?? ''
    let i = 0
    while (i < argv.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(at(i)) || WRAPPERS.has(at(i)))) i++
    if (!/(^|\/)git$/.test(at(i))) return false
    i++

    let { commitSign, tagSign } = config
    while (i < argv.length && at(i).startsWith('-')) {
      const opt = at(i)
      if (opt === '-c' && at(i + 1)) {
        const [name = '', value = 'true'] = at(i + 1).split('=')
        if (name.toLowerCase() === 'commit.gpgsign') commitSign = bool(value)
        if (name.toLowerCase() === 'tag.gpgsign') tagSign = bool(value)
      }
      i += GLOBAL_WITH_VALUE.has(opt) ? 2 : 1
    }
    const verb = argv[i]
    const args = argv.slice(i + 1)
    const has = (/** @type {RegExp} */ re) => args.some(a => re.test(a))

    if (verb && COMMITTING.has(verb)) {
      if (has(/^--(abort|quit)$/)) return false
      if (has(/^--no-gpg-sign$/)) return false
      if (has(/^(-S.*|--gpg-sign(=.*)?)$/)) return true
      return commitSign
    }
    if (verb === 'tag') {
      if (args.length === 0 || has(/^(-l|--list|-d|--delete|-v|--verify|-n\d*)$/)) return false
      if (has(/^(-s|--sign|-u.*|--local-user(=.*)?)$/)) return true
      if (has(/^--no-sign$/)) return false
      return tagSign
    }
    return false
  })
}

/** Printed in the pane once gpg is done: `gpg-guard-<100 + exit code>`. */
export const DONE = 'gpg-guard-1\\d\\d'

/**
 * The line typed into the herdr pane: one signature of nothing, with GPG_TTY on the pane's own
 * terminal so pinentry draws there. The marker is computed by the shell so the echoed command
 * line itself never matches DONE. The leading space keeps it out of bash/zsh history.
 *
 * The line is typed into, or run by, the user's own shell, which may not be POSIX (fish reads
 * `\'` inside single quotes), so a value with a backslash or a control character gets no line
 * at all: undefined, and no pane opens.
 * @param {string} program
 * @param {string | undefined} key
 * @returns {string | undefined}
 */
export function unlockLine (program, key) {
  if (!isSafe(program) || !isSafe(key ?? '')) return undefined
  const script = [
    'GPG_TTY=$(tty); export GPG_TTY',
    'echo "Claude Code needs your GPG key to sign. Enter its passphrase below."',
    'if [ -n "$1" ]; then set -- --local-user "$1"; else set --; fi',
    'echo gpg-guard | "$0" --quiet --sign "$@" >/dev/null',
    's=$?; echo "gpg-guard-$((s + 100))"; sleep 1'
  ].join('; ')
  return ` sh -c ${quote(script)} ${quote(program)} ${quote(key ?? '')}`
}

/** @param {string} s */
export const quote = s => `'${s.replace(/'/g, "'\\''")}'`

/** No backslash and no control character. @param {string} s */
// eslint-disable-next-line no-control-regex
export const isSafe = s => !/[\\\u0000-\u001f\u007f]/.test(s)

/**
 * What the footer shows for a state, and in which theme color; nothing when there is no key.
 * @param {LockState} state
 * @returns {{ text: string, color: 'success' | 'warning' | 'subtle' } | undefined}
 */
export function label (state) {
  if (state === 'unlocked') return { text: 'GPG 🔓', color: 'success' }
  if (state === 'locked') return { text: 'GPG 🔒', color: 'warning' }
  if (state === 'card') return { text: 'GPG 💳', color: 'subtle' }
  return undefined
}
