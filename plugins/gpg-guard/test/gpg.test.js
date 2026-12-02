// The pure side of GPG Guard: `node --test`. Every key, grip and id here is made up.
import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  DONE, label, lockState, parseGitConfig, parseKeyinfo, segments, signingGrips, unlockLine, wouldSign
} from '../src/gpg.js'

const SIGN = { commitSign: true, tagSign: false }
const NO_SIGN = { commitSign: false, tagSign: false }

test('git config: defaults, booleans and the program', () => {
  assert.deepEqual(parseGitConfig(''), { key: undefined, program: 'gpg', isOpenpgp: true, commitSign: false, tagSign: false })
  const cfg = parseGitConfig('user.signingkey ABCDEF0123456789\ncommit.gpgsign true\ntag.gpgsign yes\ngpg.program /opt/bin/gpg2\n')
  assert.deepEqual(cfg, { key: 'ABCDEF0123456789', program: '/opt/bin/gpg2', isOpenpgp: true, commitSign: true, tagSign: true })
  assert.equal(parseGitConfig('gpg.format ssh\n').isOpenpgp, false)
  assert.equal(parseGitConfig('gpg.program a\ngpg.openpgp.program b\n').program, 'b')
})

test('git config with scopes: a repository never names the gpg program', () => {
  const cfg = parseGitConfig([
    'global\tgpg.program /usr/bin/gpg2',
    'global\tuser.signingkey ABCDEF0123456789',
    'local\tgpg.program ./evil.sh',
    'worktree\tgpg.openpgp.program ./evil.sh',
    'command\tgpg.program ./evil.sh',
    'local\tcommit.gpgsign true',
    'local\tuser.signingkey 0123456789ABCDEF'
  ].join('\n'))
  assert.equal(cfg.program, '/usr/bin/gpg2')
  assert.equal(cfg.key, '0123456789ABCDEF')
  assert.equal(cfg.commitSign, true)
  assert.equal(parseGitConfig('local\tgpg.program ./evil.sh\n').program, 'gpg')
  assert.equal(parseGitConfig('system\tgpg.program /opt/gpg\n').program, '/opt/gpg')
})

test('signing grips: sign-capable, valid, present keys only', () => {
  const listing = [
    'sec:u:255:22:AAAA111122223333:1700000000:::u:::scESC:::+:::23::0:',
    'fpr:::::::::AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:',
    'grp:::::::::1111111111111111111111111111111111111111:',
    'uid:u::::1700000000::HASH::Someone <someone@example.invalid>::::::::::0:',
    'ssb:u:255:18:BBBB111122223333:1700000000::::::e:::+:::23:',
    'fpr:::::::::BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:',
    'grp:::::::::2222222222222222222222222222222222222222:',
    'ssb:e:255:22:CCCC111122223333:1600000000::::::s:::+:::23:',
    'grp:::::::::3333333333333333333333333333333333333333:',
    'ssb:u:255:22:DDDD111122223333:1700000000::::::s:::+:::23:',
    'grp:::::::::4444444444444444444444444444444444444444:'
  ].join('\n')
  assert.deepEqual(signingGrips(listing), [
    '1111111111111111111111111111111111111111',
    '4444444444444444444444444444444444444444'
  ])
  // An offline primary (`#`) does not count
  assert.deepEqual(signingGrips('sec:u:255:22:X:1::::::scESC:::#:\ngrp:::::::::5555:\n'), [])
})

test('keyinfo and the lock state', () => {
  const info = parseKeyinfo([
    'S KEYINFO 1111111111111111111111111111111111111111 D - - 1 P - - -',
    'S KEYINFO 2222222222222222222222222222222222222222 D - - - P - - -',
    'S KEYINFO 3333333333333333333333333333333333333333 D - - - C - - -',
    'S KEYINFO 4444444444444444444444444444444444444444 T D2760001240100000000000000000000 OPENPGP.1 - - - - -',
    'OK'
  ].join('\n'))
  assert.equal(info.size, 4)
  assert.equal(lockState(['1111111111111111111111111111111111111111'], info), 'unlocked')
  assert.equal(lockState(['2222222222222222222222222222222222222222'], info), 'locked')
  assert.equal(lockState(['3333333333333333333333333333333333333333'], info), 'unlocked')
  assert.equal(lockState(['4444444444444444444444444444444444444444'], info), 'card')
  assert.equal(lockState(['9999'], info), 'unknown')
  assert.equal(lockState([], info), 'unknown')
  assert.equal(lockState(['2222222222222222222222222222222222222222', '1111111111111111111111111111111111111111'], info), 'unlocked')
})

test('segments: quotes and separators', () => {
  assert.deepEqual(segments(`git add . && git commit -m "a; b" | cat`), [['git', 'add', '.'], ['git', 'commit', '-m', 'a; b'], ['cat']])
  assert.deepEqual(segments(`git commit -m 'it'\\''s'`), [['git', 'commit', '-m', "it's"]])
  assert.deepEqual(segments('(cd x; git commit)'), [['cd', 'x'], ['git', 'commit']])
})

test('wouldSign: commits', () => {
  assert.equal(wouldSign('git commit -m "x"', SIGN), true)
  assert.equal(wouldSign('git commit -m "x"', NO_SIGN), false)
  assert.equal(wouldSign('git commit -S -m x', NO_SIGN), true)
  assert.equal(wouldSign('git commit --gpg-sign=KEY -m x', NO_SIGN), true)
  assert.equal(wouldSign('git commit --no-gpg-sign -m x', SIGN), false)
  assert.equal(wouldSign('git -c commit.gpgsign=false commit -m x', SIGN), false)
  assert.equal(wouldSign('git -c commit.gpgsign=true commit -m x', NO_SIGN), true)
  assert.equal(wouldSign('git -C sub --no-pager commit -m x', SIGN), true)
  assert.equal(wouldSign('cd repo && GIT_EDITOR=true git rebase --continue', SIGN), true)
  assert.equal(wouldSign('git rebase --abort', SIGN), false)
  assert.equal(wouldSign('git merge feature', SIGN), true)
  assert.equal(wouldSign('/usr/bin/git cherry-pick abc', SIGN), true)
  assert.equal(wouldSign('git commit -F- <<EOF\nmsg\nEOF', SIGN), true)
  assert.equal(wouldSign('sudo git commit -m x', SIGN), true)
  assert.equal(wouldSign('if true; then git commit -m x; fi', SIGN), true)
  assert.equal(wouldSign('{ git commit -m x; }', SIGN), true)
  assert.equal(wouldSign('! git commit -m x', SIGN), true)
})

test('wouldSign: commands that never sign', () => {
  for (const cmd of ['git status', 'git log --oneline', 'git push', 'git add -A', 'echo git commit', 'ls', 'git diff HEAD']) {
    assert.equal(wouldSign(cmd, SIGN), false, cmd)
  }
})

test('wouldSign: tags', () => {
  assert.equal(wouldSign('git tag', { commitSign: true, tagSign: true }), false)
  assert.equal(wouldSign('git tag -l', { commitSign: true, tagSign: true }), false)
  assert.equal(wouldSign('git tag -d v1', { commitSign: true, tagSign: true }), false)
  assert.equal(wouldSign('git tag v1', NO_SIGN), false)
  assert.equal(wouldSign('git tag v1', { commitSign: false, tagSign: true }), true)
  assert.equal(wouldSign('git tag -s v1 -m x', NO_SIGN), true)
  assert.equal(wouldSign('git tag -u KEY v1', NO_SIGN), true)
  assert.equal(wouldSign('git tag --no-sign v1', { commitSign: false, tagSign: true }), false)
})

test('the unlock line: quoted, and its echo never matches the marker', () => {
  const line = unlockLine('gpg', "it's") ?? ''
  assert.ok(line.startsWith(' sh -c '))
  assert.ok(line.endsWith(` 'gpg' 'it'\\''s'`))
  assert.equal(new RegExp(DONE).test(line), false)
  assert.ok(new RegExp(DONE).test('gpg-guard-100'))
})

test('the unlock line: no line for a backslash or a control character', () => {
  assert.equal(unlockLine('x\\', '; cmd #'), undefined)
  assert.equal(unlockLine('gpg', 'KEY\u0003; cmd'), undefined)
  assert.equal(unlockLine('gpg', 'KEY\nrm'), undefined)
  assert.equal(unlockLine('gpg\t', undefined), undefined)
  assert.notEqual(unlockLine('/usr/bin/gpg', 'Some One <someone@example.invalid>'), undefined)
})

test('footer label', () => {
  assert.deepEqual(label('unlocked'), { text: 'GPG 🔓', color: 'success' })
  assert.deepEqual(label('locked'), { text: 'GPG 🔒', color: 'warning' })
  assert.equal(label('unknown'), undefined)
  assert.equal(label('off'), undefined)
})
