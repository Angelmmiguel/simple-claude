# GPG Guard

A Claude Code mod for people who sign their commits with GPG and use `pinentry-curses` (or `pinentry-tty`).

When your passphrase is not cached and an agent runs `git commit`, gpg-agent draws pinentry on the same terminal Claude Code is drawing on, and the TUI breaks. GPG Guard stops that from happening:

- **Lock state at a glance.** `GPG 🔓` (green) or `GPG 🔒` (yellow) at the bottom right of the prompt, refreshed every 30 seconds and after any git or gpg command.
- **A pane for pinentry.** Before a Bash call that would sign runs (`git commit` with `commit.gpgsign`, `git commit -S`, `git tag -s`, a merge, rebase, cherry-pick, revert or `am` that writes signed commits), the mod checks gpg-agent. If the key is locked, it opens a pane below Claude Code in **herdr**, **tmux** or **Rex**, pinentry asks for the passphrase there, the pane closes, and the command runs.
- **A clear refusal otherwise.** Outside herdr, tmux and Rex, or if you cancel or wait more than two minutes, the command is refused, and Claude is told to ask you to unlock instead of retrying without a signature.

```text
❯ commit these changes
  ⎿ 🔒 GPG key locked: enter your passphrase in the herdr pane below
┌──────────────────────────────────────────────┐
│ Claude Code needs your GPG key to sign.      │
│ ┌──────────────────────────────────────────┐ │
│ │ Please enter the passphrase to unlock …  │ │
│ │ Passphrase: ********                     │ │
│ └──────────────────────────────────────────┘ │
└──────────────────────────────────────────────┘
```

## Commands

| Command | What it does |
| --- | --- |
| `/gpg-unlock` | Unlock the signing key now, in a herdr, tmux or Rex pane. |
| `/gpg-lock` | Make gpg-agent forget its cached passphrases (`gpg-connect-agent reloadagent`). |

## How it decides

Everything is read at runtime, and nothing is stored:

- **Signing key:** `git config user.signingkey`, or gpg's default secret key.
- **gpg binary:** `gpg.openpgp.program` / `gpg.program`, or `gpg`.
- **Lock state:** the key's sign-capable keygrips (`gpg --with-keygrip --list-secret-keys`), looked up in `gpg-connect-agent 'keyinfo --list'`. A cached passphrase, or a key without one, counts as unlocked.
- **Pane host:** herdr when `HERDR_PANE_ID` is set, else tmux when `TMUX` and `TMUX_PANE` are set, else [Rex](https://www.superlogical.com/rex/docs/automate/cli.md) when `REX_BLOCK` is set. herdr or tmux running inside Rex wins, since it owns the pane.
- **Pinentry placement:** the pane runs a single `gpg --sign` of a dummy string with `GPG_TTY` set to its own terminal, which puts pinentry there.

Repositories signed with `gpg.format = ssh` or `x509` are left alone. A key on a smartcard shows as `💳 GPG on card`, and the card's PIN prompt is not handled.

## Install

```text
/plugin marketplace add Angelmmiguel/simple-claude
/plugin install gpg-guard@simple-claude
```

## Develop

```sh
node --test plugins/gpg-guard/test/*.test.js   # the parsing and detection logic
claude plugin validate ./plugins/gpg-guard
claude --plugin-dir ./plugins/gpg-guard        # a session with the mod loaded
```
