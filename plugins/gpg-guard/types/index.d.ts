export type LockState = 'unlocked' | 'locked' | 'card' | 'unknown' | 'off'

declare module 'claude-code' {
  interface PluginState {
    'gpg-guard': { state: LockState }
  }
}
