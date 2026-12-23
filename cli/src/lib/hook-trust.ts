/**
 * What a user still has to do in Codex after the plugin is installed or updated.
 * Codex keeps a plugin's hooks off until the user trusts them, and prints
 * nothing about it under `codex exec`. The other hosts have no such step.
 */
export function hookTrustStep(cliBin: string | undefined, change: 'install' | 'update'): string {
  if (cliBin !== 'codex') return '';
  return change === 'install'
    ? '  ! Then type /hooks in Codex and trust the aka-codex hooks. They stay off until you trust them.\n'
    : '  ! If the update changed a hook, it stays off until you trust it again: type /hooks in Codex.\n';
}
