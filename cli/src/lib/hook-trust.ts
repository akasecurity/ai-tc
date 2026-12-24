import type { AgentPlugin } from '@akasecurity/local-ops';
import { codexHookTrust, pluginRef } from '@akasecurity/local-ops';

/**
 * What a user still has to do in Codex after the plugin is installed or updated.
 * Codex keeps a plugin's hooks off until the user trusts them, turns them off
 * again when the plugin changes, and prints nothing about it under `codex exec`.
 * Codex is asked which hooks it runs; where it gives no clear answer the general
 * step is printed. The other hosts have no such step.
 */
export async function hookTrustStep(
  agent: AgentPlugin | undefined,
  change: 'install' | 'update',
): Promise<string> {
  const ref = agent?.cliBin === 'codex' ? pluginRef(agent) : undefined;
  if (ref === undefined) return '';
  const trust = await codexHookTrust(ref);
  if (trust === null) {
    return change === 'install'
      ? '  ! Then type /hooks in Codex and trust the aka-codex hooks. They stay off until you trust them.\n'
      : '  ! An update can turn the aka-codex hooks off until you trust them again: type /hooks in Codex.\n';
  }
  if (trust.off.length > 0) {
    return (
      `  ! Codex does not run these aka-codex hooks yet: ${trust.off.join(', ')}.\n` +
      '    Type /hooks in Codex to trust them, or to switch them on.\n'
    );
  }
  return `  ✓ Codex trusts all ${String(trust.running.length)} aka-codex hooks.\n`;
}
