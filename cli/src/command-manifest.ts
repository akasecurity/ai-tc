// The single source of truth for the CLI's command surface. `cli.ts` (dispatch +
// USAGE), `commands/completion.ts` (the tab-completion scripts) and the tests all
// derive from this list, so a new command auto-appears in the help text AND in
// completion — no more hand-synced copies drifting apart (which is how the
// `completion` command itself first shipped missing from its own completion).

// A flag only one command takes. GLOBAL_FLAGS is for the ones every command
// honours; anything listed here is offered — in USAGE and in completion — only
// after the command that owns it, so a flag `main()` would reject is never
// suggested.
export interface CommandFlagSpec {
  // Spelled as it is typed, e.g. '--no-forward'.
  name: string;
  // One line, shown indented under the command in USAGE.
  summary: string;
}

export interface CommandSpec {
  name: string;
  // Shown in the USAGE help and as the zsh `_describe` description.
  summary: string;
  // A positional hint rendered after the name in USAGE, e.g. '[path]', '<url>'.
  argHint?: string;
  // Fixed second-level values to complete (subcommands / verbs / views).
  args?: readonly string[];
  // Completes a filesystem path at the first argument (only `scan` today).
  completesFiles?: boolean;
  // Flags this command alone accepts.
  flags?: readonly CommandFlagSpec[];
}

export const COMMAND_SPECS: readonly CommandSpec[] = [
  { name: 'init', summary: 'Scaffold ~/.aka (settings + local database)' },
  {
    name: 'scan',
    argHint: '[path]',
    summary: 'Scan a file or directory and record findings (default: .)',
    completesFiles: true,
    flags: [
      {
        name: '--no-forward',
        summary:
          'Record locally only; skip forwarding the Data Shares register to an attached deployment.',
      },
    ],
  },
  { name: 'stats', summary: 'Print findings / enforcement / detections from the local store' },
  {
    name: 'findings',
    argHint: 'prune [--apply]',
    summary: 'Delete findings the current rules and folder scan do not produce',
    args: ['prune', '--yes', '--skipped-dirs', '--keep'],
    flags: [
      { name: '--apply', summary: 'Delete them after a confirmation; without it, only report.' },
    ],
  },
  {
    name: 'detections',
    argHint: '[update|unquarantine]',
    summary: 'List installed detection packs + available updates (updates are manual)',
    args: ['update', 'unquarantine'],
  },
  {
    name: 'plugins',
    summary: 'List / install agent plugins (the CLI is an optional hub)',
    args: ['list', 'install'],
  },
  { name: 'dashboard', summary: 'Launch the local web dashboard and open it in the browser' },
  {
    name: 'extension',
    summary: 'Install/check the native-messaging host for the browser extension (Chrome)',
    args: ['install', 'status', 'account'],
  },
  {
    name: 'cowork',
    argHint: '<import|enable|disable>',
    summary: 'Import Claude Desktop Cowork sessions into the local store (macOS: every 30 minutes)',
    args: ['import', 'enable', 'disable'],
  },
  {
    name: 'handoff',
    argHint: '<agent>',
    summary: 'Continue the current session in another agent, with secrets masked',
    args: ['claude', 'codex', 'cursor', 'copilot', 'antigravity'],
    flags: [
      { name: '--session', summary: 'Hand off this session id, not the most recent one.' },
      { name: '--print', summary: 'Write the file and print the prompt; start no agent.' },
    ],
  },
  {
    name: 'exception',
    summary: 'Manage detection exceptions (approve, add, list, show, revoke, rotate-key)',
    args: ['approve', 'add', 'list', 'show', 'revoke', 'rotate-key'],
  },
  {
    name: 'allow',
    summary: 'Allow your own data through: your identity, email domain, or fixture paths',
    args: ['me', 'domain', 'path', 'list', 'show', 'revoke'],
  },
  {
    name: 'vault',
    argHint: '[show|prune]',
    summary: 'Reveal a vaulted secret, or undo vaulting the policy does not allow',
    args: ['show', 'prune'],
  },
  {
    name: 'attach',
    argHint: '--url <url>',
    summary: "Register this machine against your organization's AKA deployment",
  },
  { name: 'detach', summary: 'Stop reporting to a deployment; record locally only' },
  {
    name: 'status',
    summary: 'Show what this machine is attached to, and whether policy is current',
  },
  {
    name: 'enroll',
    argHint:
      '[path | --repo <url> | --account <key> [--yes] | --work-subscriptions | --list | --list-detected]',
    summary:
      'Choose which repositories and Claude accounts (Claude Code sessions and claude.ai chats) a scoped attachment sends; --list shows them',
    // In `args`, not `flags`, like `sync-history`'s switches: the help prints a
    // command's own flags on the one line under it.
    args: ['--repo', '--account', '--yes', '--work-subscriptions', '--list', '--list-detected'],
  },
  {
    name: 'unenroll',
    argHint: '[path | --repo <url> | --account <key> | --work-subscriptions]',
    summary: 'Stop sending a repository or a Claude account from a scoped attachment',
    args: ['--repo', '--account', '--work-subscriptions'],
  },
  {
    name: 'sync-history',
    argHint: '[--on | --off] [--run]',
    summary: 'Whether to send activity recorded before this machine attached',
    args: ['--on', '--off', '--run'],
  },
  {
    name: 'tui',
    argHint: '[view]',
    summary: 'Interactive colour dashboard — health|findings|recommend|audit (needs a TTY)',
    args: ['health', 'findings', 'recommend', 'audit'],
  },
  {
    name: 'check-updates',
    summary: 'Show which components (CLI + plugins) have updates available',
  },
  {
    name: 'update',
    argHint: '[what]',
    summary: 'Update the CLI and/or plugins (what: cli | <plugin-id> | all)',
    args: ['cli', 'all'],
    flags: [
      {
        name: '--channel',
        summary:
          'Switch the CLI to a release channel: stable | beta | nightly. ' +
          'Default: the channel this copy is already on.',
      },
    ],
  },
  {
    name: 'completion',
    argHint: '<sh>',
    summary: 'Emit a shell completion script (sh: zsh | bash)',
    args: ['zsh', 'bash'],
  },
];

// Global flags honoured for every command.
export const GLOBAL_FLAGS = ['--home', '--no-update-check', '--version', '--help'] as const;

// The `Commands:` block of the help text, generated from the specs so it can never
// drift from them. Name + hint left-padded to a shared column, then the summary —
// preserving the existing two-space indent + aligned layout.
export function commandsHelp(): string {
  const label = (s: CommandSpec): string => (s.argHint ? `${s.name} ${s.argHint}` : s.name);
  const width = Math.max(...COMMAND_SPECS.map((s) => label(s).length)) + 1;
  return COMMAND_SPECS.flatMap((s) => [
    `  ${label(s).padEnd(width)}${s.summary}`,
    // Under its own command, indented past the summary column, because a
    // command-only flag listed in the shared Options block would read as one
    // every command takes.
    ...(s.flags ?? []).map((f) => `  ${''.padEnd(width)}${f.name}  ${f.summary}`),
  ]).join('\n');
}
