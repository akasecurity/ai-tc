// Tool events list groups with a `matcher` and a `hooks` array, every other event
// lists its handlers directly. The host rejects the whole hooks.json when an event
// uses the other layout, and then none of the plugin's hooks run.
//
// The contract is the host's own answer, recorded in
// test/fixtures/hooks/host-answers.md: `agy plugin validate` 1.6.3 on a
// hooks.json with grouped `PreInvocation` and `Stop` entries, and on this one.
// These tests check the layout only; they do not run the host.
import { describe, expect, it } from 'vitest';

import manifest from '../../hooks.json' with { type: 'json' };
import plugin from '../../plugin.json' with { type: 'json' };

const TOOL_EVENTS = new Set(['PreToolUse', 'PostToolUse']);

const entries = Object.values(manifest).flatMap((bundle) =>
  Object.entries(bundle).flatMap(([event, list]) =>
    list.map((entry: Record<string, unknown>) => ({ event, entry })),
  ),
);

/** The entries whose event is, or is not, a tool event. */
const entriesOf = (tool: boolean) => entries.filter(({ event }) => TOOL_EVENTS.has(event) === tool);

describe('plugin.json', () => {
  it('gives skills as a list', () => {
    // 1.2.17, 1.3.6 and 1.4.0 reject a plain string, and then none of the hooks
    // run (test/fixtures/hooks/host-answers.md).
    expect(plugin.skills).toEqual(['./skills']);
  });
});

describe('hooks.json uses the layout that agy plugin validate accepted', () => {
  it('lists the handlers of an event without a matcher directly', () => {
    const wrong = entriesOf(false).filter(
      ({ entry }) => typeof entry.command !== 'string' || 'hooks' in entry,
    );
    expect(entriesOf(false).length).toBeGreaterThan(0);
    expect(wrong.map(({ event }) => event)).toEqual([]);
  });

  it('groups the handlers of a tool event under a matcher', () => {
    const wrong = entriesOf(true).filter(
      ({ entry }) =>
        typeof entry.matcher !== 'string' ||
        !Array.isArray(entry.hooks) ||
        !entry.hooks.every((handler: { command?: unknown }) => typeof handler.command === 'string'),
    );
    expect(entriesOf(true).length).toBeGreaterThan(0);
    expect(wrong.map(({ event }) => event)).toEqual([]);
  });
});
