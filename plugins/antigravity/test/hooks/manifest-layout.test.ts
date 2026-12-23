// The host accepts two layouts in one hooks.json and rejects the whole file when
// an event uses the other one: tool events list groups with a `matcher` and a
// `hooks` array, every other event lists its handlers directly. A rejected file
// leaves the plugin installed with none of its hooks running, and the host says
// so only in its own log.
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

describe('plugin.json can be read by every host version', () => {
  it('gives skills as a list', () => {
    // Some versions read this field as a list only. A plain string makes them
    // reject the file, and then they never look at hooks.json.
    expect(plugin.skills).toEqual(['./skills']);
  });
});

describe('hooks.json uses the layout the host accepts', () => {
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
