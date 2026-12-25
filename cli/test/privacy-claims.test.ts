/**
 * `cli/README.md` is the npm front page for `@akasecurity/cli` — the page most
 * likely to be read, and quoted into a procurement answer, by someone who never
 * opens the repo. It makes a locality claim, so it owes the same qualifier the
 * other front doors carry.
 *
 * plugins/claude-code/test/privacy-claims.test.ts holds the claims every README
 * makes in common: that a locality claim carries its `[^egress]` footnote, and
 * that the footnote exists at all. It stops there for this page on purpose —
 * the judge is plugin surface, and the CLI ships none, so holding this page to
 * the `TriageHit` disclosure table would demand it describe a payload it never
 * sends.
 *
 * What this file adds is the half only the CLI owes: its footnote has to name
 * the CLI's OWN outbound paths. Those are easy to leave out precisely because
 * they carry no findings — but the update notice is on by default and needs no
 * prompt, which makes it the one path a reader is most likely to be surprised
 * by and the one they cannot discover from the plugin's page.
 */
import { readFileSync } from 'node:fs';

import { gatherReport } from '@akasecurity/local-ops';
import { HANDOFF_AGENTS } from '@akasecurity/plugin-sdk';
import { describe, expect, it } from 'vitest';

import { COMMAND_SPECS, GLOBAL_FLAGS } from '../src/command-manifest.ts';

/**
 * Every npm package the passive update check looks up, taken from the real
 * report builder rather than named here.
 *
 * `gatherReport` asks `viewDistTags` once for the CLI and once per marketplace
 * agent that has both a ref and an npm package, so recording that seam is what
 * the registry actually sees. Derived because the footnote said "this package",
 * singular, while three lookups crossed — and a hand-written list here would
 * have been just as wrong, just as invisibly. `installed` is deliberately EMPTY:
 * the plugin lookups run whether or not the plugin is installed, which is the
 * reason the copy may not say the registry learns what you have.
 *
 * A push-list rather than a Set, which is what makes a SECOND lookup per
 * package redden the count assertion below instead of passing: the seam asks
 * for a whole dist-tag map precisely so one request per package answers every
 * channel, and reading a channel tag and `latest` separately would double it.
 */
const LOOKED_UP_PACKAGES: string[] = [];
gatherReport({
  viewDistTags: (pkg: string) => {
    LOOKED_UP_PACKAGES.push(pkg);
    return null;
  },
  cliInstalled: null,
  marketplacePin: () => ({ version: null }),
  managedInstall: () => null,
  installed: new Map(),
});

const README = readFileSync(new URL('../README.md', import.meta.url), 'utf8');

const isFootnoteDefinition = (line: string): boolean => /^\[\^[^\]]+]:/.test(line);

const norm = (text: string): string => text.replace(/\s+/g, ' ').trim();

/**
 * Paragraphs are the unit here, not lines. `isFootnoteDefinition` matches only a
 * footnote's OPENING line, so splitting the page by line would count a wrapped
 * footnote's continuation as body prose — and the body assertions below would
 * then be reading the correction as if it were the headline claim.
 */
const PARAGRAPHS = README.split(/\n{2,}/).filter((p) => p.trim() !== '');

/**
 * `.trim()` before the split is load-bearing. A footnote that sits at the END of
 * the page keeps the file's trailing newline, so its paragraph splits to
 * `['[^egress]: …', '']` and a bare `.every(isFootnoteDefinition)` is false —
 * the footnote is then classified as body prose, `footnote` becomes `''`, and
 * most of this file fails with messages about missing copy rather than about the
 * parser, while `body` silently absorbs the correction. Moving the footnote to
 * the bottom of the page is a pure formatting edit, so nothing would have warned
 * that it broke the guard.
 */
const isFootnoteParagraph = (p: string): boolean =>
  p
    .trim()
    .split('\n')
    .every((line) => isFootnoteDefinition(line));

const footnote = norm(
  PARAGRAPHS.filter(isFootnoteParagraph)
    .flatMap((p) => p.split('\n'))
    .filter(isFootnoteDefinition)
    .join(' '),
);

const body = norm(PARAGRAPHS.filter((p) => !isFootnoteParagraph(p)).join('\n'));

/**
 * The paragraph that carries the footnote MARKER — the claim itself, rather
 * than the page it sits on.
 *
 * Asserting against the whole body is what made an earlier version of the
 * inline-exception case below vacuous: `aka plugins` appears in the command
 * table and the install snippet, so the assertion passed whether or not the
 * claim sentence named that exception at all. A claim is inline or it is not,
 * and only the claim's own paragraph can answer that.
 */
const CLAIM = norm(
  PARAGRAPHS.filter((p) => !isFootnoteParagraph(p) && p.includes('[^egress]')).join('\n'),
);

/**
 * The flag comes from the manifest that defines it, not from a literal here.
 * The footnote's whole value on this point is telling a reader what to type, so
 * a flag that gets renamed has to redden the page that promises it rather than
 * leaving the reader with an option `main()` now rejects.
 *
 * Collected rather than `find`-ed: with two update-related flags, `find` pins
 * whichever sorts first and the guard would silently validate a flag the README
 * never promised.
 */
const UPDATE_OPT_OUTS = GLOBAL_FLAGS.filter((flag) => flag.includes('update'));

/**
 * Every path by which the `aka` CLI itself can reach a network, and the marker
 * that proves this page's footnote names it.
 *
 * An EXACT set, and the source of the count word below. The root README carries
 * the same table over the whole product; this one is smaller because the CLI
 * ships no judge, and the two must be allowed to differ — folding them into one
 * list is what would make this page describe a payload it never sends.
 *
 * It exists because the literal that stood here — `toMatch(/Two narrow paths/)`
 * — is worse than no guard at all: it goes green whether or not the number
 * describes the list, so the green asserts somebody checked. That is not a
 * hypothesis. Two branches each added a path from opposite sides, both said
 * "Two", and the union is three; the literal would have passed on a resolution
 * that kept either sentence.
 */
const CLI_EGRESS_PATHS = [
  { name: 'update notice', marker: /npm view/, childProcess: true },
  { name: 'package-manager shell-outs', marker: /aka plugins install/, childProcess: true },
  // A spawn of another vendor's agent, which then reads the handoff file and
  // sends it to its own model provider.
  { name: 'handoff', marker: /aka handoff/, childProcess: true },
  // One of the two paths where this CLI's own source opens a connection. Their
  // `childProcess: false` is what gives the sub-count below meaning.
  { name: 'attached control plane', marker: /aka attach/, childProcess: false },
  // The other. It sends no findings and no source text, but it is this CLI's
  // own socket and it opens on a command most people file under "local", which
  // is precisely why it may not be left to the attach row to imply.
  { name: 'scan forward', marker: /aka scan/, childProcess: false },
] as const;

/**
 * Spelled numerals, because the footnote is prose and counts in words.
 *
 * A count with no word here THROWS rather than resolving to `undefined`: an
 * undefined interpolated into a regex yields `/undefined narrow paths/`, which
 * matches nothing — so the case still reds, but for a reason that reads like the
 * prose is wrong when the table is what ran out.
 */
const COUNT_WORDS = ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven'] as const;

function countWord(n: number): string {
  const word = COUNT_WORDS[n];
  if (word === undefined) {
    throw new Error(
      `no spelled numeral for ${String(n)} — extend COUNT_WORDS. This page counts in prose, so ` +
        'the table has to reach as far as the thing it counts.',
    );
  }
  return word;
}

describe('cli/README.md CLI-owned egress disclosure', () => {
  it('has the footnote the rest of these assertions read', () => {
    expect(footnote).toContain('[^egress]:');
  });

  // Derived above, so this is the assertion that makes the derivation mean
  // something: with no update-related global flag there is no opt-out to
  // promise, and every check below would be describing a CLI that does not
  // exist. Exactly one, so the footnote's promise is unambiguous.
  it('takes its opt-out flag from the CLI own global flags', () => {
    expect(UPDATE_OPT_OUTS).toHaveLength(1);
  });

  // The claim paragraph is what several assertions below read, and an empty
  // string satisfies every `not.toMatch` on it. A page whose claim lost its
  // footnote marker would empty it, so it is asserted rather than assumed.
  it('has a claim paragraph carrying the footnote marker', () => {
    expect(CLAIM).not.toBe('');
  });

  /**
   * The update notice is the path that separates this page from the plugin's.
   * It runs after a command with no prompt (main.ts gates it on a TTY and on
   * this flag alone), so a footnote that named only the paths a user triggers
   * on purpose would describe the CLI as quieter than it is.
   */
  it('names the update notice, that it is on by default, and how to skip it', () => {
    expect(footnote).toMatch(/update notice/i);
    expect(footnote).toMatch(/npm view/);
    expect(footnote).toMatch(/on by default/i);
    // No `?? ' '` fallback: a footnote trivially contains a space, so that form
    // passed on exactly the broken derivation this assertion exists to catch.
    expect(footnote).toContain(String(UPDATE_OPT_OUTS[0]));
  });

  // The seam has to have produced something, or every derived assertion below
  // holds over an empty list and this whole group goes quietly vacuous.
  it('records the packages the update check really looks up', () => {
    expect(LOOKED_UP_PACKAGES.length).toBeGreaterThan(1);
  });

  /**
   * Every package the lookup asks for has to be named. The footnote used to say
   * `npm view` ran on "this package" — singular — while three packages crossed,
   * and a reader auditing their own egress from that sentence would expect one
   * request naming one package. Derived from `gatherReport`, so a fourth agent
   * gaining an npm package reddens the page until the page names it.
   */
  it.each(LOOKED_UP_PACKAGES)('names %s among the packages looked up', (pkg) => {
    expect(footnote).toContain(pkg);
  });

  /**
   * And the numeral in front of them, which was the one hand-written token left
   * in a sentence whose names are derived.
   *
   * Antigravity already declares an `npmPackage` and withholds only
   * `pluginName`/`marketplace`, so the day it gains a marketplace ref there are
   * four lookups: the `it.each` above reds on the missing NAME, someone adds the
   * name, and "three" silently understates the disclosure on a privacy page.
   * Spelling it from the same list is what makes both move together.
   */
  it('spells a lookup count that matches what the report actually asks for', () => {
    // Shares `countWord` with the path count below rather than carrying its own
    // copy of the numeral list — a second copy is free to run out at a different
    // length, and then one of the two counts silently stops being checked.
    expect(footnote).toContain(`${countWord(LOOKED_UP_PACKAGES.length)} \`npm view\` lookups`);
  });

  /**
   * And says what that does NOT tell the registry. The plugin lookups run with
   * an empty `installed` map above, so the registry learns which packages this
   * machine asked about — not which it has. The previous copy claimed the
   * opposite ("that it is installed here"), which overstates the disclosure in
   * the one direction a privacy footnote must not.
   */
  it('does not claim the registry learns what is installed', () => {
    expect(footnote).toMatch(/whether or not you have them installed/i);
    expect(footnote).toMatch(/asked about, not which it runs/i);
    expect(footnote).not.toMatch(/installed here/i);
  });

  it('names the package-manager shell-outs as the second path', () => {
    expect(footnote).toMatch(/aka plugins install/);
    expect(footnote).toMatch(/aka update/);
    expect(footnote).toMatch(/aka check-updates/);
    expect(footnote).toMatch(/`npm`/);
    expect(footnote).toMatch(/`claude`/);
    // `aka plugins install codex` spawns the `codex` CLI, not npm or claude
    // (cli-plugin-manager.ts's CliPluginBin is 'claude' | 'codex'). A page whose
    // claim is that the paths are enumerated cannot omit one of the binaries.
    expect(footnote).toMatch(/`codex`/);
  });

  // `aka check-updates` reaches the registry but installs nothing, so grouping
  // it under "commands that install software" misdescribes it in the other
  // direction — the reader cannot tell a read-only lookup from a mutation.
  it('separates the read-only lookup from the installing commands', () => {
    expect(footnote).toMatch(/look up or install/i);
    expect(footnote).toMatch(/only reads/i);
  });

  /**
   * `aka detections` reads and writes the local store — `detections.ts`'s
   * `applyUpdate` is `db.installedPacks.applyUpdate`, not a package-manager
   * spawn — so listing it as a shell-out overstates the CLI's egress.
   *
   * This is pinned rather than left to review because an earlier draft of this
   * very footnote made that mistake, and it is the plausible one to repeat: the
   * command's own summary says "and available updates", which reads networked.
   * A privacy footnote that overstates is a defect in the same way one that
   * understates is — both leave the reader unable to trust the page.
   */
  it('does not attribute network access to the local-only detections command', () => {
    expect(footnote).toMatch(/aka detections` is not one of them/);
    expect(footnote).toMatch(/opens no connection/);
  });

  /**
   * The same split the root README makes, against this page's own count: the
   * `aka-<name>` dispatch is named, and held OUTSIDE the count, because folding
   * it in would imply `ai-tc` sends something it does not while dropping it
   * would leave the count reading as a complete list of what can reach the
   * network from an `aka` invocation. Neither half works alone.
   */
  it('names the aka-<name> dispatch without folding it into the count', () => {
    expect(footnote).toMatch(/aka-<name>/);
    expect(footnote).toMatch(
      new RegExp(`not one of the ${countWord(CLI_EGRESS_PATHS.length)}`, 'i'),
    );
  });

  // The count word and the paths it counts, checked against EACH OTHER rather
  // than against a literal.
  it('states a count that matches the number of paths it enumerates', () => {
    expect(
      footnote,
      `the footnote must open by counting the ${String(CLI_EGRESS_PATHS.length)} paths in ` +
        'CLI_EGRESS_PATHS. If you added or removed one, move the count sentence with it.',
    ).toMatch(new RegExp(`${countWord(CLI_EGRESS_PATHS.length)} narrow paths`, 'i'));
  });

  it.each(CLI_EGRESS_PATHS)('enumerates the $name path', ({ marker }) => {
    // A count that agrees with a list nobody checked is half a guarantee. Each
    // path is NAMED, so the count cannot be satisfied by a list that lost one.
    expect(footnote).toMatch(marker);
  });

  /**
   * The sub-count, which closes the direction the total cannot see: a merge can
   * add a path to the PROSE without adding a row, and the total then agrees with
   * a table that has quietly fallen behind. Every path here but attach is a
   * spawn, so text carrying one also carries a claim about how many are.
   */
  it('states how many of those paths are child processes, and counts them right', () => {
    const spawned = CLI_EGRESS_PATHS.filter((p) => p.childProcess).length;
    expect(
      footnote,
      `the footnote must say ${countWord(spawned)} of the paths are child processes — the rows ` +
        'in CLI_EGRESS_PATHS marked childProcess. The remainder open a socket from the source.',
    ).toMatch(new RegExp(`${countWord(spawned)} are child processes`, 'i'));
  });

  /**
   * Two claims this page carried that attached mode retires. Both are the kind a
   * merge keeps verbatim, because they read as settled background rather than as
   * a fact about the current tree.
   *
   * The second one is banned even though it is still LITERALLY TRUE, and that is
   * the point worth writing down. `@akasecurity/remote` uses `node:https`, so
   * "the source uses no `fetch`" remains accurate — but on this page it sat in
   * the opening reassurance as the evidence for "no built-in network client",
   * which is now false. A true sentence doing false work is the worst failure a
   * privacy footnote has, because it survives every fact-check and still leaves
   * the reader believing nothing opens a socket. Name the client instead.
   */
  it('no longer claims every path is a child process, or that the source has no client', () => {
    expect(footnote).not.toMatch(/both through child processes/i);
    expect(footnote).not.toMatch(/no built-in network client/i);
    expect(footnote).not.toMatch(/the source uses no `?fetch`?/i);
  });

  /**
   * And no longer claims attach is ALONE in opening one. That sentence was true
   * for as long as attach was the only socket this CLI's own source opened, and
   * it is the shape that survives a merge untouched: it reads as settled
   * background rather than as a count, so nothing about adding a second such
   * path makes it look stale. The two count assertions above cannot see it —
   * both are satisfied by a footnote that enumerates four paths and then
   * contradicts itself in a sentence about one of them.
   */
  it('no longer claims attach is the only path that opens a connection from the source', () => {
    expect(footnote).not.toMatch(/the only path where this CLI's own source opens a connection/i);
  });

  /**
   * The scan forward is the one path here that is BOTH default-on once attached
   * and skippable, so the footnote owes a reader the same two things the update
   * notice owes them: what crosses, and what to type to stop it. Naming the path
   * (the `it.each` above) is not enough — a sentence that mentions `aka scan`
   * and stops there tells an auditor nothing they could act on.
   */
  it('says what the scan forward carries and how to skip it', () => {
    expect(footnote).toMatch(/--no-forward/);
    expect(footnote).toMatch(/no source text/i);
    // The counterpart claim, which is what makes "no source text" a boundary
    // rather than a reassurance: what DOES cross is named.
    expect(footnote).toMatch(/call sites/i);
    // And that an unattached machine is not on this path at all.
    expect(footnote).toMatch(/unattached machine sends nothing/i);
  });

  it('disclaims knowledge of what the dispatched program does', () => {
    expect(footnote).toMatch(/does not bundle, pin or verify it/i);
  });

  /**
   * The handoff is the one child process on this page that carries the user's
   * content, so naming it is not enough. The footnote owes what crosses, to
   * whom, what is masked and what is not, and how to stop short of sending.
   */
  it('says what the handoff carries, to whom, and how to start nothing', () => {
    expect(footnote).toMatch(/sends it to its own model provider/i);
    expect(footnote).toMatch(/one child process here that carries your content/i);
    expect(footnote).toMatch(/most recent ones/i);
    expect(footnote).toMatch(/last replies/i);
    expect(footnote).toMatch(/git status --short/);
    expect(footnote).toMatch(/bundled detection rules find masked/i);
    // The boundary of the masking, stated rather than implied.
    expect(footnote).toMatch(/everything else as it was written/i);
    expect(footnote).toContain('`aka handoff <agent> --print`');
    expect(footnote).toMatch(/runs only when you type it/i);
  });

  const agents = Object.values(HANDOFF_AGENTS);
  const listed = (words: readonly string[]): string =>
    `${words
      .slice(0, -1)
      .map((word) => `\`${word}\``)
      .join(', ')} or \`${words.at(-1) ?? ''}\``;

  // What the user types, from the table the command reads its targets from: the
  // whole usage form, so a word the command would refuse cannot be documented.
  it('shows the command with exactly the targets it accepts', () => {
    expect(footnote).toContain(`\`aka handoff <${agents.map((a) => a.name).join('|')}>\``);
  });

  // The command each target is started with, named as what runs, not as what
  // is typed.
  it('names the commands it runs, apart from the targets', () => {
    expect(footnote).toContain(`(by running ${listed(agents.map((a) => a.command))})`);
  });

  it('shows --print with the target it needs', () => {
    expect(footnote).toContain('`aka handoff <agent> --print`');
    expect(footnote).not.toContain('`aka handoff --print`');
  });

  it('offers the same targets in completion as the command accepts', () => {
    expect(COMMAND_SPECS.find((spec) => spec.name === 'handoff')?.args).toEqual(
      agents.map((a) => a.name),
    );
  });

  // The handoff sends masked text to a model, so the judge may be called the
  // only path to a model only for what it alone sends: the raw value.
  it('does not call the judge the only path that sends data to a model', () => {
    expect(footnote).not.toMatch(/the one path that sends your data to a model/i);
    expect(footnote).toMatch(/the one path that sends a raw, unmasked finding to a model/i);
  });

  /**
   * The judge is the one path that carries the user's own data, and it is the
   * plugin's. Saying so is what keeps this page honest in both directions: a
   * reader must not conclude the CLI sends findings, nor that the product never
   * sends anything. The page hands the payload off to the plugin README rather
   * than restating it — a second copy of that field list is a second thing that
   * can drift, which is why no assertion here asks for one.
   */
  it('attributes the judge to the plugin and points at the page that details it', () => {
    expect(footnote).toMatch(/\/aka:setup/);
    expect(footnote).toMatch(/plugin rather than to this CLI/i);
    expect(footnote).toContain('plugins/claude-code/README.md');
  });

  /**
   * The page hands the PAYLOAD off to the plugin README, but it still makes two
   * substantive claims of its own — that the calibration reaches the model API,
   * and that it sits behind two separate opt-ins. Those are consent claims, and
   * the tier split put every judge assertion in JUDGE_READMES, which excludes
   * this page: a product collapsing to a single gate would redden the two judge
   * pages while this one went on promising two, with nothing to catch it.
   *
   * So they are pinned here. This is not the payload table returning — the
   * TriageHit field list deliberately stays off this page — it is the narrower
   * rule that a page may not make a consent claim no guard holds.
   */
  it('pins the consent claims it makes about the judge', () => {
    expect(footnote).toMatch(/model API/);
    expect(footnote).toMatch(/two separate opt-ins/i);
  });

  /**
   * The shared suite's inline-exception case is satisfied on this page by the
   * word "scanned" inside the claim itself, which is the claim's own wording
   * rather than an exception — so it would pass over a page that named no
   * exception at all. This is the non-vacuous form for this page: the claim
   * paragraph has to name the paths before the reader reaches the marker.
   *
   * Read against CLAIM, not the whole body. `aka plugins` occurs in the command
   * table and the install snippet further down, so the body form of this
   * assertion could not fail — the page was free to drop the exception from the
   * claim and stay green, which is the vacuity this case was written to remove.
   */
  it('names the exceptions in the claim itself, not only in the footnote', () => {
    expect(CLAIM).toMatch(/version check/i);
    // Every command that reaches the registry, not just the one that installs.
    // The claim named `aka plugins` alone while the footnote below it also named
    // `aka update` and `aka check-updates` — so the sentence a reader quotes was
    // narrower than the correction underneath it, and someone running
    // `aka check-updates` would believe it stayed on the machine.
    expect(CLAIM).toMatch(/aka plugins/);
    expect(CLAIM).toMatch(/aka update/);
    expect(CLAIM).toMatch(/aka check-updates/);
  });

  /**
   * The sentence this page used to carry — "Everything runs on your machine" —
   * read as absolute beside a default-on registry ping. The scoped form is what
   * the other two front doors already use, and it is the substance of the fix
   * rather than the footnote: a marker cannot rescue a claim the body overstates.
   */
  it('scopes the locality claim rather than claiming everything is local', () => {
    // Negative over the whole body (the absolute form must not reappear
    // anywhere a reader meets it), positive over the claim itself.
    expect(body).not.toMatch(/Everything runs on your machine/i);
    expect(CLAIM).toMatch(/Detection, enforcement, and your store run on your machine/);
  });
});

/**
 * The CLI page's own pins on the work-subscription sentences: in the body
 * paragraph that introduces a personal device, and in the egress footnote that
 * corrects the page's locality claim. The sentence on prohibited models names
 * any folder of a work-subscription session. The plugin suite pins the whole
 * sentence group.
 */
describe('cli/README.md work-subscription disclosure', () => {
  const PHRASES = [
    "sends everything it records from its first reply on, from any folder, with that folder's project and branch names",
    "To tell whether a session is one, the device reads Claude Code's login file, the session's own log, and Claude Code's settings files (the project's own included) and environment variables that choose the account or provider, and compares the signed-in email with the account that attached the device. The check sends none of what it reads, though the token usage and tool calls read from that same log are forwarded with the rest of the activity of a recognised session or of one signed in to an account enrolled by hand.",
    'an API key or another provider, a reply written before the device has confirmed the account, and the rest of a session whose organization changes follow the repository rule;',
    '`aka enroll --account` enrolls by hand an account the device cannot recognise, and the Claude Code sessions of an account enrolled that way then forward from their first reply on whatever the plan or email, though not under an API key or another provider.',
    '`aka unenroll --work-subscriptions` turns recognition off on this device',
    'it turns off only the automatic recognition, so while it is off, enrolled repositories and accounts enrolled by hand still forward (`aka unenroll --account` stops an account)',
    'A machine whose connection an administrator manages attaches machine-wide only, so it has no personal-device mode and no such opt-out.',
  ];

  it('says each phrase in the body and in the egress footnote', () => {
    for (const phrase of PHRASES) {
      expect(body).toContain(phrase);
      expect(footnote).toContain(phrase);
    }
  });

  it('says a reply waits for the device to confirm the account, not for the login file to show the plan or the account', () => {
    expect(body).not.toMatch(/login file shows? the (?:plan|account)/);
    expect(footnote).not.toMatch(/login file shows? the (?:plan|account)/);
  });

  it('names the Claude Code sessions of an account enrolled by hand where it lists what is forwarded', () => {
    expect(body).toContain(
      'signed in to a recognised work subscription or to an account you enroll by hand with `aka enroll --account`',
    );
    expect(footnote).toContain(
      'signed in to a recognised work subscription or to an account enrolled by hand with `aka enroll --account`',
    );
  });

  it('refuses prohibited models in any folder of a work-subscription or hand-enrolled session, not only in enrolled repositories', () => {
    expect(body).toContain(
      'the models it prohibits are refused only in the repositories you enroll and in any folder of a session signed in to a recognised work subscription or to an account you enroll by hand)',
    );
    expect(body).not.toMatch(/refused only in the repositories you enroll\)/);
  });

  it('never ties a work subscription or a plan to the organization', () => {
    expect(body).not.toMatch(/(?:plan|subscription) of your organization/i);
    expect(footnote).not.toMatch(/(?:plan|subscription) of your organization/i);
  });

  it('says the browser extension chat session start also fetches the sighting key', () => {
    expect(body).toContain(
      "so the machine still pulls the organization's policy and its sighting key and sends its device report",
    );
  });
});

/**
 * The CLI page's own pins on the Codex work-subscription sentences, in its body
 * paragraph and in the egress footnote. The plugin suite pins the whole sentence
 * group on this page; these pin the phrase of each sentence a reader quotes, on
 * the parse this suite already makes of the page. Each phrase is Codex's own, so
 * the Claude Code sentences beside them cannot satisfy it.
 */
describe('cli/README.md Codex work-subscription disclosure', () => {
  const CODEX_PHRASES = [
    'A Codex thread counts as a work subscription when it is new and signed in with ChatGPT to a Business, Team, Enterprise or Edu workspace',
    "with its login saved in Codex's login file and OpenAI as the provider",
    "Such a thread sends everything it records, from any folder, with that folder's project and branch names, and your organization's prohibited models are refused in any folder of it.",
    "the device reads Codex's login file, the first line of the thread's own log and the environment variables that choose the account or provider",
    "the login's workspace with the one that created the thread",
    "the token usage and tool calls read from that thread's log are forwarded with the rest of the activity of a recognised thread or of one signed in to a workspace enrolled by hand",
    'A token refresh keeps a recognised thread forwarding; a switch to another workspace or email, to a plan that does not count, or to another login mode ends it for the rest of that thread.',
    "A resumed thread, a personal plan, a service account, another email, a saved login that uses an API key or any login mode other than ChatGPT, a `CODEX_API_KEY` or `CODEX_ACCESS_TOKEN` in the environment, an `OPENAI_BASE_URL` naming a host other than api.openai.com, a thread whose log does not name OpenAI as its provider or the login's workspace as its creator, and a login Codex keeps outside its login file (in the system keychain, for one) follow the repository rule.",
    'A Codex thread whose first log line is not on disk when it starts is checked again at its next prompt or tool call: its session record and the token usage and tool calls read from its log follow the repository rule, and its prompts, tool calls and results forward from any folder from that check on if the workspace is then recognised or enrolled by hand; if the line is still missing then, it follows the repository rule for the rest of the thread.',
    'the Codex threads of a workspace enrolled that way then forward whatever the plan or email, though not a resumed thread, one whose saved login uses an API key or any login mode other than ChatGPT, one with a `CODEX_API_KEY` or `CODEX_ACCESS_TOKEN` in the environment, one with an `OPENAI_BASE_URL` naming a host other than api.openai.com, one whose log does not name OpenAI as its provider, or one whose login Codex keeps outside its login file',
    '`aka unenroll --work-subscriptions` turns the recognition of Codex threads off too',
  ];

  it.each(CODEX_PHRASES)('says %j in the body', (phrase) => {
    expect(body).toContain(phrase);
  });

  it.each(CODEX_PHRASES)('says %j in the egress footnote', (phrase) => {
    expect(footnote).toContain(phrase);
  });

  it('says only a plan that does not count ends a thread, never any change of plan', () => {
    for (const text of [body, footnote]) {
      expect(text).toContain('to a plan that does not count');
      expect(text).not.toContain('a switch of workspace, email, plan or login mode');
    }
  });

  it('drops the unnamed API key, token and gateway wording from the Codex sentences', () => {
    for (const text of [body, footnote]) {
      expect(text).not.toContain('an API key or access token');
      expect(text).not.toContain('one under an API key');
      expect(text).not.toContain('(in the environment or as the login)');
      expect(text).not.toContain('another provider or a gateway');
    }
  });

  it('names Codex sessions where the body and the footnote sum up what a personal device forwards', () => {
    for (const text of [body, footnote]) {
      expect(text).toContain(
        'Claude Code and Codex sessions signed in to a recognised work subscription or to an account',
      );
      expect(text).not.toContain(
        'Claude Code sessions signed in to a recognised work subscription',
      );
    }
  });
});

/**
 * The command table and the manifest the help is built from describe the two
 * enrollment verbs in the same words: an enrolled Claude account sends its
 * Claude Code sessions as well as its claude.ai chats.
 */
describe('cli/README.md enrollment commands', () => {
  const ENROLL = 'Claude accounts (Claude Code sessions and claude.ai chats)';
  const row = (verb: string): string =>
    new RegExp(`\\| \`aka ${verb}\` \\|[^|]*\\|`).exec(body)?.[0] ?? '';

  it('names the Claude accounts an enrollment covers in the command table', () => {
    expect(row('enroll')).not.toBe('');
    expect(row('enroll')).toContain(`choose which repositories and ${ENROLL} are sent`);
    expect(row('unenroll')).toContain('Stop sending a repository or a Claude account');
    expect(row('unenroll')).not.toContain('claude.ai account');
  });

  it('says the same in the help summaries', () => {
    const summary = (name: string): string =>
      COMMAND_SPECS.find((spec) => spec.name === name)?.summary ?? '';
    expect(summary('enroll')).toContain(
      `which repositories and ${ENROLL} a scoped attachment sends`,
    );
    expect(summary('unenroll')).toBe(
      'Stop sending a repository or a Claude account from a scoped attachment',
    );
  });
});
