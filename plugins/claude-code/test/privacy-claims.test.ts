/**
 * The READMEs are product surface: their privacy claims get quoted into security
 * reviews and procurement answers long after anyone reads the footnote. Each one
 * makes a locality claim about data, and each is qualified by an `[^egress]`
 * footnote because some path really does reach the network.
 *
 * These guards keep the claim and the qualifier from drifting apart: an absolute
 * "nothing leaves" sentence must not stand on its own, and the footnote that
 * carries the correction must keep naming what crosses.
 *
 * Two tiers, because the pages do not make the same claim. Every front door
 * carries the locality claim and so owes a footnote; only the pages that
 * describe the `/aka:setup` judge owe the payload disclosure, since the judge is
 * plugin surface and the CLI ships no judge. Folding the CLI page into one tier
 * would demand it describe a `TriageHit` it never sends — copy that overstates
 * what a reader is consenting to is its own kind of wrong answer.
 *
 * Which files are covered is DERIVED from the tree rather than listed. A
 * hand-written list is what let `cli/README.md` carry an unqualified
 * "nothing leaves your computer" for as long as it did: the page was not
 * unguarded by decision, it was unguarded because nobody added it.
 *
 * That derivation lives in packages/eslint-config/test/privacy-claim-coverage.test.js,
 * NOT here, and the reason is turbo's cache rather than tidiness: this task's
 * `inputs` hash only two READMEs, so a new front door elsewhere in the tree
 * left this package's hash byte-identical and CI replayed a cached pass. Only
 * that task's inputs hash the whole workspace. The list below stays here
 * because the TIER split is this suite's own business; the guard over there
 * reads it.
 *
 * Two other guards read these same files and can redden on the same edit:
 * packages/persistence/test/at-rest-docs.test.ts covers the at-rest posture and
 * the SECURITY.md link, and cli/test/privacy-claims.test.ts covers the CLI
 * footnote's own disclosures, which derive from the CLI's flags.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { CODEX_ACCOUNT_ENV_NAMES, CODEX_CREDENTIAL_ENV } from '@akasecurity/plugin-sdk/account';
import { TriageHit } from '@akasecurity/schema';
import { describe, expect, it } from 'vitest';

const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const PLUGIN_ROOT = fileURLToPath(new URL('../', import.meta.url));

/**
 * One repo-relative posix path, read from the repo root. Rows are addressed by
 * that path and by no other route, so `name` can serve as both the label and
 * the location — a second field holding the path would be free to name one page
 * and read another.
 */
const repoFile = (relative: string): string => readFileSync(join(REPO_ROOT, relative), 'utf8');

// A footnote definition line — the place the correction lives. Everything else is
// body prose a reader (or a quoter) sees first.
const isFootnoteDefinition = (line: string): boolean => /^\[\^[^\]]+]:/.test(line);

// Claims that data does not go anywhere. Each one needs its qualifier attached.
const LOCALITY_CLAIM =
  /nothing (?:leaves|is sent)|never (?:leaves|send)|not sent to a model|no scanning happens off|scanned off your/i;

// Every footnote definition on a page, whitespace-normalized into one string —
// the correction, as a reader following the marker would meet it. One helper
// because three call sites want it; three copies would be free to normalize
// differently while every assertion still passed.
const footnoteOf = (text: string): string =>
  text.split('\n').filter(isFootnoteDefinition).join(' ').replace(/\s+/g, ' ');

/**
 * Body paragraphs — everything a reader (or a quoter) meets before the footnote.
 *
 * `.trim()` before the split is load-bearing, and is the same fix the CLI copy
 * carries: a footnote paragraph at the END of a page keeps the file's trailing
 * newline, so it splits to `['[^egress]: …', '']`, `.every()` is false, the
 * negation keeps it, and the correction is classified as body prose. Moving a
 * footnote to the bottom of a page is a pure formatting edit, so nothing would
 * warn that it had turned `names the exception inline` into a case the footnote
 * satisfies by itself.
 */
const paragraphs = (text: string): string[] =>
  text
    .split(/\n{2,}/)
    .filter((p) => !p.trim().split('\n').every(isFootnoteDefinition))
    .filter((p) => p.trim() !== '');

/**
 * Every shipped front door, whether it describes the judge, and whether it
 * describes Claude Code sessions.
 *
 * `describesJudge` is the tier split, and it is a property of the page rather
 * than a convenience: the root README introduces the whole product and the
 * plugin README documents the harness that runs `/aka:setup`, so both send a
 * reader into the calibration. The CLI page ships no judge and points at the
 * plugin page for that payload instead, and the Copilot page ships none at all.
 *
 * `describesClaudeCode` selects the pages that owe the Claude Code sentences: the
 * work-subscription rule and what a Claude Code session start sends of its
 * configuration. The Copilot plugin page describes that plugin only: a Copilot
 * session forwards from enrolled repositories alone, so the Claude Code rule
 * would be a claim about a harness the page does not cover.
 */
const CLASSIFIED_READMES = [
  { name: 'README.md', describesJudge: true, describesClaudeCode: true },
  { name: 'cli/README.md', describesJudge: false, describesClaudeCode: true },
  { name: 'plugins/claude-code/README.md', describesJudge: true, describesClaudeCode: true },
  { name: 'plugins/copilot/README.md', describesJudge: false, describesClaudeCode: false },
] as const;

// `name` IS the location — there is deliberately no second field holding the
// path. Carrying both let them drift: a row could name one page and read
// another, and the coverage case below (which compares names) would keep
// passing while every assertion ran over the wrong file.
const READMES = CLASSIFIED_READMES.map((r) => ({ ...r, text: repoFile(r.name) }));
const JUDGE_READMES = READMES.filter((r) => r.describesJudge);

describe('locality-claim coverage', () => {
  // Both tiers run through `describe.each`, which registers nothing at all for an
  // empty array — so a mis-set flag that empties a tier would delete its cases
  // and report green. Neither count is allowed to reach zero.
  it('leaves neither tier empty', () => {
    expect(READMES.length).toBeGreaterThan(0);
    expect(JUDGE_READMES.length).toBeGreaterThan(0);
  });
});

describe.each(READMES)('$name privacy claims', ({ text }) => {
  it('attaches the egress footnote to every locality claim in the body', () => {
    const unqualified = paragraphs(text).filter(
      (p) => LOCALITY_CLAIM.test(p) && !p.includes('[^egress]'),
    );
    expect(unqualified).toEqual([]);
  });

  // A footnote marker is a superscript link to the bottom of the page. It is not
  // enough on its own to carry a claim the calibration path contradicts outright,
  // so the exception has to be readable without following the link.
  it('names the exception inline, not only in the footnote', () => {
    const body = paragraphs(text)
      .filter((p) => LOCALITY_CLAIM.test(p))
      .join('\n');
    expect(body).toMatch(/\/aka:setup|calibration|scanned/i);
  });

  const footnote = footnoteOf(text);

  it('has an egress footnote', () => {
    expect(footnote).toContain('[^egress]:');
  });

  // A lint rule DOES ban `fetch` now (`no-restricted-globals` and friends in
  // packages/eslint-config, documented in CLAUDE.md §4), so this is no longer the
  // false claim it once was. The guard stays for a different reason: nothing ties
  // README prose to that config, so an enforcement claim here would silently
  // outlive the rule that justified it.
  it('does not claim `fetch` is enforced by tooling', () => {
    expect(text).not.toMatch(/`?fetch`? is banned/i);
    expect(text).not.toMatch(/`?fetch`? is blocked/i);
  });

  /**
   * Every front door once opened by promising the source contained no network
   * client at all. Attached mode retires that product-wide, so it is guarded
   * product-wide rather than per page — the claim's whole failure mode is being
   * carried across a merge on a page nobody thought to re-read.
   *
   * The `fetch` half is banned though it is still LITERALLY TRUE:
   * `@akasecurity/remote` uses `node:https`, so "the source uses no `fetch`"
   * remains accurate — but it sat in these footnotes as the EVIDENCE for "no
   * built-in network client", which is false now. A true sentence doing false
   * work is the worst failure a privacy page has: it survives every fact-check
   * and still leaves the reader believing nothing opens a socket. Name the
   * client instead, as the root footnote does.
   */
  it('does not claim the source contains no network client', () => {
    expect(text).not.toMatch(/no built-in network client/i);
    expect(text).not.toMatch(/the source uses no `?fetch`?/i);
  });
});

/**
 * A page that tells a reader a personal device keeps other repositories local
 * has to say, in the same breath, what that device still sends. The policy pull
 * and the device report are not limited to the repositories a user enrolls: a
 * session that starts anywhere on the machine, outside any repository or in a
 * browser chat, triggers them, and the report's finding counts and dates are for
 * everything recorded on the machine. A personal device's report also says that
 * it is one; a machine-wide attachment's report carries no such mark. The check
 * for device commands runs only where a scan is available, which a browser chat
 * is not. A page that stops at "stays local" reads as if nothing derived from
 * the other repositories leaves.
 *
 * ONE sentence says it on every page, so the pages cannot drift apart.
 */
// Selected by what a page claims, not by how it spells the flag: "scoped mode"
// and "personal device" make the same promise as `--scoped` does.
const SCOPED_CLAIM = /\bscoped\b|personal device/i;
const SCOPED_READMES = READMES.filter((r) => SCOPED_CLAIM.test(r.text));
const SECURITY_DATA_IN_TRANSIT = repoFile('SECURITY.md')
  .split(/^## /m)
  .find((section) => section.startsWith('Data in transit'));

const flat = (text: string): string => text.replace(/\s+/g, ' ');
const REPORT_SENTENCE =
  'Whenever a session starts anywhere on this machine, in a repository or not (a browser chat ' +
  "included), the machine pulls the deployment's policy (at most every 15 minutes) and its " +
  'sighting key (when none is stored, the stored one is a day old, or an older version it holds has stopped being accepted) and sends it ' +
  'a device report (at most hourly): a device identifier, host name, versions, detection packs, ' +
  'policy counts, finding counts and dates for everything recorded on the machine, and, when the ' +
  'machine is attached as a personal device, the fact that it is one. Where a scan is available ' +
  '(the coding-agent plugins, not a browser chat), the same session start also checks it for ' +
  'device commands.';
// What a machine attached machine-wide sends of the Claude Code configuration a session start
// scanned, and when.
const CONFIG_INVENTORY_SENTENCE =
  'A machine attached machine-wide also sends the Claude Code configuration a Claude Code ' +
  "session start's scan found, with the next policy pull rather than during the session " +
  'start, and only when it differs from what was last sent, or was last sent an hour or more ' +
  'ago and a session start has scanned it again since: each skill, hook, MCP server and ' +
  'configuration file, with its name, scope, file path and the plugin or marketplace it ' +
  "came from; a skill's description, version and modification time; a hook's event, " +
  "matcher, command and timeout, and an MCP server's transport and command or URL, each " +
  'description, command and URL with any secret the bundled detection rules find masked, ' +
  "and an MCP server's URL also stripped of its credentials and query values; the names of " +
  "an MCP server's environment variables, never their values; a configuration file's kind, " +
  'modification time and a summary of its shape (key names, line and entry counts), never ' +
  "its contents; and the repository's remote URL with any credentials and query removed, or " +
  "the working directory where it has none, that the project's own items belong to. A " +
  'machine attached with `--scoped` keeps this configuration on the machine.';
// The sentence as it stood before the report said whether the machine is a personal device.
// A page that kept it beside the new one would say two different things about the report.
const PREVIOUS_REPORT_SENTENCE =
  'Whenever a session starts anywhere on this machine, in a repository or not (a browser chat ' +
  "included), the machine pulls the deployment's policy (at most every 15 minutes) and sends it " +
  'a device report (at most hourly): a device identifier, host name, versions, detection packs, ' +
  'policy counts, and finding counts and dates for everything recorded on the machine. Where a ' +
  'scan is available (the coding-agent plugins, not a browser chat), the same session start also ' +
  'checks it for device commands.';
// What the sentence replaced, each of which said less than what is sent.
const REPORT_OLD_PHRASES = [
  /across every repository/i,
  /when a session runs/i,
  /when any session runs/i,
  /findings recorded on the machine/i,
];

describe('scoped attachment claims', () => {
  it('covers the pages that describe it, and the security page', () => {
    expect(SCOPED_READMES.map((r) => r.name)).toEqual([
      'README.md',
      'cli/README.md',
      'plugins/claude-code/README.md',
      'plugins/copilot/README.md',
    ]);
    expect(SECURITY_DATA_IN_TRANSIT).toBeDefined();
  });

  describe.each(SCOPED_READMES)('$name', ({ text }) => {
    // Where the page makes the claim: its body paragraphs, or its egress
    // footnote when that is the only place it says it, as the plugin page does.
    const body = paragraphs(text).filter((p) => SCOPED_CLAIM.test(p));
    const claim = flat((body.length > 0 ? body : [footnoteOf(text)]).join('\n'));

    it('says a personal device still sends the report and pulls the policy, in the one sentence', () => {
      expect(claim).toContain(REPORT_SENTENCE);
    });

    it('says the same in the egress footnote', () => {
      expect(flat(footnoteOf(text))).toContain(REPORT_SENTENCE);
    });

    it('does not use the wording that said less', () => {
      for (const old of REPORT_OLD_PHRASES) {
        expect(claim).not.toMatch(old);
        expect(flat(footnoteOf(text))).not.toMatch(old);
      }
    });

    it('keeps no copy of the sentence that left the personal-device mark out', () => {
      expect(flat(text)).not.toContain(PREVIOUS_REPORT_SENTENCE);
    });

    it('never lists the policy pull and the device report without the sighting-key fetch', () => {
      expect(flat(text)).not.toContain(
        "pulls the deployment's policy (at most every 15 minutes) and sends it a device report",
      );
    });

    it('limits what is forwarded to activity, not to the repositories themselves', () => {
      expect(claim).toMatch(
        /only activity from the repositories you enroll|activity only from the repositories enrolled/i,
      );
      expect(claim).not.toMatch(/forwards only the repositories you enroll/i);
    });
  });

  it('says in SECURITY.md that the report, the policy pull and the command check go either way', () => {
    const section = flat(SECURITY_DATA_IN_TRANSIT ?? '');
    expect(section).toContain(REPORT_SENTENCE);
    for (const old of REPORT_OLD_PHRASES) expect(section).not.toMatch(old);
    // What the count covers: findings on captured events, from every session.
    expect(section).toMatch(
      /findings detected in captured prompts, responses, code changes and tool uses, from every session/i,
    );
    expect(section).not.toContain(PREVIOUS_REPORT_SENTENCE);
    // They go on either kind, but the report is not the same on both: a scoped
    // machine's says that it is attached as a personal device.
    expect(section).toContain(
      'The policy pull, the sighting-key fetch, the command check and the device report are the ' +
        "exception: they go on either kind of attachment, whatever is enrolled, and a scoped machine's " +
        'report also says that it is attached as a personal device.',
    );
    expect(section).not.toMatch(/the same way on either kind of attachment/i);
    // What enrolling queues under the history grant is said where the scoped mode is
    // introduced, not in the paragraph on what the grant covers on any attachment.
    expect(section).toContain(
      'everything else stays on the machine. Under the `aka sync-history` ' +
        'grant, enrolling a repository or an account also queues the captures still kept for it, ' +
        'including those a repository recorded between attaching and enrolling.',
    );
    expect(section).not.toMatch(/\ball of the above\b/i);
  });
});

// The one request a personal device makes beyond the policy pull, the device
// report and the command check, said beside them. It is repeated until the
// device has an answer, and syncs that overlap can each send it, so the page
// never says it is made once.
const WHOAMI_SENTENCE =
  'On a personal device, the background sync also asks the deployment which account its key ' +
  'belongs to, and asks again at later syncs until the device has an answer; syncs that ' +
  'overlap can each send one.';
const WHOAMI_ONCE = /asks (?:the|that) deployment once\b|\bonce which account\b/i;

describe('the identity request on a personal device', () => {
  describe.each(SCOPED_READMES)('$name', ({ text }) => {
    // The page's body paragraphs on a personal device, or its egress footnote
    // when that is the only place it describes one.
    const body = paragraphs(text).filter((p) => SCOPED_CLAIM.test(p));
    const claim = flat((body.length > 0 ? body : [footnoteOf(text)]).join('\n'));

    it('says the background sync asks until the device has an answer, and that syncs can overlap', () => {
      expect(claim).toContain(`device commands. ${WHOAMI_SENTENCE}`);
    });

    it('says the same in the egress footnote', () => {
      expect(flat(footnoteOf(text))).toContain(WHOAMI_SENTENCE);
    });

    it('does not say the request is made once', () => {
      expect(flat(text)).not.toMatch(WHOAMI_ONCE);
    });
  });

  it('says it in SECURITY.md, beside the policy pull and the device report', () => {
    expect(flat(SECURITY_DATA_IN_TRANSIT ?? '')).toContain(`device commands. ${WHOAMI_SENTENCE}`);
  });

  it('does not say it in SECURITY.md as a request made once', () => {
    expect(flat(SECURITY_DATA_IN_TRANSIT ?? '')).not.toMatch(WHOAMI_ONCE);
  });
});

/**
 * A Claude Code session signed in to a work subscription forwards everything it
 * records from its first reply on, from any folder. Every page that describes a
 * personal device says so in the same words: how the device tells and what that
 * check sends, the cases that keep to the repository rule, the account enrolled
 * by hand, that a recognised organization never selects a claude.ai chat, that
 * existing devices start with the plugin update, and the opt-out with the
 * machines that have none.
 */
const CLAUDE_WORK_SENTENCE =
  'A Claude Code session counts as a work subscription when it is signed in through claude.ai to a ' +
  'Team or Enterprise plan under the same email as the AKA account that ' +
  'attached the device. Such a session sends everything it records from its first reply on, from ' +
  "any folder, with that folder's project and branch names, and your organization's prohibited " +
  "models are refused in any folder of it. To tell whether a session is one, the device reads Claude Code's " +
  "login file, the session's own log, and Claude Code's settings files (the project's own included) " +
  'and environment variables that choose the account or provider, and compares the signed-in email ' +
  'with the account that attached the device. The check sends none of what it reads, though the ' +
  'token usage and tool calls read from that same log are forwarded with the rest of the activity ' +
  'of a recognised session or of one signed in to an account enrolled by hand. The first prompt of a ' +
  'new session, a personal plan, another email, an API key or another provider, a reply written ' +
  'before the device has confirmed the account, and the rest of a session whose organization ' +
  'changes follow the repository rule; `aka enroll --account` enrolls ' +
  'by hand an account the device cannot recognise, and the Claude Code sessions of an account ' +
  'enrolled that way then forward from their first reply on whatever the plan or email, though not ' +
  'under an API key or another provider. An organization recognised this way ' +
  'never records or forwards a claude.ai chat. A personal device that attached before its plugin ' +
  'could recognise work subscriptions starts recognising them when the plugin updates, with no new ' +
  'prompt, so update `aka` first. `aka unenroll --work-subscriptions` ' +
  'turns recognition off on this device and `aka enroll --work-subscriptions` turns it back on; ' +
  'it turns off only the automatic recognition, so while it is off, enrolled repositories and ' +
  'accounts enrolled by hand still forward (`aka unenroll --account` stops an account), and your ' +
  "organization's model restrictions apply only to them. A machine whose connection an " +
  'administrator manages attaches machine-wide only, so it has no personal-device mode and no such ' +
  'opt-out.';

// No page says a reply waits for Claude Code's login file to show the plan or the account.
const LOGIN_FILE_WORDING = /login file shows? the (?:plan|account)/;

// Every list of what a personal device sends names the Claude Code sessions of an account
// enrolled by hand beside those of a recognised work subscription, because an account enrolled
// with `aka enroll --account` forwards its Claude Code sessions whatever the opt-out says.
const HAND_ENROLLED_LIST =
  /signed in to a recognised work subscription or to an account (?:you enroll|enrolled) by hand with `aka enroll --account`/;

// The scoped pages that describe Claude Code sessions. Never empty: every page
// but the Copilot one does, and the case below refuses a filter that drops them.
const CLAUDE_CODE_SCOPED_READMES = SCOPED_READMES.filter((r) => r.describesClaudeCode);

describe('Claude Code work-subscription claims', () => {
  it('runs over every scoped page that describes Claude Code', () => {
    expect(CLAUDE_CODE_SCOPED_READMES.map((r) => r.name)).toEqual([
      'README.md',
      'cli/README.md',
      'plugins/claude-code/README.md',
    ]);
  });

  describe.each(CLAUDE_CODE_SCOPED_READMES)('$name', ({ text }) => {
    // Where the page describes a personal device: its body paragraphs, or its
    // egress footnote when that is the only place it does, as the plugin page.
    const body = paragraphs(text).filter((p) => SCOPED_CLAIM.test(p));
    const claim = flat((body.length > 0 ? body : [footnoteOf(text)]).join('\n'));

    it('says what a recognised work subscription forwards, in the one sentence group', () => {
      expect(claim).toContain(CLAUDE_WORK_SENTENCE);
    });

    it('says the same in the egress footnote', () => {
      expect(flat(footnoteOf(text))).toContain(CLAUDE_WORK_SENTENCE);
    });

    it('never says the device sends the login email, plan or account id', () => {
      expect(flat(text)).not.toMatch(/sends? (?:the|your) (?:login )?(?:email|plan|account id)/i);
    });

    it('says a reply waits for the device to confirm the account, not for the login file to show the plan or the account', () => {
      expect(flat(text)).toContain('a reply written before the device has confirmed the account');
      expect(flat(text)).not.toMatch(LOGIN_FILE_WORDING);
    });

    it('does not say the device reads only part of the login file', () => {
      expect(flat(text)).not.toMatch(/reads only the email/i);
      expect(flat(text)).not.toContain('own login file');
    });

    it('names the Claude Code sessions of an account enrolled by hand where it lists what is forwarded', () => {
      expect(claim).toMatch(HAND_ENROLLED_LIST);
      expect(flat(footnoteOf(text))).toMatch(HAND_ENROLLED_LIST);
    });

    it('never ties a work subscription or a plan to the organization', () => {
      expect(flat(text)).not.toMatch(/(?:plan|subscription) of your organization/i);
    });

    it('says the check sends none of what it reads, not that the device does', () => {
      expect(flat(text)).not.toContain('and sends none of what it reads');
    });
  });

  it('says it in SECURITY.md, and names the sessions where the scoped mode is introduced', () => {
    const section = flat(SECURITY_DATA_IN_TRANSIT ?? '');
    expect(section).toContain(CLAUDE_WORK_SENTENCE);
    expect(section).toContain('a reply written before the device has confirmed the account');
    expect(section).not.toMatch(LOGIN_FILE_WORDING);
    expect(section).toContain(
      'On a personal device, Claude Code and Codex sessions signed in to a work subscription forward ' +
        'beyond what is enrolled.',
    );
    expect(section).toContain(
      'in Claude Code and Codex sessions signed in to a recognised work subscription (above) or to an ' +
        'account enrolled by hand with `aka enroll --account`',
    );
    expect(section).not.toMatch(/reads only the email/i);
    expect(section).not.toMatch(/(?:plan|subscription) of your organization/i);
    expect(section).not.toContain('and sends none of what it reads');
  });

  it('says on the plugin page that prohibited models are refused in any folder of such a session', () => {
    const footnote = flat(footnoteOf(repoFile('plugins/claude-code/README.md')));
    expect(footnote).toContain(
      'the models that policy prohibits are refused only in those repositories and in any folder of such a Claude Code session',
    );
  });

  it('says on the plugin page that the chat replies of an account enrolled by hand are forwarded too', () => {
    const footnote = flat(footnoteOf(repoFile('plugins/claude-code/README.md')));
    expect(footnote).toContain(
      'is forwarded, as are, from the browser extension, the replies in a claude.ai account enrolled that way; everything else stays on the machine',
    );
  });

  it('says on the plugin page that either kind of attachment sends more than activity', () => {
    const footnote = flat(footnoteOf(repoFile('plugins/claude-code/README.md')));
    expect(footnote).toContain(
      'Attached either way, the machine still sends more than activity, and no repository limits it.',
    );
    expect(footnote).not.toContain('That machine still sends more than activity');
  });

  it('says on the plugin page which line a session outside an enrolled repository opens with, and what it forwards from when', () => {
    const footnote = flat(footnoteOf(repoFile('plugins/claude-code/README.md')));
    expect(footnote).toContain(
      'a local-only line says that work in an enrolled repository is still forwarded. ' +
        'On a personal device, a Claude Code session outside an enrolled repository opens with ' +
        'one of two lines: one saying it forwards to the deployment from its first reply, once ' +
        'the account is confirmed, which a recognised work subscription and an account enrolled ' +
        'by hand get (an API key or another provider keeps the session local-only), or the ' +
        'local-only line. A session that forwards sends everything it records from its first ' +
        'reply on, token usage and tool calls included; the first prompt of a new session ' +
        'and a reply written before the device has confirmed the account follow the ' +
        'repository rule. The line is a convenience, not the record',
    );
    expect(footnote).not.toContain('opens with that local-only line too');
    expect(footnote).not.toContain('its first prompt stays on the machine');
    expect(footnote).not.toMatch(LOGIN_FILE_WORDING);
  });
});

/**
 * The Copilot plugin page sits outside the Claude Code tier above, so it owes
 * its own statement of what a personal device forwards from a Copilot session:
 * the repository rule, with no work-subscription recognition beside it. Without
 * this the page could drop the sentence and every scoped case would still pass,
 * since each of them reads only the device-wide sentences.
 */
describe('plugins/copilot/README.md personal-device claims', () => {
  const footnote = flat(footnoteOf(repoFile('plugins/copilot/README.md')));

  it('says a Copilot session forwards only from enrolled repositories', () => {
    expect(footnote).toContain(
      'On a machine attached as a personal device, a Copilot session forwards activity only from ' +
        'the repositories enrolled with `aka enroll`; Copilot sign-ins are not recognised as work ' +
        'subscriptions, and everything else stays on the machine.',
    );
  });

  it('does not borrow the Claude Code or Codex work-subscription rule', () => {
    expect(footnote).not.toContain('counts as a work subscription');
    expect(footnote).not.toMatch(/from any folder/i);
  });
});

/**
 * A new Codex thread signed in with ChatGPT to a company workspace forwards
 * everything it records, from any folder. Every page that describes a personal
 * device says so in the same words: what counts, how the device tells and what
 * that check sends, every case that keeps a thread to the repository rule, a
 * thread whose first log line is not on disk when it starts, the workspace
 * enrolled by hand, and the opt-out.
 */
const CODEX_WORK_SENTENCES = [
  'A Codex thread counts as a work subscription when it is new and signed in with ChatGPT to a ' +
    'Business, Team, Enterprise or Edu workspace under the same email as the AKA account that ' +
    "attached the device, with its login saved in Codex's login file and OpenAI as the provider.",
  "Such a thread sends everything it records, from any folder, with that folder's project and " +
    "branch names, and your organization's prohibited models are refused in any folder of it.",
  "To tell whether a thread is one, the device reads Codex's login file, the first line of the " +
    "thread's own log and the environment variables that choose the account or provider, and " +
    "compares the signed-in email with the account that attached the device and the login's " +
    'workspace with the one that created the thread.',
  'The check sends none of what it reads, though the token usage and tool calls read from that ' +
    "thread's log are forwarded with the rest of the activity of a recognised thread or of one " +
    'signed in to a workspace enrolled by hand.',
  'A token refresh keeps a recognised thread forwarding; a switch to another workspace or email, ' +
    'to a plan that does not count, or to another login mode ends it for the rest of that thread.',
  'A resumed thread, a personal plan, a service account, another email, a saved login that uses ' +
    'an API key or any login mode other than ChatGPT, a `CODEX_API_KEY` or `CODEX_ACCESS_TOKEN` ' +
    'in the environment, an `OPENAI_BASE_URL` naming a host other than api.openai.com, a thread ' +
    "whose log does not name OpenAI as its provider or the login's workspace as its creator, " +
    'and a login Codex keeps outside its login file (in the system keychain, for one) follow ' +
    'the repository rule.',
  'A Codex thread whose first log line is not on disk when it starts is checked again at its next ' +
    'prompt or tool call: its session record and the token usage and tool calls read from its log ' +
    'follow the repository rule, and its prompts, tool calls and results forward from any folder ' +
    'from that check on if the workspace is then recognised or enrolled by hand; if the line is ' +
    'still missing then, it follows the repository rule for the rest of the thread.',
  '`aka enroll --account` enrolls by hand a workspace the device cannot recognise, and the Codex ' +
    'threads of a workspace enrolled that way then forward whatever the plan or email, though not ' +
    'a resumed thread, one whose saved login uses an API key or any login mode other than ' +
    'ChatGPT, one with a `CODEX_API_KEY` or `CODEX_ACCESS_TOKEN` in the environment, one with an ' +
    '`OPENAI_BASE_URL` naming a host other than api.openai.com, one whose log does not name ' +
    'OpenAI as its provider, or one whose login Codex keeps outside its login file; a switch of ' +
    'workspace or login mode ends them.',
  '`aka unenroll --work-subscriptions` turns the recognition of Codex threads off too and ' +
    '`aka enroll --work-subscriptions` turns it back on; a workspace enrolled by hand still ' +
    'forwards while it is off (`aka unenroll --account` stops it).',
];
const CODEX_WORK_SENTENCE = CODEX_WORK_SENTENCES.join(' ');

// What the login read keeps, said where the security page describes what crosses.
const CODEX_READ_SENTENCE =
  "Recognising a Codex thread reads Codex's login token only in memory, for the claims that give " +
  'its email, plan and workspace: the token is never kept, logged, printed or sent, and the ' +
  'recognition never copies the login file into the local store.';

// The front doors that describe a personal device and the coding agents it runs;
// `SCOPED_READMES` also selects the Claude Code plugin page, which describes that
// plugin only.
const CODEX_PAGES = ['README.md', 'cli/README.md'] as const;

describe('Codex work-subscription claims', () => {
  describe.each(CODEX_PAGES)('%s', (name) => {
    const text = repoFile(name);

    it('says what a recognised ChatGPT work subscription forwards from Codex, in the one sentence group', () => {
      expect(flat(text)).toContain(CODEX_WORK_SENTENCE);
    });

    it('says it in the body, not only in the footnote', () => {
      expect(flat(paragraphs(text).join('\n'))).toContain(CODEX_WORK_SENTENCE);
    });

    it('says the same in the egress footnote', () => {
      expect(flat(footnoteOf(text))).toContain(CODEX_WORK_SENTENCE);
    });

    it('never says a resumed thread or a keychain login counts', () => {
      expect(flat(text)).not.toMatch(/resumed (?:Codex )?threads? (?:also )?(?:forward|count)/i);
      expect(flat(text)).not.toMatch(/keychain logins? (?:also )?(?:forward|count)/i);
    });

    it('never says the device sends the login email, plan or workspace id', () => {
      expect(flat(text)).not.toMatch(
        /sends? (?:the|your) (?:login )?(?:email|plan|account id|workspace id)/i,
      );
    });
  });

  it('says in SECURITY.md what the login read keeps, beside what it forwards', () => {
    const section = flat(SECURITY_DATA_IN_TRANSIT ?? '');
    expect(section).toContain(CODEX_WORK_SENTENCE);
    expect(section).toContain(`${CODEX_WORK_SENTENCE} ${CODEX_READ_SENTENCE}`);
  });

  it('says only a plan that does not count ends a thread, never any change of plan', () => {
    for (const name of [...CODEX_PAGES, 'SECURITY.md']) {
      const text = flat(repoFile(name));
      expect(text).toContain('to a plan that does not count');
      expect(text).not.toContain('a switch of workspace, email, plan or login mode');
    }
  });

  it('does not claim the scan protects a Codex home the environment relocates', () => {
    for (const name of [...CODEX_PAGES, 'SECURITY.md']) {
      expect(flat(repoFile(name))).not.toMatch(/aka scan[^.]*protects[^.]*CODEX_HOME/i);
    }
  });

  it('names Codex sessions wherever a page sums up what a personal device forwards', () => {
    for (const name of [...CODEX_PAGES, 'SECURITY.md']) {
      const text = flat(repoFile(name));
      expect(text).toContain(
        'Claude Code and Codex sessions signed in to a recognised work subscription',
      );
      expect(text).not.toContain(
        'Claude Code sessions signed in to a recognised work subscription',
      );
    }
  });

  it('counts only company workspaces, never a service account or a personal plan', () => {
    for (const name of [...CODEX_PAGES, 'SECURITY.md']) {
      const text = flat(repoFile(name));
      expect(text).toMatch(/Business, Team, Enterprise or Edu workspace/);
      expect(text).toMatch(/A resumed thread, a personal plan, a service account/);
    }
  });

  it('drops the unnamed API key, token and gateway wording from the Codex sentences', () => {
    for (const name of [...CODEX_PAGES, 'SECURITY.md']) {
      const text = flat(repoFile(name));
      expect(text).not.toContain('an API key or access token');
      expect(text).not.toContain('one under an API key');
      expect(text).not.toContain('(in the environment or as the login)');
      expect(text).not.toContain('another provider or a gateway');
    }
  });

  describe('the environment variables the sentence group names', () => {
    const named = new Set(CODEX_WORK_SENTENCE.match(/\b(?:CODEX|OPENAI)_[A-Z0-9_]+\b/g));

    it('are the credential variables and the base URL the account check reads, and no other', () => {
      expect([...named].sort()).toEqual([...CODEX_CREDENTIAL_ENV, 'OPENAI_BASE_URL'].sort());
      for (const name of named) expect(CODEX_ACCOUNT_ENV_NAMES).toContain(name);
    });

    it.each([...CODEX_PAGES, 'SECURITY.md'])(
      '%s does not name OPENAI_API_KEY, which the account check does not read',
      (name) => {
        expect(CODEX_ACCOUNT_ENV_NAMES).not.toContain('OPENAI_API_KEY');
        expect(flat(repoFile(name))).not.toContain('OPENAI_API_KEY');
      },
    );
  });
});

describe('README.md scoped attachment lists', () => {
  const readme = flat(repoFile('README.md'));
  const footnote = flat(footnoteOf(repoFile('README.md')));

  it('names every request the enrolled list does not limit', () => {
    expect(readme).toContain(
      'the policy pull, the sighting-key fetch, the command check and the device report are not limited to what is enrolled',
    );
  });

  it('says what enrolling queues under the history opt-in, and what stays local', () => {
    expect(footnote).toContain(
      'enrolling a repository or an account also queues the captures still kept for it, and enrolling a repository sends its activity from before the attachment, while what that repository recorded between attaching and enrolling, other than those captures and what a Claude Code or Codex session of a recognised work subscription or of an account enrolled by hand there already sent, stays local.',
    );
  });

  it('says the sighting key is fetched whether or not sharing is on', () => {
    expect(footnote).toContain(
      'under a key the deployment issues (the machine fetches that key over the same connection, whether or not sharing is on)',
    );
  });
});

const CLAUDE_CODE_READMES = READMES.filter(
  ({ describesClaudeCode }: { describesClaudeCode: boolean }) => describesClaudeCode,
);

describe('config inventory disclosure', () => {
  it('has pages to check', () => {
    expect(CLAUDE_CODE_READMES.length).toBeGreaterThan(0);
  });

  it.each(CLAUDE_CODE_READMES)(
    '$name names what is sent of the scanned configuration, and when',
    ({ text }) => {
      expect(flat(footnoteOf(text))).toContain(CONFIG_INVENTORY_SENTENCE);
    },
  );

  it('SECURITY.md names it under Data in transit', () => {
    expect(flat(SECURITY_DATA_IN_TRANSIT ?? '')).toContain(CONFIG_INVENTORY_SENTENCE);
  });
});

describe.each(JUDGE_READMES)('$name judge payload disclosure', ({ text }) => {
  const footnote = footnoteOf(text);

  it('says the judge reaches the model API', () => {
    expect(footnote).toMatch(/model API/);
    expect(footnote).toMatch(/opt.?in/i);
  });

  // The minimized payload crosses — rawMatch plus a ±120-char context window
  // (toJudgePayload drops filePath/valueFingerprint/keyVersion before egress).
  // Copy that names only the secret understates what the user is consenting to;
  // copy that still names the file path overstates it (the path no longer crosses).
  it('names the whole payload, not just the secret', () => {
    expect(footnote).toMatch(/secret/i);
    // `on either side` is load-bearing: CONTEXT_RADIUS is applied to BOTH ends of
    // the span (history/scan.ts), so ~240 characters cross. Without the qualifier
    // this assertion stays green on copy that halves the window — the same
    // containment-not-truth shape tightened on the other surfaces.
    expect(footnote).toMatch(/120 characters of the surrounding transcript text on either side/);
    expect(footnote).not.toMatch(/path of the transcript file/);
  });

  it('does not present withdrawal as a recall of what was already sent', () => {
    expect(footnote).toMatch(/cannot be recalled|cannot recall/i);
  });

  // Reading the history and sending what it found are two separate grants, and
  // the judge checks the second one on every run. A footnote that says "after you
  // opt in" describes a single gate and understates the protection the product
  // actually ships — the reader cannot tell that declining the send still leaves
  // the local scan working.
  it('names both opt-ins and that the judge will not run without the second', () => {
    expect(footnote).toMatch(/two\*{0,2} separate opt-ins/i);
    expect(footnote).toMatch(/without (?:that|the) second/i);
  });

  // Derived from the schema rather than pinned to a phrase. `toJudgePayload` is
  // disclosed-by-default — `{ ...hit }` minus three deletes — so a new TriageHit
  // field crosses to the model API with no code edit. judge.test.ts's
  // classification case is the only other exhaustiveness guard, and a one-line
  // append to its DISCLOSED list silences it without moving any copy assertion.
  // This table is what makes a widened payload red on the footnote until the
  // footnote names it, which is what CLAUDE.md §4 promises.
  //
  // Copied per suite rather than shared: these surfaces sit behind different
  // package walls and word the same field differently, the same reason
  // expectNoEchoOf is copied rather than imported (conventions/testing.md).
  const FOOTNOTE_DISCLOSURE: Record<keyof typeof TriageHit.shape, RegExp | null> = {
    // "raw unmasked value" (root README) / "raw (unmasked) value" (plugin README).
    rawMatch: /raw \(?unmasked\)? value/i,
    context: /transcript text on either side/i,
    ruleId: /\brule\b/i,
    category: /category/i,
    severity: /severity/i,
    maskedMatch: /masked value/i,
    confidence: /confidence/i,
    id: /counter/i,
    // Dropped by toJudgePayload before egress — nothing to disclose.
    filePath: null,
    valueFingerprint: null,
    keyVersion: null,
  };

  it('classifies every TriageHit field as named-in-the-footnote or dropped', () => {
    expect(Object.keys(FOOTNOTE_DISCLOSURE).sort()).toEqual(Object.keys(TriageHit.shape).sort());
  });

  it.each(Object.entries(FOOTNOTE_DISCLOSURE).filter((e): e is [string, RegExp] => e[1] !== null))(
    'names the disclosed field %s',
    (_field, pattern) => {
      expect(footnote).toMatch(pattern);
    },
  );
});

// conventions/process-env-and-network.md lists the `aka <name>` dispatch among its child-process paths,
// and it is one — but it is not a path AKA takes. The CLI execs a program the
// user installed and named, so folding it into the footnote's count would imply
// ai-tc sends something it does not, while omitting it entirely leaves that
// count reading as a complete list of what an `aka` invocation can reach when it
// is not. The copy does both halves: it names the dispatch and holds it outside
// the count. Neither half works alone, so both are pinned here.
//
// This used to quote the footnote's "all through child processes". That sentence
// is gone — attached mode reaches the network from the source — and a case below
// now asserts its ABSENCE, so quoting it in the present tense left this comment
// describing the opposite of what the file enforces.
//
// Root README only — the dispatch is a CLI feature, and the plugin README
// describes the plugin. The CLI page states the same split against its own
// (smaller) count, and cli/test/privacy-claims.test.ts pins that one.
/**
 * Every path by which the shipped product can reach a network, and the marker
 * that proves the root README's footnote names it.
 *
 * An EXACT set, and the source the count word below is derived from. Anything
 * that adds an outbound path adds a row here, which is what makes the count
 * sentence move with the list instead of drifting behind it.
 *
 * This table is why the merge that produced it was survivable. Two branches
 * each added a fourth path from opposite sides — the update notice and the
 * attached control plane — and each shipped a footnote opening "Four narrow
 * paths" that was true of its own branch alone. The union is five. Every
 * literal pin either branch carried would have gone green on a resolution that
 * kept one sentence verbatim above an enumeration of five.
 */
const EGRESS_PATHS = [
  // Passive and default-on: no command, no consent. `npm view` rather than
  // `update notice` as the marker, because the mechanism is what a reader
  // needs — the dedicated case below pins the disclosure words themselves.
  // `inBundle: undefined` rather than omitted, the way the SDK's isolation
  // options are declined: this path is the CLI's, which this package does not
  // build, so the artifact tier below has nothing here to look in. Spelled out
  // so it reads as out of scope rather than as a row somebody forgot.
  {
    name: 'update notice',
    marker: /npm view/,
    childProcess: true,
    carriesUserData: false,
    inBundle: undefined,
  },
  {
    name: 'package-manager install',
    marker: /package-manager installs/,
    childProcess: true,
    carriesUserData: false,
    inBundle: undefined,
  },
  // The supply-chain check is NOT a row. `verifyProvenance` is still in `src/`,
  // but it is reachable from no shipped entry — `intro.ts` calls the plain card
  // builder and says so in its own comment — so esbuild drops it and the spawn
  // is in none of the built scripts. It was disclosed here for as long as this
  // table was checked only against the README. Wiring it back means restoring
  // this row WITH its `inBundle` marker, which is what the artifact tier below
  // will then hold to the bundle.
  {
    name: 'setup calibration',
    marker: /\/aka:setup/,
    childProcess: true,
    carriesUserData: true,
    inBundle: /CLAUDE_CODE_SKIP_PROMPT_HISTORY/,
  },
  // A spawn of another vendor's agent, started by `aka handoff`, which reads the
  // handoff file and sends it to its own model provider. The CLI's, so this
  // package's bundle has nothing to hold it to.
  {
    name: 'handoff',
    marker: /aka handoff/,
    childProcess: true,
    carriesUserData: true,
    inBundle: undefined,
  },
  // The first and only path the source itself opens a connection on. Its
  // `childProcess: false` is what makes the sub-count below mean something:
  // every other row is a spawn, and the footnote has to keep saying so.
  {
    name: 'attached control plane',
    marker: /aka attach/,
    childProcess: false,
    carriesUserData: true,
    inBundle: undefined,
  },
] as const;

/**
 * Spelled numerals, because the footnote is prose and says "Four" rather than
 * "4".
 *
 * A count with no word here THROWS rather than resolving to `undefined`. That
 * matters: an undefined interpolated into a regex produces `/undefined narrow
 * paths/`, which no footnote matches — so the case would still go red, but for
 * a reason that reads like the prose is wrong when the table is what ran out.
 * On a guard whose whole job is telling somebody which of the two to move, that
 * is the wrong message.
 */
const COUNT_WORDS = ['Zero', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven'] as const;

function countWord(n: number): string {
  const word = COUNT_WORDS[n];
  if (word === undefined) {
    throw new Error(
      `no spelled numeral for ${String(n)} — extend COUNT_WORDS. The footnote counts its egress ` +
        'paths in prose, so this table has to reach as far as EGRESS_PATHS does.',
    );
  }
  return word;
}

/**
 * Spelled ORDINALS, for the same reason and with the same throw.
 *
 * A count is not the only numeral this footnote carries. It also names the
 * non-spawn path by its POSITION in the enumeration — "The fourth is opt-in and
 * off unless you turn it on" — and a position moves whenever a row lands ahead
 * of it, which a count of the whole list does not. That is not a hypothetical
 * either: removing the supply-chain row took the list from five to four, every
 * count sentence moved with it because every count sentence is derived, and this
 * ordinal stayed at "fifth" while all 57 cases here stayed green.
 */
const ORDINAL_WORDS = ['zeroth', 'first', 'second', 'third', 'fourth', 'fifth', 'sixth'] as const;

function ordinalWord(n: number): string {
  const word = ORDINAL_WORDS[n];
  if (word === undefined) {
    throw new Error(
      `no spelled ordinal for ${String(n)} — extend ORDINAL_WORDS. The footnote names one of its ` +
        'egress paths by position, so this table has to reach as far as EGRESS_PATHS does.',
    );
  }
  return word;
}

describe('README.md aka-<name> dispatch disclosure', () => {
  const root = READMES.find((r) => r.name === 'README.md');
  const footnote = footnoteOf(root?.text ?? '');

  it('names the dispatch without folding it into the enumerated count', () => {
    // The SEPARATION is the property: the dispatched program is named and
    // excluded from the count, because its behaviour is the one thing on this
    // list nothing in this repo chose.
    expect(footnote).toMatch(/aka-<name>/);
    expect(footnote).toMatch(new RegExp(`not one of the ${countWord(EGRESS_PATHS.length)}`, 'i'));
  });

  it('names the register a manual scan forwards under the attachment', () => {
    // The attached path carries more than captured activity: a scan run on an
    // attached machine forwards the Data Shares register it recorded. Pinned on
    // its own, because the EGRESS_PATHS row for that path only asks for
    // `aka attach`, which the footnote mentions regardless of this clause.
    expect(footnote).toMatch(/Data Shares register/);
    expect(footnote).toMatch(/Scan page/);
    expect(footnote).toMatch(/--no-forward/);
    expect(footnote).toMatch(/no source text/i);
  });

  // The count word and the paths it counts, checked against EACH OTHER rather
  // than against a literal.
  //
  // `toMatch(/Four narrow paths/)` was what stood here, and a pin like that is
  // WORSE than no guard on a page like this: it goes green whether or not the
  // number describes the list, so the green asserts that somebody checked. The
  // way it breaks is not hypothetical — it is what this file was merged through:
  // two branches each added a fourth path from opposite sides, both shipped a
  // footnote opening "Four narrow paths", and the union is five. A resolution
  // that kept either sentence verbatim would have left the page counting one
  // short with both branches' suites green.
  //
  // So the numeral is DERIVED from the enumeration. Adding a path means adding
  // it to EGRESS_PATHS, and the count sentence then has to move with it or this
  // fails — which is the forcing function a merge resolution needs.
  it('states a count that matches the number of paths it enumerates', () => {
    const word = countWord(EGRESS_PATHS.length);
    expect(
      footnote,
      `the footnote must open by counting the ${String(EGRESS_PATHS.length)} paths in ` +
        'EGRESS_PATHS. If you added or removed one, move the count sentence with it.',
    ).toMatch(new RegExp(`${word} narrow paths`, 'i'));
  });

  it.each(EGRESS_PATHS)('enumerates the $name path', ({ marker }) => {
    // The other half: a count that agrees with a list nobody checked is only
    // half a guarantee. Each path has to be NAMED, so the count cannot be
    // satisfied by a list that quietly lost one.
    expect(footnote).toMatch(marker);
  });

  it('does not claim every path is a child process', () => {
    // True until attached mode, and the sentence that carried it is the one a
    // merge is most likely to keep: `@akasecurity/remote` reaches the network
    // from the source itself, without spawning anything.
    expect(footnote).not.toMatch(/all through child processes/i);
  });

  // The SUB-count, derived the same way, and it closes the direction the total
  // cannot see.
  //
  // A merge that brings in another party's text can add a path to the PROSE
  // without adding a row here, and the total then still agrees with a table
  // that has quietly fallen behind. But every path added so far except attach
  // is a spawn, so text carrying one also carries a claim about how many of
  // them are — and that sentence is checked here against the rows marked
  // `childProcess`. Between the two numerals, prose and table cannot drift
  // apart in either direction without something going red.
  it('states how many of those paths are child processes, and counts them right', () => {
    const spawned = EGRESS_PATHS.filter((p) => p.childProcess).length;
    expect(
      footnote,
      `the footnote must say ${countWord(spawned)} of the paths are child processes — the rows ` +
        'in EGRESS_PATHS marked childProcess. The remainder reach the network from the source.',
    ).toMatch(new RegExp(`${countWord(spawned)} of them are child processes`, 'i'));

    // The same count, RESTATED further down the same footnote, where `aka detach`
    // is described as leaving the spawns alone. A number written twice is a
    // number that can move once: the opening sentence is derived and this one was
    // not, so dropping a row left the page saying "Three of them are child
    // processes" in one clause and "the four child-process paths above" in
    // another. Derived from the same `spawned`, in the case that already owns it.
    expect(
      footnote,
      `the footnote restates the child-process count where it says detaching leaves them ` +
        `unaffected; that restatement must also say ${countWord(spawned)}.`,
    ).toMatch(new RegExp(`the ${countWord(spawned)} child-process paths above`, 'i'));
  });

  /**
   * The one numeral here that is a POSITION rather than a count.
   *
   * The footnote introduces the non-spawn path as "The Nth is opt-in and off
   * unless you turn it on", and N is its index in the enumeration — so it moves
   * when a row lands or leaves AHEAD of it, which no count of the whole list
   * reports. Removing the supply-chain row did exactly that and this ordinal did
   * not follow, because nothing read it.
   *
   * The singular is asserted first, and it is not decoration: "The Nth" names one
   * row, so the sentence only has a meaning while exactly one row is not a spawn.
   * With two, `findIndex` would go on naming the first and the prose would be
   * quietly wrong again in a file whose whole purpose is to deny that.
   */
  it('names the non-spawn path by its position in the enumeration', () => {
    const nonSpawn = EGRESS_PATHS.filter((p) => !p.childProcess);
    expect(
      nonSpawn.length,
      'the footnote introduces the non-spawn path in the singular, by position. A second ' +
        'non-spawn row makes that sentence unstatable — rewrite it before adding one.',
    ).toBe(1);

    const index = EGRESS_PATHS.findIndex((p) => !p.childProcess);
    expect(
      footnote,
      `the non-spawn path is row ${String(index + 1)} of EGRESS_PATHS, so the footnote must ` +
        `introduce it as "The ${ordinalWord(index + 1)} is". If a row was added or removed ` +
        'ahead of it, move the ordinal with it.',
    ).toMatch(new RegExp(`the ${ordinalWord(index + 1)} is`, 'i'));
  });

  /**
   * "only" is a COUNT of one, so it is derived like every other count here.
   *
   * This is the defect the merge actually shipped, and the reason a third flag
   * exists. The sentence "That last one is the only path that carries your data"
   * was TRUE on the branch that wrote it — four paths, all child processes, and
   * only the calibration carried anything. Appending a fifth path that forwards
   * captures left the word "only" standing over a list of two, on the sentence a
   * procurement reviewer quotes. Both suites were green: the total matched, the
   * sub-count matched, every marker matched. Nothing counted the exclusive.
   *
   * So an unqualified exclusive is refused outright the moment a second row
   * carries data, and the footnote must instead state the count — which forces
   * the claim to be scoped to a number the table can check.
   */
  it('does not claim one path exclusively carries user data when two of them do', () => {
    const carrying = EGRESS_PATHS.filter((p) => p.carriesUserData).length;
    expect(carrying, 'the table must mark which paths carry user data').toBeGreaterThan(0);
    if (carrying > 1) {
      expect(
        footnote,
        `${String(carrying)} rows in EGRESS_PATHS carry user data, so no path may be called the ` +
          'only one that does. Scope the claim (e.g. "the only one of those four") or say which.',
      ).not.toMatch(/the only path that carries your data/i);
    }
    // And the scoped form has to count the right subset: the data-carrying paths
    // among the child processes, which is what "those N" refers to. One is
    // stated as an exclusive; more than one is stated as a count.
    const spawned = EGRESS_PATHS.filter((p) => p.childProcess);
    const carryingSpawned = spawned.filter((p) => p.carriesUserData).length;
    const those = `those ${countWord(spawned.length)}`;
    if (carryingSpawned === 1) {
      expect(footnote).toMatch(new RegExp(`only one of ${those}`, 'i'));
    } else {
      expect(footnote).not.toMatch(new RegExp(`only one of ${those}`, 'i'));
      expect(footnote).toMatch(
        new RegExp(`${countWord(carryingSpawned)} of ${those} carry your data`, 'i'),
      );
    }
  });

  /**
   * The handoff carries the user's content to another vendor's model, so the
   * footnote owes what crosses, what is masked and what is not, and how to
   * stop short of sending. It also bounds what the judge may be called: the
   * only path that sends a RAW value to a model, not the only path to one.
   */
  it('says what the handoff carries, to whom, and how to start nothing', () => {
    expect(footnote).toMatch(/sends it to its own model provider/i);
    expect(footnote).toMatch(/most recent ones/i);
    expect(footnote).toMatch(/last replies/i);
    expect(footnote).toMatch(/git status --short/);
    expect(footnote).toMatch(/bundled detection rules find masked/i);
    expect(footnote).toMatch(/everything else as it was written/i);
    expect(footnote).toContain('`aka handoff <agent> --print`');
    expect(footnote).toMatch(/runs only when you type it/i);
    expect(footnote).not.toMatch(/the only path anywhere that sends it to a model/i);
    expect(footnote).toMatch(/only path anywhere that sends a raw, unmasked value to a model/i);
  });

  it('says the attached path is opt-in, and names where its client lives', () => {
    // The footnote used to be able to say the source contains no network client
    // at all. It cannot any more, so what replaces that claim has to be exact:
    // one named package may open a socket, and only after a machine has been
    // attached on purpose.
    expect(footnote).toMatch(/aka attach/);
    expect(footnote).toMatch(/@akasecurity\/remote/);
    expect(footnote).toMatch(/opt-in/i);
  });

  // The whole point of naming it is that its behaviour is undescribable from
  // here. Copy that characterized the child would be asserting something this
  // repo cannot check.
  it('disclaims knowledge of what the dispatched program does', () => {
    expect(footnote).toMatch(/does not bundle, pin or verify it/i);
  });

  /**
   * The one path a reader cannot discover by reading the commands they type.
   *
   * This page enumerates and commits to a COUNT, and the count word alone is a
   * weak thing to pin: the enumeration was `npm`/`claude` installs, the plugin's
   * supply-chain check, and the opt-in calibration — every one of them gated
   * behind either a typed command or a granted consent. The passive notice is
   * neither. `main.ts`'s SKIP_NOTICE covers only the update commands themselves,
   * so a bare `aka stats` on a terminal can reach the registry, and this page
   * said nothing about it while cli/README.md described it in full.
   *
   * Pinned here rather than in a general "enumeration is complete" tier, because
   * only the pages that commit to a count owe this, and there are two of them.
   */
  /**
   * The half the tier above cannot supply: the TABLE checked against the
   * ARTIFACT.
   *
   * Every count on this page derives from `EGRESS_PATHS`, and the enumeration
   * case checks each row against the README — so the prose and the table cannot
   * drift apart. Nothing checked the table against the code. A row whose path is
   * removed from the shipped plugin, or never wired into it, leaves every
   * derived count internally consistent and the page externally false: it goes
   * on telling a reader the product makes a network call it does not make.
   *
   * That is not hypothetical. `verifyProvenance` exists in `src/`, is reachable
   * from no shipped entry (`intro.ts` calls the plain card builder and says so),
   * and esbuild therefore drops it — the `npm audit signatures` spawn the
   * footnote described was in none of the built scripts while this table
   * asserted it, and every count on the page agreed with itself throughout.
   *
   * Only rows this PLUGIN implements can be checked here; the update notice and
   * the package-manager installs live in the CLI, which this package does not
   * build. A row carrying no `inBundle` is out of scope rather than exempt.
   */
  describe('a disclosed path this plugin implements is in the shipped bundle', () => {
    const scriptsDir = join(PLUGIN_ROOT, 'scripts');
    const bundles = readdirSync(scriptsDir)
      .filter((f) => f.endsWith('.js'))
      .map((f) => readFileSync(join(scriptsDir, f), 'utf8'));

    it('has bundles to read, and they carry code this tier can find', () => {
      // The control. An empty or unreadable script set makes every presence
      // check below pass for the wrong reason, and a regex that matches nothing
      // anywhere would read as "the path was dropped" rather than "the search is
      // broken". Both are refused here before anything is concluded.
      expect(bundles.length, 'the plugin builds before it tests — see turbo.json').toBeGreaterThan(
        10,
      );
      expect(
        bundles.some((b) => b.includes('renderSetupIntro')),
        'a marker known to be in the shipped card code found nothing — the search is broken, not the artifact',
      ).toBe(true);
    });

    it.each(EGRESS_PATHS.filter((p) => p.inBundle !== undefined))(
      'ships the code behind the $name path',
      ({ name, inBundle }) => {
        expect(
          bundles.some((b) => inBundle.test(b)),
          `the footnote discloses the ${name} path, but no built script under ` +
            `plugins/claude-code/scripts/ carries it. Either wire it into a shipped entry, or ` +
            `stop disclosing a network call this artifact does not make — and move the counts ` +
            `with it.`,
        ).toBe(true);
      },
    );
  });

  it('discloses the default-on update notice and its opt-out', () => {
    expect(footnote).toMatch(/update notice/i);
    expect(footnote).toMatch(/on by default/i);
    expect(footnote).toMatch(/needs no command/i);
    expect(footnote).toContain('--no-update-check');
  });
});
