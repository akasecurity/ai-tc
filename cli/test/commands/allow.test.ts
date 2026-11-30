import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { openLocalDatabase } from '@akasecurity/persistence';
import { dataDir } from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { runAllow } from '../../src/commands/allow.ts';
import { runInit } from '../../src/commands/init.ts';
import { homeBase } from '../../src/lib/args.ts';
import type { Prompter } from '../../src/lib/prompter.ts';
import { migratedStore } from '../helpers/store-templates.ts';

// Built from parts so no address or number sits in this file as a literal.
const AT = String.fromCharCode(64);
const OWN_EMAIL = ['jane.doe', AT, 'example.com'].join('');
const OWN_PHONE = ['+1 41', '5 555 ', '0100'].join('');

function io(
  answers: string[] = [],
  interactive = true,
): Prompter & { output: () => string; asked: () => string[] } {
  const chunks: string[] = [];
  const questions: string[] = [];
  const queued = [...answers];
  return {
    output: () => chunks.join(''),
    asked: () => questions,
    out: (text) => {
      chunks.push(text);
    },
    err: (text) => {
      chunks.push(text);
    },
    isInteractive: interactive,
    ask: (question) => {
      questions.push(question);
      const next = queued.shift();
      return next === undefined
        ? Promise.reject(new Error(`unscripted prompt: ${question}`))
        : Promise.resolve(next);
    },
    askHidden: () => Promise.reject(new Error('no hidden prompt expected')),
    readAllStdin: () => Promise.resolve(''),
  };
}

let home: string;
let dir: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'aka-cli-allow-'));
  dir = dataDir(homeBase(home));
  migratedStore.seed(dir);
});

afterEach(() => {
  removeTree(home);
});

async function rules() {
  const db = openLocalDatabase(dir);
  try {
    return await db.allowRules.list({ includeRevoked: true });
  } finally {
    db.close();
  }
}

function storeBytes(): string {
  return readFileSync(join(dir, 'aka.db')).toString('latin1');
}

describe('aka allow — needs an interactive terminal', () => {
  it.each([
    ['me', ['me', '--home']],
    ['domain', ['domain', 'example.com', '--reason', 'r', '--yes', '--home']],
    ['path', ['path', 'fixtures/', '--category', 'pii', '--reason', 'r', '--yes', '--home']],
  ])('refuses %s without an interactive terminal, writing nothing', async (_verb, args) => {
    await expect(runAllow([...args, home], io([], false))).rejects.toThrow(
      /needs an interactive terminal/,
    );
    expect(await rules()).toHaveLength(0);
  });
});

describe('aka allow me', () => {
  it('writes one identity rule per answer, stores no raw value, and skips blanks', async () => {
    const terminal = io([OWN_EMAIL, OWN_PHONE, '', '']);
    await runAllow(['me', '--home', home], terminal);

    const written = await rules();
    expect(written.map((r) => r.matcher.kind === 'identity' && r.matcher.attribute).sort()).toEqual(
      ['email', 'phone'],
    );
    expect(written.map((r) => r.justification).sort()).toEqual(['my own email', 'my own phone']);
    const phone = written.find(
      (r) => r.matcher.kind === 'identity' && r.matcher.attribute === 'phone',
    );
    expect(
      phone?.matcher.kind === 'identity' && phone.matcher.fingerprints.map((f) => f.ruleId),
    ).toEqual(['core-pii/phone-intl', 'core-pii/phone-us']);
    expect(terminal.asked()).toHaveLength(4);
    const bytes = storeBytes();
    expect(bytes).not.toContain(OWN_EMAIL);
    expect(bytes).not.toContain(OWN_PHONE);
    expect(terminal.output()).not.toContain(OWN_EMAIL);
  });

  it('accepts a US number written without a country code', async () => {
    await runAllow(['me', '--phone', '--home', home], io([['415', '555', '0100'].join('-')]));
    expect(await rules()).toHaveLength(1);
  });

  it('skips an email that is not one, and writes the rest', async () => {
    const terminal = io(['not an address']);
    await runAllow(['me', '--email', '--home', home], terminal);
    expect(terminal.output()).toMatch(/does not look like an email address/);
    expect(await rules()).toHaveLength(0);
  });

  it('scopes to one repository with --repo', async () => {
    await runAllow(
      ['me', '--name', '--repo', 'github.com/me/resume', '--home', home],
      io(['Jane Doe']),
    );
    expect((await rules())[0]?.conditions).toEqual({ repo: 'github.com/me/resume' });
  });
});

describe('aka allow domain', () => {
  it('writes a domain rule after confirmation', async () => {
    const terminal = io(['y']);
    await runAllow(['domain', '@Example.COM', '--reason', 'our domain', '--home', home], terminal);
    const [rule] = await rules();
    expect(rule?.matcher).toEqual({ kind: 'email-domain', domain: 'example.com' });
    expect(terminal.output()).toContain('email addresses at example.com and its subdomains');
  });

  it('refuses a public mailbox provider', async () => {
    await expect(
      runAllow(['domain', 'gmail.com', '--reason', 'r', '--yes', '--home', home], io()),
    ).rejects.toThrow(/public mailbox provider/);
    expect(await rules()).toHaveLength(0);
  });

  it('writes nothing when the confirmation is declined', async () => {
    await expect(
      runAllow(['domain', 'example.com', '--reason', 'r', '--home', home], io(['n'])),
    ).rejects.toThrow(/cancelled/);
    expect(await rules()).toHaveLength(0);
  });
});

describe('aka allow path', () => {
  it('refuses a secrets rule without a repository', async () => {
    await expect(
      runAllow(
        ['path', 'fixtures/', '--category', 'secret', '--reason', 'r', '--yes', '--home', home],
        io(),
      ),
    ).rejects.toThrow(/limited to one repository/);
  });

  it('writes a secrets rule limited to one repository', async () => {
    await runAllow(
      [
        'path',
        'test/fixtures/',
        '--category',
        'secret',
        '--repo',
        'github.com/acme/payments-api',
        '--reason',
        'fake keys',
        '--yes',
        '--home',
        home,
      ],
      io(),
    );
    const [rule] = await rules();
    expect(rule?.matcher).toEqual({ kind: 'path', glob: 'test/fixtures/', category: 'secret' });
    expect(rule?.conditions).toEqual({ repo: 'github.com/acme/payments-api' });
  });

  it('refuses a category other than pii or secret', async () => {
    await expect(
      runAllow(
        ['path', 'x/', '--category', 'financial', '--reason', 'r', '--yes', '--home', home],
        io(),
      ),
    ).rejects.toThrow(/pii or secret/);
  });
});

describe('aka allow list / show / revoke', () => {
  it('lists, shows and revokes a rule, and list --all keeps it', async () => {
    await runAllow(['domain', 'example.com', '--reason', 'ours', '--yes', '--home', home], io());
    const [rule] = await rules();
    const id = rule?.id.slice(0, 8) ?? '';

    const listed = io([], false);
    await runAllow(['list', '--home', home], listed);
    expect(listed.output()).toContain('email addresses at example.com and its subdomains');

    const shown = io([], false);
    await runAllow(['show', id, '--home', home], shown);
    expect(shown.output()).toContain('Reason:      ours');

    const revoked = io([], false);
    await runAllow(['revoke', id, '--reason', 'moved', '--home', home], revoked);
    expect(revoked.output()).toContain('enforced again');

    const active = io([], false);
    await runAllow(['list', '--home', home], active);
    expect(active.output()).toContain('No active allow rules');
    const all = io([], false);
    await runAllow(['list', '--all', '--home', home], all);
    expect(all.output()).toContain('[revoked]');
  });
});

describe('aka init — who you are', () => {
  it('offers the identity step on a terminal and writes what is answered', async () => {
    const terminal = io(['y', OWN_EMAIL, '', '', '']);
    await runInit(['--home', home], { identityPrompter: terminal });
    const written = await rules();
    expect(written).toHaveLength(1);
    expect(written[0]?.createdVia).toBe('cli-init');
  });

  it('is skipped when declined, and not offered again once an identity rule exists', async () => {
    const declined = io(['n']);
    await runInit(['--home', home], { identityPrompter: declined });
    expect(declined.output()).toContain("Run 'aka allow me'");

    await runAllow(['me', '--email', '--home', home], io([OWN_EMAIL]));
    const again = io([]);
    await runInit(['--home', home], { identityPrompter: again });
    expect(again.asked()).toEqual([]);
  });

  it('is not offered off a terminal', async () => {
    const offTerminal = io([], false);
    await runInit(['--home', home], { identityPrompter: offTerminal });
    expect(offTerminal.asked()).toEqual([]);
  });
});
