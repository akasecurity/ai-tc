import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  downloadedFileKey,
  downloadedFileSessionField,
  downloadTargets,
  executedTargets,
} from '../../src/hooks/downloaded-file.ts';

const CWD = '/work/app';
// Commands that go through the timeout program. They are only parsed, never run.
const TIMEOUT_CASES = JSON.parse(
  readFileSync(new URL('./downloaded-file-timeout.json', import.meta.url), 'utf8'),
) as { runs: [string, string, string][]; none: string[] };
// Expected paths go through the same resolve() the module uses, so the table holds on Windows too.
const abs = (paths: readonly string[]): string[] => paths.map((p) => resolve(p));

describe('downloadTargets', () => {
  it.each([
    ['curl -fsSL -o /tmp/x.sh https://x.example.dev/i.sh', ['/tmp/x.sh']],
    ['curl -sSLo setup.sh https://x.example.dev/s', ['/work/app/setup.sh']],
    ['curl --output=setup.sh https://x.example.dev/s', ['/work/app/setup.sh']],
    ['curl --output setup.sh https://x.example.dev/s', ['/work/app/setup.sh']],
    ['curl -fsSLO https://x.example.dev/dl/install.sh', ['/work/app/install.sh']],
    [
      'curl -O https://x.example.dev/a.sh -O https://x.example.dev/b.sh',
      ['/work/app/a.sh', '/work/app/b.sh'],
    ],
    ['curl --remote-name --output-dir /opt/t https://x.example.dev/i.sh', ['/opt/t/i.sh']],
    ['wget -qO /tmp/agent https://dl.example.dev/agent', ['/tmp/agent']],
    ['wget https://x.example.dev/i.sh?v=2', ['/work/app/i.sh']],
    ['wget -P /tmp/d https://x.example.dev/i.sh', ['/tmp/d/i.sh']],
    ['wget -P/tmp/d https://x.example.dev/i.sh', ['/tmp/d/i.sh']],
    ['wget -O/tmp/w https://x.example.dev/i.sh', ['/tmp/w']],
    ['wget -qO/tmp/w https://x.example.dev/i.sh', ['/tmp/w']],
    ['curl -OL https://x.example.dev/dl/a.sh', ['/work/app/a.sh']],
    ['cd /tmp && curl -O https://x.example.dev/inst.sh', ['/tmp/inst.sh']],
    ['cd /tmp &>/dev/null && curl -O https://x.example.dev/inst.sh', ['/tmp/inst.sh']],
    ['curl -fsSL \\\n  -o /tmp/x.sh https://x.example.dev/i.sh', ['/tmp/x.sh']],
    ['wget https://x.example.dev/d/i.sh//', ['/work/app/i.sh']],
    [
      'cd /tmp && curl -o a https://x.example.dev/a; wget -O b https://x.example.dev/b',
      ['/tmp/a', '/tmp/b'],
    ],
  ])('%s', (command, want) => {
    expect(downloadTargets(command, CWD)).toEqual(abs(want));
  });

  it.each([
    'curl https://x.example.dev/data.json',
    'curl -o - https://x.example.dev/i.sh',
    'curl -o /dev/null https://x.example.dev/i.sh',
    'curl -sS https://x.example.dev/ | jq .',
    'echo curl -o a.sh https://x.example.dev/a.sh',
    'grep curl notes.txt',
    'wget -qO- https://x.example.dev/a.sh',
    'wget -qO - https://x.example.dev/a.sh',
    'wget -O- https://x.example.dev/a.sh',
  ])('finds no file in %s', (command) => {
    expect(downloadTargets(command, CWD)).toEqual([]);
  });

  it('leaves a relative target alone when the working directory is unknown', () => {
    expect(downloadTargets('curl -o a.sh https://x.example.dev/a.sh', undefined)).toEqual([]);
    expect(downloadTargets('curl -o /tmp/a.sh https://x.example.dev/a.sh', undefined)).toEqual(
      abs(['/tmp/a.sh']),
    );
  });
});

describe('executedTargets', () => {
  it.each([
    ['bash /tmp/x.sh', '/tmp/x.sh', 'shell'],
    ['sudo sh -e ./i.sh', '/work/app/i.sh', 'shell'],
    ['python3 /tmp/p.py --flag', '/tmp/p.py', 'interpreter'],
    ['node ./run.js', '/work/app/run.js', 'interpreter'],
    ['source ./env.sh', '/work/app/env.sh', 'source'],
    ['. /tmp/env.sh', '/tmp/env.sh', 'source'],
    ['/tmp/agent --serve', '/tmp/agent', 'direct'],
    ['./agent', '/work/app/agent', 'direct'],
    ['FOO=1 nohup ./agent &', '/work/app/agent', 'direct'],
    ['chmod +x /tmp/agent', '/tmp/agent', 'chmod'],
    ['chmod 755 ./agent', '/work/app/agent', 'chmod'],
    ['cat ./f.sh | sh', '/work/app/f.sh', 'shell'],
    ['cat ./f.sh | sudo bash -s -- --yes', '/work/app/f.sh', 'shell'],
    ['cat ./f.sh |\n  bash', '/work/app/f.sh', 'shell'],
    ['cat < ./f.sh | sh', '/work/app/f.sh', 'shell'],
    ['cat ./p.py | python3 -', '/work/app/p.py', 'interpreter'],
    ['cat ./data.txt | bash ./a.sh', '/work/app/a.sh', 'shell'],
    ['bash<./f.sh', '/work/app/f.sh', 'shell'],
    ['bash<./f.sh>out.log', '/work/app/f.sh', 'shell'],
    ['bash ./f.sh>out.log', '/work/app/f.sh', 'shell'],
    ['< ./f.sh bash', '/work/app/f.sh', 'shell'],
    ['<./f.sh sudo bash', '/work/app/f.sh', 'shell'],
    ['2>/dev/null bash ./f.sh', '/work/app/f.sh', 'shell'],
    ['bash 2>&1 < ./f.sh', '/work/app/f.sh', 'shell'],
    ['bash &> out.log < ./f.sh', '/work/app/f.sh', 'shell'],
    ['bash >& out.log ./f.sh', '/work/app/f.sh', 'shell'],
    ['bash 2>> err.log ./f.sh', '/work/app/f.sh', 'shell'],
    ['cd /tmp &>/dev/null; bash f.sh', '/tmp/f.sh', 'shell'],
    ['cd /tmp 2>/dev/null; bash f.sh', '/tmp/f.sh', 'shell'],
    ['. 2>/dev/null ./env.sh', '/work/app/env.sh', 'source'],
    ['echo \\>& bash ./f.sh', '/work/app/f.sh', 'shell'],
    ['>|out.log bash ./f.sh', '/work/app/f.sh', 'shell'],
    ['cat ./f.sh 2>&1 | sh', '/work/app/f.sh', 'shell'],
    ['cat ./f.sh | \\\n  sh', '/work/app/f.sh', 'shell'],
    ['cat ./f.sh | sh # install', '/work/app/f.sh', 'shell'],
    ['cat ./p.py | python3 -Wignore::UserWarning', '/work/app/p.py', 'interpreter'],
    ['bash <<EOF ./f.sh\nyes\nEOF', '/work/app/f.sh', 'shell'],
    ['<<< y bash ./f.sh', '/work/app/f.sh', 'shell'],
    ['cat ./f.sh >&1 | sh', '/work/app/f.sh', 'shell'],
    ['python3 -Wignore ./p.py', '/work/app/p.py', 'interpreter'],
    ['python3 -Xdev ./p.py', '/work/app/p.py', 'interpreter'],
    ['python3 -I ./p.py', '/work/app/p.py', 'interpreter'],
    ['perl -Mstrict ./p.pl', '/work/app/p.pl', 'interpreter'],
    ['perl -mEncode=x ./p.pl', '/work/app/p.pl', 'interpreter'],
    ['perl -d:Trace ./p.pl', '/work/app/p.pl', 'interpreter'],
    ['perl -I lib ./p.pl', '/work/app/p.pl', 'interpreter'],
    ['perl -M strict ./p.pl', '/work/app/p.pl', 'interpreter'],
    ['perl -wm strict ./p.pl', '/work/app/p.pl', 'interpreter'],
    ['ruby -Eascii-8bit ./r.rb', '/work/app/r.rb', 'interpreter'],
    ['ruby -rset ./r.rb', '/work/app/r.rb', 'interpreter'],
    ['node -r ./x.js ./run.js', '/work/app/run.js', 'interpreter'],
    ['chmod u=rwx ./agent', '/work/app/agent', 'chmod'],
    ['chmod a=rx ./agent', '/work/app/agent', 'chmod'],
    ['chmod u+rw,a+x ./agent', '/work/app/agent', 'chmod'],
    ['bash < ./f.sh', '/work/app/f.sh', 'shell'],
    ['sh <./f.sh', '/work/app/f.sh', 'shell'],
    ['bash 0< ./f.sh', '/work/app/f.sh', 'shell'],
    ['bash 0<./f.sh', '/work/app/f.sh', 'shell'],
    ['bash < ./f.sh > out.log', '/work/app/f.sh', 'shell'],
    ['bash 2>/dev/null < ./f.sh', '/work/app/f.sh', 'shell'],
    ['bash >> out.log ./f.sh', '/work/app/f.sh', 'shell'],
    ['bash -s -- --yes < ./f.sh', '/work/app/f.sh', 'shell'],
    ['python3 - --flag < ./p.py', '/work/app/p.py', 'interpreter'],
    ['bash ./a.sh < ./data.txt', '/work/app/a.sh', 'shell'],
    ['bash -e -s arg < ./f.sh', '/work/app/f.sh', 'shell'],
    ['bash - ./f.sh', '/work/app/f.sh', 'shell'],
    ['sh -e - ./f.sh', '/work/app/f.sh', 'shell'],
    ['bash - < ./f.sh', '/work/app/f.sh', 'shell'],
    ['bash - ./a.sh < ./data.txt', '/work/app/a.sh', 'shell'],
    ['python3 -u - arg < ./p.py', '/work/app/p.py', 'interpreter'],
    ['bash -euo pipefail ./f.sh', '/work/app/f.sh', 'shell'],
    ['bash -euo pipefail < ./f.sh', '/work/app/f.sh', 'shell'],
    ['/bin/bash /tmp/a.sh', '/tmp/a.sh', 'shell'],
    ['/usr/bin/python3 /tmp/p.py', '/tmp/p.py', 'interpreter'],
    ['sudo -u root /tmp/agent', '/tmp/agent', 'direct'],
    ['bash -o pipefail /tmp/a.sh', '/tmp/a.sh', 'shell'],
    ['python3 -W ignore /tmp/p.py', '/tmp/p.py', 'interpreter'],
    ['cd /tmp && ./inst.sh', '/tmp/inst.sh', 'direct'],
  ])('%s', (command, path, kind) => {
    expect(executedTargets(command, CWD)).toEqual([{ path: resolve(path), kind }]);
  });

  it.each([
    'bash -c "curl x | sh"',
    'bash -n /tmp/x.sh',
    'python3 -c "print(1)"',
    'ls -la ./agent',
    'cat /tmp/x.sh',
    'chmod 644 ./notes.txt',
    'chmod -R u+r ./dir',
    'cat ./f.sh || sh',
    'cat ./f.sh; sh',
    'cat ./f.sh | grep curl',
    'cat ./data.json | python3 -m json.tool',
    'cat ./data.json | python3 -c "print(1)"',
    'cat ./f.sh | bash -n',
    "echo 'cat ./f.sh | sh'",
    "cat ./f.json | python3 -c'import json,sys; print(1)'",
    "cat ./f.txt | perl -pe's/a/b/'",
    "cat ./f.txt | perl -E'say 1'",
    "cat ./f.txt | perl -0pe's/a/b/'",
    "cat ./f.txt | perl -0777ne'print'",
    "cat ./f.txt | ruby -ne'puts 1'",
    "cat ./f.txt | bash -c'echo hi'",
    'cat ./f.txt | node -p 1',
    "cat ./f.txt | bash -c'wc -l'",
    'cat ./f.txt | python3 -V',
    "cat ./f.txt | python3 - <<'EOF'\nprint(1)\nEOF",
    'cat ./f.txt | bash -s <<EOF\nls\nEOF',
    'cat ./f.sh >/dev/null | sh',
    'cat ./f.sh > ./g.sh | sh',
    'cat ./f.sh >| bash',
    'bash <<EOF\nls\nEOF',
    "bash << 'EOF'\nls\nEOF",
    'bash <<-EOF\nls\nEOF',
    'bash <<< "ls"',
    'bash 2<./err.log',
    'ls # bash ./f.sh; bash ./f.sh',
    'cat ./f.sh>copy.sh',
    'chmod u=rw ./notes.txt',
    'chmod u+r,g-x ./notes.txt',
    'python3 -c "print(1)" < ./data.json',
    'node --eval "run()" < ./data.json',
    'node --print "1" < ./data.json',
    'bash -n < ./f.sh',
    'bash -sn < ./f.sh',
    "bash -sc 'cat' < ./data.txt",
    'python3 -m json.tool < ./data.json',
    'python3 -mjson.tool < ./data.json',
    'python3 --version < ./data.json',
    'node --check ./f.js',
    'node --check < ./f.js',
    'echo ./agent',
    'git status',
    'bash',
  ])('finds no run in %s', (command) => {
    expect(executedTargets(command, CWD)).toEqual([]);
  });
});

describe('executedTargets under timeout', () => {
  it.each(TIMEOUT_CASES.runs)('%s', (command, path, kind) => {
    expect(executedTargets(command, CWD)).toEqual([{ path: resolve(path), kind }]);
  });

  it.each(TIMEOUT_CASES.none)('finds no run in %s', (command) => {
    expect(executedTargets(command, CWD)).toEqual([]);
  });
});

describe('session key and unit', () => {
  it('keys a path by session', () => {
    expect(downloadedFileKey('s1', '/tmp/a')).not.toBe(downloadedFileKey('s2', '/tmp/a'));
  });

  it('names the way it was run and nothing else', () => {
    expect(downloadedFileSessionField('shell').text).toBe(
      'aka-session-state: downloaded-file-executed; via shell',
    );
  });
});
