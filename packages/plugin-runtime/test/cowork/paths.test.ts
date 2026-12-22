import { join, resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import { coworkRoot, toHostPath } from '../../src/cowork/paths.ts';
import type { CoworkSessionMeta } from '../../src/cowork/session-meta.ts';

const base = resolve('/work/project');
const meta = (over: Partial<CoworkSessionMeta> = {}): CoworkSessionMeta => ({
  localId: 'local_a',
  cwd: join(base, 'local_a', 'outputs'),
  folders: [join(base, 'docs')],
  connectors: [],
  allowedDomains: [],
  ...over,
});
const noCwd = (): CoworkSessionMeta => ({
  localId: 'local_a',
  folders: [],
  connectors: [],
  allowedDomains: [],
});

describe('coworkRoot', () => {
  it('points at the Claude Desktop local-agent-mode-sessions directory under the home', () => {
    expect(coworkRoot('/home/u')).toBe(
      join('/home/u', 'Library', 'Application Support', 'Claude', 'local-agent-mode-sessions'),
    );
  });
});

describe('toHostPath', () => {
  it('returns a path equal to the session cwd unchanged', () => {
    const cwd = join(base, 'local_a', 'outputs');
    expect(toHostPath(cwd, meta({ cwd }))).toBe(cwd);
  });

  it('returns a path inside a child whose name starts with two dots', () => {
    const p = join(base, 'docs', '..notes', 'a.md');
    expect(toHostPath(p, meta())).toBe(p);
    expect(toHostPath(join(base, 'docs', '..'), meta())).toBeUndefined();
    expect(toHostPath(join(base, 'docs', '..', 'x.md'), meta())).toBeUndefined();
  });

  it('returns a path inside a selected folder unchanged', () => {
    const p = join(base, 'docs', 'a', 'b.md');
    expect(toHostPath(p, meta())).toBe(p);
  });

  it('returns a path equal to a selected folder unchanged', () => {
    const p = join(base, 'docs');
    expect(toHostPath(p, meta())).toBe(p);
  });

  it('returns undefined for a path outside the cwd and the folders', () => {
    expect(toHostPath(resolve('/elsewhere/x.md'), meta())).toBeUndefined();
  });

  it('does not treat a sibling sharing a name prefix as inside', () => {
    expect(toHostPath(join(base, 'docs-extra', 'x.md'), meta())).toBeUndefined();
  });

  it('returns undefined for a relative path', () => {
    expect(toHostPath('docs/x.md', meta())).toBeUndefined();
  });

  it('returns undefined for a path that climbs out of a folder', () => {
    expect(toHostPath(join(base, 'docs', '..', '..', 'etc'), meta())).toBeUndefined();
  });

  it('returns undefined when the session has no cwd and no folders', () => {
    expect(toHostPath(resolve('/a'), noCwd())).toBeUndefined();
  });
});
