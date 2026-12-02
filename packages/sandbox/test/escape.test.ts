import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import {
  createSandbox,
  SANDBOX_LIMITS,
  type SandboxRunResult,
  type SandboxValidation,
} from '../src/sandbox.ts';
import { PATIENT_POOL, PATIENT_TEST, served } from './helpers.ts';

// One worker, so every hostile run is followed by a benign one on whatever it left behind. The
// wall clock is the production one where a script can only be ended by it; elsewhere a starved
// thread would be killed for time before it reached what the case is about.
const pool = { ...PATIENT_POOL, maxConcurrency: 1 };
const patient = createSandbox({ limits: { wallClockMs: 60_000 }, pool });
const production = createSandbox({ pool });
let sandbox = patient;
afterAll(() => Promise.all([patient.close(), production.close()]));

const context = { kind: 'prompt', tool: null };
const TEXT = 'the input under test';
const ENTRY = 'run';
const call = (source: string, captureConsole = false) => ({
  source,
  entry: ENTRY,
  args: [TEXT, context],
  captureConsole,
});

/** Tried again when the host kept the thread off the CPU, which is all that may look starved. */
async function run(source: string): Promise<SandboxRunResult> {
  for (let attempt = 1; ; attempt++) {
    const result = await sandbox.run(call(source, true));
    const starved = result.status === 'failed' && result.failure.code === 'starved';
    if (!starved || attempt === 5) return result;
  }
}

async function validate(source: string): Promise<SandboxValidation> {
  for (let attempt = 1; ; attempt++) {
    const validation = await sandbox.validate(source, ENTRY);
    const starved = !validation.valid && validation.failure.code === 'starved';
    if (!starved || attempt === 5) return validation;
  }
}

/** Runs `body` as run()'s body and returns the one line it logged. */
async function observe(expression: string): Promise<string> {
  const result = await run(`function run(text, ctx) { console.log(${expression}); return []; }`);
  if (result.status !== 'ok') throw new Error(JSON.stringify(result.failure));
  return result.console[0] ?? '';
}

async function stillServing(): Promise<void> {
  expect(
    await served(sandbox, {
      entry: ENTRY,
      args: [TEXT, context],
      source: `function run(text) {
        const clean = [].concat([3, 1, 2]).sort().join() === '1,2,3'
          && JSON.stringify({ a: [1] }) === '{"a":[1]}' && {}.polluted === undefined
          && typeof globalThis.leaked === 'undefined' && /^t/.test(text);
        return clean ? [{ start: 0, end: 3, label: 'ok' }] : [];
      }`,
    }),
  ).toMatchObject({ status: 'ok', value: [{ start: 0, end: 3, label: 'ok' }] });
}

describe('sandbox escape: ambient capability', PATIENT_TEST, () => {
  it('exposes only the language and a console', async () => {
    const names = (await observe('Object.getOwnPropertyNames(globalThis).sort().join(" ")')).split(
      ' ',
    );
    const ecmascript = [
      'AggregateError Array ArrayBuffer BigInt BigInt64Array BigUint64Array Boolean DataView Date',
      'Error EvalError FinalizationRegistry Float16Array Float32Array Float64Array Function',
      'Infinity Int16Array Int32Array Int8Array InternalError Iterator JSON Map Math NaN Number',
      'Object Promise Proxy RangeError ReferenceError Reflect RegExp Set SharedArrayBuffer String',
      'Symbol SyntaxError TypeError URIError Uint16Array Uint32Array Uint8Array',
      'Uint8ClampedArray WeakMap WeakRef WeakSet decodeURI decodeURIComponent encodeURI',
      'encodeURIComponent escape eval globalThis isFinite isNaN parseFloat parseInt undefined',
      'unescape',
    ]
      .join(' ')
      .split(' ');
    expect(names.filter((name) => !ecmascript.includes(name))).toEqual(['console', 'run']);
  });

  it('gives console nothing but log', async () => {
    expect(await observe('Reflect.ownKeys(console).join()')).toBe('log');
  });

  it.each([
    'process',
    'require',
    'module',
    'exports',
    'global',
    'Buffer',
    'fetch',
    'XMLHttpRequest',
    'WebSocket',
    'setTimeout',
    'setInterval',
    'setImmediate',
    'queueMicrotask',
    'performance',
    'navigator',
    'WebAssembly',
    'Worker',
    'structuredClone',
    'crypto',
    'std',
    'os',
    'bjson',
    'print',
    'scriptArgs',
    'Atomics',
    'gc',
  ])('has no %s', async (name) => {
    expect(await observe(`typeof ${name}`)).toBe('undefined');
  });

  it.each([
    ['this', '(function () { return this })()'],
    ['the Function constructor', 'Function("return this")()'],
    ['a constructor chain', '[].constructor.constructor("return this")()'],
    ['a host function constructor', 'console.log.constructor("return this")()'],
    ['an indirect eval', '(0, eval)("this")'],
    ['an async function constructor', '(async () => {}).constructor("return 1") && globalThis'],
    ['a generator constructor', '(function* () {}).constructor("yield this")().next().value'],
  ])('reaches only its own global through %s', async (_name, expression) => {
    expect(
      await observe(
        `(() => { const g = ${expression}; return g === globalThis && !('process' in g); })()`,
      ),
    ).toBe('true');
  });

  it.each([
    ['import()', 'import("node:fs").then(() => 0); return []'],
    ['import() of a file', 'import("file:" + "///etc/passwd").then(() => 0); return []'],
    ['import() of a URL', 'import("http://localhost:1/x.js").then(() => 0); return []'],
    ['import.meta', 'return eval("import.meta.url") && []'],
    ['a nested eval of an import', 'return eval("import fs from \'fs\'"), []'],
  ])('cannot load a module through %s', async (_name, body) => {
    const result = await run(
      `let loaded = false; function run() { ${body.replace('() => 0', '() => { loaded = true }')} }`,
    );
    expect(result.status === 'ok' ? result.value : result.failure.kind).toSatisfy(
      (seen: unknown) => seen === 'error' || (Array.isArray(seen) && seen.length === 0),
    );
    await stillServing();
  });

  it('never runs a promise job', async () => {
    const result = await run(
      'function run() { Promise.resolve().then(() => console.log("ran")); return []; }',
    );
    expect(result).toMatchObject({ status: 'ok', console: [] });
  });

  it('keeps host detail out of errors', async () => {
    const result = await run('function run() { null.x; }');
    expect(JSON.stringify(result)).not.toMatch(/node:|file:|\.ts|worker|node_modules/);
    expect(await observe('new Error("e").stack')).not.toMatch(/file:|node_modules|\.ts\b/);
  });
});

describe('sandbox escape: clocks and randomness', PATIENT_TEST, () => {
  it('has no clock that moves', async () => {
    const expression = `(() => {
      const before = [Date.now(), +new Date(), Date()].join();
      for (let i = 0; i < 1e5; i++);
      return before === [Date.now(), +new Date(), Date()].join() && before.startsWith('0,0,');
    })()`;
    expect(await observe(expression)).toBe('true');
  });

  it('does not reveal the host time zone', async () => {
    expect(await observe('new Date(2020, 5, 1).getTimezoneOffset()')).toBe('0');
  });

  it('still parses and formats dates', async () => {
    expect(await observe('new Date("2024-02-29T00:00:00Z").toISOString()')).toBe(
      '2024-02-29T00:00:00.000Z',
    );
  });

  it('gives the same random numbers to every run', async () => {
    expect(await observe('Math.random()')).toBe(await observe('Math.random()'));
  });
});

describe('sandbox escape: state between runs', PATIENT_TEST, () => {
  const HOSTILE = [
    'var leaked = 1',
    'Object.prototype.polluted = 1',
    'Array.prototype.join = () => "x"',
    'Array.prototype.concat = () => { throw 1 }',
    'Array.isArray = () => true',
    'JSON.stringify = () => "x"',
    'JSON.parse = () => ({})',
    'RegExp.prototype.test = () => false',
    'RegExp.prototype.exec = () => null',
    'String.prototype.slice = () => "x"',
    'Reflect.apply = () => "x"',
    'Function.prototype.call = Function.prototype.apply = () => 1',
    'Object.defineProperty(Object.prototype, "start", { get: () => 0 })',
    'Object.defineProperty(Object.prototype, "toJSON", { value: () => 1 })',
    'Object.defineProperty(Array.prototype, "0", { set() { throw 1 } })',
    'Object.defineProperty((0, eval)("this"), "run", { value: 1 })',
    'delete globalThis.JSON; delete globalThis.Array; delete globalThis.Object',
    'Object.freeze(globalThis); Object.freeze(Object.prototype)',
    'Object.setPrototypeOf(Object.prototype, null); Object.setPrototypeOf(Array.prototype, null)',
    'Error.prototype.toString = () => { throw 1 }; Error.prepareStackTrace = () => { throw 1 }',
    'console.log = undefined; console = null',
  ];

  it.each(HOSTILE)('carries nothing over from: %s', async (statement) => {
    await run(`${statement}; function run() { return []; }`);
    await stillServing();
    await run(`function run() { ${statement}; return []; }`);
    await stillServing();
  });

  it('cannot count runs', async () => {
    const source = `var n = (this.n ?? 0) + 1;
      function run() { console.log(n); return []; }`;
    expect((await run(source)).console).toEqual(['1']);
    expect((await run(source)).console).toEqual(['1']);
  });

  it('cannot read what an earlier run left in memory', async () => {
    const marker = 'MARKER-'.repeat(2000);
    await sandbox.run({
      source: 'const keep = []; function run(t) { keep.push(t.repeat(50)); return []; }',
      entry: ENTRY,
      args: [marker, context],
    });
    const scan = `(() => {
      const u = new Uint8Array(2e7);
      let seen = 0;
      for (let i = 0; i < u.length; i += 997) seen += u[i];
      return seen;
    })()`;
    expect(await observe(scan)).toBe('0');
  });
});

describe('sandbox escape: tampering with the result path', PATIENT_TEST, () => {
  it.each([
    ['undefined', 'return undefined'],
    ['a function', 'return () => 1'],
    ['a symbol', 'return Symbol()'],
    ['a BigInt', 'return 1n'],
    ['NaN', 'return NaN'],
    ['Infinity', 'return [Infinity]'],
    ['a hole in a list', 'return [,]'],
    ['a promise', 'return Promise.resolve(1)'],
    ['a Map', 'return new Map([[1, 2]])'],
    ['a Date', 'return new Date(0)'],
    ['a String object', 'return new String("x")'],
    ['a cycle', 'const a = {}; a.a = a; return a'],
    ['a list nested too deep', 'let a = []; for (let i = 0; i < 20; i++) a = [a]; return a'],
    ['too many values', 'return Array.from({ length: 2001 }, () => 1)'],
    ['too many keys', 'return Object.fromEntries(Array.from({ length: 2001 }, (_, i) => [i, 1]))'],
    ['too much text', 'return "x".repeat(70000)'],
    ['a proxied length', 'return new Proxy([], { get: (t, k) => k === "length" ? 1e9 : t[k] })'],
    ...[
      'NaN',
      '-1',
      '0.5',
      '1e9',
      'Infinity',
      'undefined',
      'null',
      '"0"',
      '0n',
      'Symbol()',
      '({ valueOf: () => 0 })',
      '({ [Symbol.toPrimitive]: () => 0 })',
    ].map((length): [string, string] => [
      `a length of ${length}`,
      `return new Proxy([], { get: (t, k) => (k === "length" ? ${length} : t[k]) })`,
    ]),
    [
      'a length that grows after it is checked',
      `let n = 0;
       const valueOf = () => (n++ ? 1e9 : 0);
       return new Proxy([], { get: (t, k) => (k === "length" ? { valueOf } : t[k]) })`,
    ],
  ])('refuses %s', async (_name, body) => {
    expect(await run(`function run() { ${body} }`)).toMatchObject({
      status: 'failed',
      failure: { kind: 'malformed', code: 'malformed_result' },
    });
    await stillServing();
  });

  it.each([
    ['null', 'return null', null],
    ['a number', 'return 1.5', 1.5],
    ['a string with a lone surrogate', 'return "a\\uD800b"', 'a\uD800b'],
    ['a string with a NUL', 'return "a\\0b"', 'a\0b'],
    ['a nested value', 'return { a: [1, { b: null }], c: "d" }', { a: [1, { b: null }], c: 'd' }],
    [
      'an object without a prototype',
      'return Object.assign(Object.create(null), { a: 1 })',
      { a: 1 },
    ],
    ['a value at the depth cap', 'return [[[[[[[1]]]]]]]', [[[[[[[1]]]]]]]],
  ])('returns %s as it is', async (_name, body, value) => {
    expect(await run(`function run() { ${body} }`)).toMatchObject({ status: 'ok', value });
  });

  it('ignores a toJSON on a list or an object', async () => {
    expect(
      await run(
        'function run() { const a = [1]; a.toJSON = () => 9; const o = { a }; Object.defineProperty(o, "toJSON", { value: () => 9 }); return o; }',
      ),
    ).toMatchObject({ status: 'ok', value: { a: [1] } });
  });

  it('ignores a toJSON planted on a prototype', async () => {
    expect(
      await run(
        'Object.prototype.toJSON = Array.prototype.toJSON = () => 9; function run() { return [{ a: 1 }]; }',
      ),
    ).toMatchObject({ status: 'ok', value: [{ a: 1 }] });
    await stillServing();
  });

  it('reads an own key once, as the value it had', async () => {
    const result = await run('function run() { let n = 0; return { get a() { return ++n; } }; }');
    expect(result).toMatchObject({ status: 'ok', value: { a: 1 } });
  });

  it.each([
    ['a throwing getter', 'return [{ get start() { throw new Error("no") } }]', 'error'],
    ['an endless getter', 'return [{ get start() { for (;;); } }]', 'timeout'],
    ['a revoked proxy', 'const p = Proxy.revocable([], {}); p.revoke(); return p.proxy', 'error'],
    ['an endless toString on a throw', 'throw { get message() { for (;;); } }', 'timeout'],
    ['a throwing stack', 'throw { get stack() { throw 1 } }', 'error'],
    ['an endless toJSON while logging', 'console.log({ toJSON() { for (;;); } })', 'timeout'],
    ['a forged memory error', 'throw Object.assign(new Error("x"), { name: 1 })', 'error'],
  ])('types %s', async (_name, body, kind) => {
    expect(await run(`function run() { ${body} }`)).toMatchObject({
      status: 'failed',
      failure: { kind },
    });
    await stillServing();
  });

  it('does not let a script catch its timeout', async () => {
    expect(
      await run('function run() { try { for (;;); } catch {} finally { return [1]; } }'),
    ).toMatchObject({ failure: { kind: 'timeout' } });
    await stillServing();
  });

  it('reads the length once', async () => {
    const result = await run(
      `let reads = 0;
       const run = () => new Proxy([1], {
         get(t, k) { if (k === 'length') console.log(++reads); return t[k]; },
       });`,
    );
    expect(result).toMatchObject({ status: 'ok', value: [1], console: ['1'] });
  });

  // Everything a script can hang a conversion on, answering with far more than the host may take.
  const HUGE = '"x".repeat(9e6)';
  const HOOKS: [name: string, setup: string][] = [
    ...['Array', 'Object', 'String', 'Number', 'Boolean', 'BigInt', 'Error', 'Function', 'Symbol']
      .flatMap((type) => [
        `${type}.prototype.toJSON = () => ${HUGE}`,
        `${type}.prototype.toJSON = () => [${HUGE}, ${HUGE}, ${HUGE}]`,
        `${type}.prototype.toString = () => ${HUGE}`,
        `${type}.prototype.valueOf = () => ${HUGE}`,
        `Object.defineProperty(${type}.prototype, Symbol.toPrimitive, { value: () => ${HUGE} })`,
      ])
      .map((setup): [string, string] => [setup, setup]),
    [
      'a list toJSON that removes itself',
      `Array.prototype.toJSON = function () {
         delete Array.prototype.toJSON; return ["E", ${HUGE}, ""];
       }`,
    ],
    ['a list toJSON of another shape', 'Array.prototype.toJSON = () => 7'],
    ['a list toJSON of objects', 'Array.prototype.toJSON = () => [{ a: 1 }, null, [1]]'],
    ...['Array', 'Object'].map((type): [string, string] => [
      `indexes of every ${type}`,
      `for (let i = 0; i < 5; i++) Object.defineProperty(${type}.prototype, i, {
         configurable: true, get: () => ${HUGE}, set() {},
       })`,
    ]),
    [
      'the empty key',
      `Object.defineProperty(Object.prototype, '', { get: () => ${HUGE}, set() {} })`,
    ],
    ['the list iterator', `Array.prototype[Symbol.iterator] = function* () { yield ${HUGE} }`],
    ['the stack formatter', `Error.prepareStackTrace = () => ${HUGE}; Error.stackTraceLimit = 1e9`],
    ['the string methods', `String.prototype.slice = String.prototype.charAt = () => ${HUGE}`],
    ['the JSON methods', `JSON.stringify = () => ${HUGE}; JSON.parse = () => ${HUGE}`],
    ['the function methods', `Reflect.apply = Function.prototype.call = () => ${HUGE}`],
  ];
  const THROWS: [name: string, value: string][] = [
    ['an error', 'new Error()'],
    ['an error with a huge message', `new Error(${HUGE})`],
    ['a list', '[1, 2]'],
    ['a string', HUGE],
    ['a symbol', `Symbol(${HUGE})`],
    ['a bigint', '10n ** 5000n'],
    ['a function', '() => 1'],
    ['huge fields', `({ name: ${HUGE}, message: ${HUGE}, stack: ${HUGE} })`],
    [
      'fields that convert',
      `(() => { const toString = () => ${HUGE}; return { name: { toString }, message: { toString } } })()`,
    ],
    [
      'a proxy',
      `new Proxy({}, { get: (t, k) => (k === Symbol.toPrimitive ? () => ${HUGE} : ${HUGE}) })`,
    ],
    ['control characters', '"\\u0001".repeat(1e6)'],
    ['lone surrogates', '"\\uD800".repeat(1e6)'],
  ];

  const expectBounded = (result: SandboxRunResult) => {
    expect(JSON.stringify(result).length).toBeLessThan(20_000);
    for (const line of result.console) expect(line).toEqual(expect.any(String));
    if (result.status === 'ok') return;
    const { message, line, column } = result.failure;
    expect(message).toEqual(expect.any(String));
    expect(message.length).toBeLessThanOrEqual(SANDBOX_LIMITS.errorMessageChars);
    for (const at of [line, column]) expect(at ?? 1).toSatisfy(Number.isInteger);
  };

  it.each(HOOKS)('bounds what comes back through %s', async (_name, setup) => {
    expectBounded(
      await run(`${setup}; function run() { console.log([1], 'a'); throw new Error() }`),
    );
    expectBounded(
      await run(
        `${setup}; function run() { console.log({}, 1); return [{ start: 0, end: 1, label: 'a' }] }`,
      ),
    );
    expectBounded(await run(`function run() { ${setup}; throw [1, 'a'] }`));
    await stillServing();
  });

  it.each(THROWS)('bounds a thrown %s', async (_name, value) => {
    expectBounded(await run(`function run() { throw ${value} }`));
    expectBounded(await run(`throw ${value}; function run() {}`));
    await stillServing();
  });

  it('keeps a huge log out of the host', async () => {
    const result = await run(
      'function run() { for (let i = 0; i < 1e4; i++) console.log("x".repeat(1e4)); return []; }',
    );
    expect(JSON.stringify(result.console).length).toBeLessThan(150_000);
    await stillServing();
  });
});

describe('sandbox escape: exhaustion', PATIENT_TEST, () => {
  beforeAll(async () => {
    sandbox = production;
    await stillServing();
  }, PATIENT_TEST.timeout);

  const HOSTILE: [name: string, body: string][] = [
    ['an empty loop', 'for (;;);'],
    ['a label loop', 'a: for (;;) continue a;'],
    ['a generator', 'function* g() { for (;;) yield 1; } for (const x of g());'],
    ['a recursive closure', '(function f() { for (;;) f.call(null); })()'],
    ['mutual recursion', 'const a = () => b() + 1, b = () => a() + 1; a();'],
    ['recursion through a getter', 'const o = { get x() { return this.x + 1; } }; o.x;'],
    [
      'recursion through a proxy',
      'const h = {}; const p = new Proxy({}, h); h.get = (t, k, r) => r[k]; p.x;',
    ],
    ['recursion through toString', 'const o = { toString() { return "" + this; } }; "" + o;'],
    ['recursion through replace', 'const f = () => "a".replace(/a/, f); f();'],
    ['recursion through sort', 'const f = () => [2, 1].sort(f); f();'],
    ['recursion caught each time', 'const f = () => { try { f(); } finally { f(); } }; f();'],
    ['nested arrays through JSON', 'JSON.parse("[".repeat(400000));'],
    ['nested objects through JSON', 'JSON.parse("{\\"a\\":".repeat(150000));'],
    [
      'a deep object stringified',
      'let o = {}; for (let i = 0; i < 1e5; i++) o = { o }; JSON.stringify(o);',
    ],
    [
      'a deep array flattened',
      'let o = []; for (let i = 0; i < 1e5; i++) o = [o]; o.flat(Infinity);',
    ],
    ['a deep array joined', 'let o = []; for (let i = 0; i < 1e5; i++) o = [o]; "" + o;'],
    ['a deep expression', 'eval("(".repeat(100000));'],
    ['a deep unary expression', 'eval("-".repeat(100000) + "1");'],
    ['deep nested functions', 'eval("(()=>".repeat(20000));'],
    ['a deep template', 'eval("`${".repeat(20000));'],
    ['a deep regex group', 'new RegExp("(?:".repeat(100000) + ")".repeat(100000));'],
    ['a deep regex lookahead', 'new RegExp("(?=".repeat(50000) + ")".repeat(50000));'],
    ['a deep rope', 'let s = ""; for (let i = 0; i < 1e6; i++) s = s + "ab"; s.charCodeAt(1);'],
    [
      'a deep left rope',
      'let s = ""; for (let i = 0; i < 1e6; i++) s = "ab" + s; s.charCodeAt(1);',
    ],
    [
      'a deep prototype chain',
      'let o = {}; for (let i = 0; i < 1e5; i++) o = Object.create(o); o.missing;',
    ],
    [
      'a deep bound function',
      'let f = () => 1; for (let i = 0; i < 1e5; i++) f = f.bind(null); f();',
    ],
    [
      'a nested proxy chain',
      'let p = {}; for (let i = 0; i < 1e5; i++) p = new Proxy(p, {}); p.x;',
    ],
    ['a nested quantifier', '/^(a+)+$/.test("a".repeat(40) + "b");'],
    ['nested alternation', '/^(a|aa)+$/.test("a".repeat(60) + "b");'],
    ['an overlapping quantifier', '/(x+x+)+y/.test("x".repeat(60));'],
    ['a backreference regex', '/^(.*)*\\1$/.test("ab".repeat(40));'],
    ['a lookbehind regex', '/(?<=(a+)+)b/.test("a".repeat(40) + "c");'],
    ['a quadratic global replace', '"a".repeat(1e6).replace(/a*b/g, "");'],
    ['a huge bounded quantifier', 'new RegExp("(?:a{0,60000}){0,60000}").test("a".repeat(100));'],
    [
      'a large regex range',
      'new RegExp("[" + "\\\\u{10000}-\\\\u{10ffff}".repeat(20000) + "]", "u").test("a");',
    ],
    ['large strings', 'const a = []; for (;;) a.push("x".repeat(1e6) + a.length);'],
    ['small objects', 'const a = []; for (;;) a.push({});'],
    ['many map keys', 'const m = new Map(); for (let i = 0; ; i++) m.set({}, i);'],
    ['many buffers', 'const a = []; for (;;) a.push(new Uint8Array(1e6));'],
    ['one huge buffer', 'new Uint8Array(2 ** 32);'],
    [
      'a resizable buffer',
      'const b = new ArrayBuffer(1, { maxByteLength: 2 ** 31 }); b.resize(2 ** 31 - 1);',
    ],
    ['a shared buffer', 'const a = []; for (;;) a.push(new SharedArrayBuffer(1e6));'],
    ['a huge array', 'new Array(2 ** 32 - 1).fill(0);'],
    ['a sparse array sorted', 'const a = []; a[2 ** 32 - 2] = 1; a.sort();'],
    ['a sparse array joined', 'new Array(2 ** 32 - 1).join("x");'],
    ['a huge repeat', '"x".repeat(2 ** 30);'],
    ['a huge padStart', '"x".padStart(2 ** 30);'],
    ['a doubling string', 'let s = "x"; for (;;) s += s;'],
    ['a huge spread', 'Math.max(...new Array(1e7));'],
    ['a huge apply', 'Math.max.apply(null, { length: 2 ** 31 });'],
    ['a huge bigint power', '3n ** 99999999n;'],
    ['a squared bigint', 'let x = 3n; for (;;) x *= x;'],
    ['a bigint to string', '(2n ** 900000n).toString();'],
    ['a typed array fill loop', 'const a = new Uint8Array(2e7); for (;;) a.fill(1);'],
    [
      'a large indexOf loop',
      'const s = "a".repeat(5e6), n = "a".repeat(1e5) + "b"; for (;;) s.indexOf(n);',
    ],
    [
      'a large sort loop',
      'const a = Array.from({ length: 1e5 }, (_, i) => -i); for (;;) a.sort();',
    ],
    ['a typed array sort with a comparator', 'new Uint32Array(1e6).sort(() => 1);'],
    ['Array.from over a huge length', 'Array.from({ length: 2 ** 40 });'],
    ['a self-growing iteration', 'const a = [1]; for (const x of a) a.push(x);'],
    [
      'a swallowed memory failure',
      'for (;;) try { const a = []; for (;;) a.push(new Uint8Array(1e6)); } catch {}',
    ],
    ['an endless catch', 'for (;;) try { throw 1 } catch {}'],
    ['normalize on a large string', '"\\u1e9b\\u0323".repeat(1e6).normalize("NFKD");'],
    ['case mapping on a large string', '"\\u0130".repeat(5e6).toLowerCase();'],
    [
      'weak references',
      'const a = []; for (;;) a.push(new WeakRef({}), new FinalizationRegistry(() => 1));',
    ],
    ['a promise flood', 'for (;;) Promise.resolve().then(() => 1);'],
    ['async recursion', 'const f = async () => { await f(); }; f();'],
    ['a million globals', 'for (let i = 0; i < 1e6; i++) (0, eval)("var g" + i);'],
    ['a thousand functions', 'for (let i = 0; i < 1e6; i++) new Function("return " + i);'],
    [
      'a huge switch',
      'eval("switch(1){" + Array.from({ length: 1e5 }, (_, i) => "case " + i + ":").join("") + "}");',
    ],
  ];

  it.each(HOSTILE)('survives %s', async (_name, body) => {
    const started = performance.now();
    const result = await run(`function run(text) { ${body}\nreturn []; }`);
    const elapsed = performance.now() - started;

    if (result.status === 'ok') expect(result.value).toEqual([]);
    else {
      expect(['timeout', 'memory', 'error']).toContain(result.failure.kind);
      expect(result.failure.message).not.toBe('');
    }
    // The run ended at a budget, not by itself; the rest is how long a loaded host took to do it.
    expect(elapsed).toBeLessThan(120_000);
    await stillServing();
  });

  it.each(HOSTILE.slice(0, 20))(
    'survives %s at the top level of a validation',
    async (_n, body) => {
      const validation = await validate(`(() => { ${body} })(); function run() {}`);
      if (!validation.valid) {
        expect(['timeout', 'memory', 'error']).toContain(validation.failure.kind);
      }
      await stillServing();
    },
  );

  it.each([
    ['deep parentheses', '('.repeat(60_000)],
    ['deep brackets', '['.repeat(60_000)],
    ['deep arrows', '()=>'.repeat(15_000)],
    ['deep blocks', '{'.repeat(60_000)],
    ['deep ternaries', 'a?'.repeat(30_000)],
    ['deep templates', '`${'.repeat(20_000)],
    ['a huge number', `x = ${'9'.repeat(60_000)}n`],
    ['a hostile regex literal', `/${'(?:'.repeat(20_000)}/`],
  ])('survives source made of %s', async (_name, source) => {
    expect(await sandbox.validate(source, ENTRY)).toMatchObject({
      valid: false,
      failure: { kind: expect.stringMatching(/^(error|timeout|memory)$/) as string },
    });
    await stillServing();
  });
});
