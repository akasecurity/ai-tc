import { readFileSync } from 'node:fs';

import variant from '@jitl/quickjs-wasmfile-release-sync';
import {
  newQuickJSWASMModuleFromVariant,
  newVariant,
  type QuickJSContext,
  type QuickJSHandle,
  type QuickJSRuntime,
  type QuickJSWASMModule,
} from 'quickjs-emscripten-core';

import type { SandboxLimits } from './limits.ts';
import type { SandboxFailure, SandboxWorkerReply, SandboxWorkerRequest } from './protocol.ts';
import { resultCharsMax } from './reply.ts';

const WASM_PAGE_BYTES = 65_536;
// The engine module declares this much; WebAssembly refuses a smaller memory.
const WASM_INITIAL_PAGES = 256;

const SOURCE_FILE = 'script.js';
const STACK_CHARS = 4_000;
const JSON_ESCAPE_CHARS = 6;
const GLOBAL_CODE = { type: 'global' } as const;

/**
 * Evaluated before any script code, so each function closes over intrinsics the script cannot
 * replace. What is returned is built from strings made by `stringify` on primitives: for a list or
 * an object it would call a `toJSON` the script can plant on a prototype. Nothing here is a security
 * boundary, so whatever these return is bounded again by the interpreter and checked by the parent.
 */
const PRELUDE = `(() => {
  'use strict';
  const { parse, stringify } = JSON;
  const { isArray } = Array;
  const { isFinite } = Number;
  const { getPrototypeOf, keys } = Object;
  const objectPrototype = Object.prototype;
  const { apply } = Reflect;
  const { slice } = String.prototype;
  const toText = String;
  const clip = (text, max) => (text.length > max ? apply(slice, text, [0, max]) : text);
  const show = (value) => {
    if (typeof value === 'string') return value;
    try {
      const json = typeof value === 'object' && value !== null ? stringify(value) : undefined;
      return typeof json === 'string' ? json : toText(value);
    } catch {
      return '[unprintable]';
    }
  };
  return {
    parse,
    invoke(entry, args, maxDepth, maxNodes, maxChars) {
      const returned = apply(entry, undefined, args);
      let reason = '';
      const refuse = (why) => {
        reason = why;
        return undefined;
      };
      const walk = (value, depth) => {
        const type = typeof value;
        if (value === null) return 'null';
        if (type === 'boolean') return value ? 'true' : 'false';
        if (type === 'number') {
          return isFinite(value) ? stringify(value) : refuse('The result holds a number that is not finite');
        }
        if (type === 'string') {
          if (value.length > maxChars) return refuse('The result holds more text than it may');
          const text = stringify(value);
          return text.length > maxChars ? refuse('The result holds more text than it may') : text;
        }
        if (type !== 'object') return refuse('The result holds something that is not plain data');
        if (depth >= maxDepth) return refuse('The result is nested more deeply than it may be');
        let out;
        if (isArray(value)) {
          // A proxy answers with whatever it likes, so the length is read once and only as a number.
          const count = value.length;
          if (typeof count !== 'number' || !(count >= 0) || count % 1 !== 0) {
            return refuse('The result holds a list with no usable length');
          }
          if (count > maxNodes) return refuse('The result holds more values than it may');
          out = '[';
          for (let i = 0; i < count; i++) {
            nodes += 1;
            if (nodes > maxNodes) return refuse('The result holds more values than it may');
            const part = walk(value[i], depth + 1);
            if (part === undefined) return undefined;
            out += (i > 0 ? ',' : '') + part;
            if (out.length > maxChars) return refuse('The result holds more text than it may');
          }
          return out + ']';
        }
        const proto = getPrototypeOf(value);
        if (proto !== null && proto !== objectPrototype) {
          return refuse('The result holds an object that is not plain data');
        }
        const names = keys(value);
        const count = names.length;
        if (typeof count !== 'number' || !(count >= 0)) return refuse('The result holds an unreadable object');
        if (count > maxNodes) return refuse('The result holds more values than it may');
        out = '{';
        for (let i = 0; i < count; i++) {
          nodes += 1;
          if (nodes > maxNodes) return refuse('The result holds more values than it may');
          const name = names[i];
          if (typeof name !== 'string' || name.length > maxChars) {
            return refuse('The result holds an unreadable object');
          }
          const part = walk(value[name], depth + 1);
          if (part === undefined) return undefined;
          out += (i > 0 ? ',' : '') + stringify(name) + ':' + part;
          if (out.length > maxChars) return refuse('The result holds more text than it may');
        }
        return out + '}';
      };
      let nodes = 1;
      const text = walk(returned, 0);
      return text === undefined ? '[0,' + stringify(reason) + ']' : '[1,' + text + ']';
    },
    describe(error, maxChars, maxStackChars) {
      let name = '';
      let message = '';
      let stack = '';
      try {
        if (typeof error === 'object' && error !== null) {
          name = toText(error.name);
          message = toText(error.message);
          stack = toText(error.stack);
        } else {
          message = show(error);
        }
      } catch {
        message = 'the thrown value could not be read';
      }
      return '[' + stringify(clip(name, maxChars)) + ',' + stringify(clip(message, maxChars)) +
        ',' + stringify(clip(stack, maxStackChars)) + ']';
    },
    makeConsole(emit, maxLineChars) {
      return {
        log(...values) {
          let line = '';
          for (let i = 0; i < values.length; i++) {
            if (i > 0) line += ' ';
            line += clip(show(values[i]), maxLineChars);
            if (line.length > maxLineChars) break;
          }
          emit(stringify(clip(line, maxLineChars)));
        },
      };
    },
    silentConsole: () => ({ log() {} }),
  };
})()`;

const IDENTIFIER = /^[A-Za-z_$][A-Za-z0-9_$]{0,63}$/;

const findEntry = (entry: string): string =>
  `typeof ${entry} === 'function' ? ${entry} : undefined`;

let compiled: WebAssembly.Module | undefined;

/** One engine instance with its own memory. It serves a single run and is then dropped. */
export interface Interpreter {
  module: QuickJSWASMModule;
  memory: WebAssembly.Memory;
  /** Whether the engine has asked for more memory than it may have. */
  refusedMemory: () => boolean;
}

export async function prepareInterpreter(
  limits: SandboxLimits,
  wasmUrl?: string,
): Promise<Interpreter> {
  compiled ??= await WebAssembly.compile(
    readFileSync(
      new URL(wasmUrl ?? import.meta.resolve('@jitl/quickjs-wasmfile-release-sync/wasm')),
    ),
  );
  const memory = new WebAssembly.Memory({
    initial: WASM_INITIAL_PAGES,
    maximum: Math.max(WASM_INITIAL_PAGES, Math.floor(limits.memoryBytes / WASM_PAGE_BYTES)),
  });
  let refused = false;
  const grow = memory.grow.bind(memory);
  memory.grow = (pages) => {
    try {
      return grow(pages);
    } catch (error) {
      refused = true;
      throw error;
    }
  };
  const module = await newQuickJSWASMModuleFromVariant(
    newVariant(variant, { wasmModule: compiled, wasmMemory: memory }),
  );
  return { module, memory, refusedMemory: () => refused };
}

/**
 * Runs one request to completion on the calling thread. Never disposes the engine: the instance
 * is unreachable afterwards, and tearing down a heap a script has filled is work it controls.
 */
export function execute(
  { module, memory, refusedMemory }: Interpreter,
  request: SandboxWorkerRequest,
  limits: SandboxLimits,
): SandboxWorkerReply {
  const started = process.hrtime.bigint();
  const console: string[] = [];
  let ticks = 0;

  const fail = (failure: SandboxFailure): SandboxWorkerReply['outcome'] => ({ ok: false, failure });

  const evaluate = (): SandboxWorkerReply['outcome'] => {
    if (!IDENTIFIER.test(request.entry)) {
      return fail({
        kind: 'error',
        code: 'bad_input',
        message: 'The entry name is not an identifier',
      });
    }
    let runtime: QuickJSRuntime;
    let vm: QuickJSContext;
    let prelude: QuickJSHandle;
    try {
      runtime = module.newRuntime();
      runtime.setMemoryLimit(limits.allocationBytes);
      runtime.setMaxStackSize(limits.stackBytes);
      runtime.setInterruptHandler(() => {
        ticks += 1;
        return ticks > limits.instructionTicks;
      });
      vm = runtime.newContext();
      prelude = vm.unwrapResult(vm.evalCode(PRELUDE, 'prelude.js', GLOBAL_CODE));
    } catch (error) {
      return fail({ kind: 'unavailable', code: 'sandbox_failed', message: hostMessage(error) });
    }
    const describe = vm.getProp(prelude, 'describe');

    // Reading a string's own length runs nothing of the script's, so a string too long for the
    // host is refused before it is copied out.
    const takeString = (handle: QuickJSHandle, maxChars: number): string | null => {
      if (vm.typeof(handle) !== 'string') return null;
      return vm.getNumber(vm.getProp(handle, 'length')) > maxChars ? null : vm.getString(handle);
    };

    const thrown = (error: QuickJSHandle, code: 'syntax' | 'thrown'): SandboxFailure => {
      if (ticks > limits.instructionTicks) return instructionFailure();
      // A heap filled to the brim has no room to describe its own error.
      runtime.setMemoryLimit(limits.allocationBytes + 1024 * 1024);
      const answer = vm.callFunction(
        describe,
        vm.undefined,
        error,
        vm.newNumber(limits.errorMessageChars),
        vm.newNumber(STACK_CHARS),
      );
      if (ticks > limits.instructionTicks) return instructionFailure();
      const described = answer.error ? null : takeString(answer.value, describedCharsMax(limits));
      const [name, message, stack] = readDescription(described);
      const bareNull = vm.typeof(error) === 'object' && name === '' && message === 'null';
      // With no room left for the error itself, the engine throws a bare null, or an error that
      // cannot be described. A script can throw a null of its own, but not be refused memory for it.
      const exhausted =
        (name === 'InternalError' && message === 'out of memory') ||
        (refusedMemory() && (bareNull || described === null));
      if (exhausted) {
        return {
          kind: 'memory',
          code: 'out_of_memory',
          message: 'The script used more memory than it is allowed',
        };
      }
      return {
        kind: 'error',
        code,
        message: (name === '' ? message : `${name}: ${message}`).slice(0, limits.errorMessageChars),
        ...positionIn(stack),
      };
    };

    const run = (): SandboxWorkerReply['outcome'] => {
      const parse = vm.getProp(prelude, 'parse');
      const invoke = vm.getProp(prelude, 'invoke');
      const makeConsole = vm.getProp(prelude, 'makeConsole');

      // Crosses as JSON text, since the engine's own string transfer stops at a NUL and rewrites a
      // lone surrogate; JSON escapes both.
      const toGuest = (json: string): QuickJSHandle =>
        vm.unwrapResult(vm.callFunction(parse, vm.undefined, vm.newString(json)));

      const captured = request.mode === 'run' && request.captureConsole;
      const consoleObject = captured
        ? vm.callFunction(
            makeConsole,
            vm.undefined,
            vm.newFunction('emit', (line) => {
              if (console.length >= limits.consoleLines) return;
              const json = takeString(line, 2 + JSON_ESCAPE_CHARS * limits.consoleLineChars);
              const text: unknown = json === null ? null : JSON.parse(json);
              if (typeof text === 'string') console.push(text.slice(0, limits.consoleLineChars));
            }),
            vm.newNumber(limits.consoleLineChars),
          )
        : vm.callFunction(vm.getProp(prelude, 'silentConsole'), vm.undefined);
      vm.setProp(vm.global, 'console', vm.unwrapResult(consoleObject));

      // `run` mode copies the arguments in before the script can replace anything or use memory.
      const args = request.mode === 'run' ? toGuest(request.argsJson) : undefined;

      const compiledSource = vm.evalCode(request.source, SOURCE_FILE, {
        ...GLOBAL_CODE,
        compileOnly: true,
      });
      if (compiledSource.error) return fail(thrown(compiledSource.error, 'syntax'));

      const evaluated = vm.evalCode(request.source, SOURCE_FILE, GLOBAL_CODE);
      if (evaluated.error) return fail(thrown(evaluated.error, 'thrown'));

      const found = vm.evalCode(findEntry(request.entry), 'entry.js', GLOBAL_CODE);
      if (found.error) return fail(thrown(found.error, 'thrown'));
      if (vm.typeof(found.value) !== 'function') {
        return fail({
          kind: 'error',
          code: 'missing_entry',
          message: `The script must define a function named ${request.entry}`,
          line: 1,
        });
      }
      if (args === undefined) return { ok: true, result: null };

      const returned = vm.callFunction(
        invoke,
        vm.undefined,
        found.value,
        args,
        vm.newNumber(limits.resultDepth),
        vm.newNumber(limits.resultNodes),
        vm.newNumber(limits.resultChars),
      );
      if (returned.error) return fail(thrown(returned.error, 'thrown'));
      const result = takeString(returned.value, resultCharsMax(limits));
      if (result !== null) return { ok: true, result };
      return fail({
        kind: 'malformed',
        code: 'malformed_result',
        message: 'The entry function returned more than it may',
      });
    };

    try {
      const outcome = run();
      // An interrupt cannot be caught by the script, but one raised inside a host call can be
      // lost on the way out; the count cannot.
      return ticks > limits.instructionTicks ? fail(instructionFailure()) : outcome;
    } catch (error) {
      return fail(hostFailure(error));
    }
  };

  const outcome = evaluate();
  const durationMs = Number(process.hrtime.bigint() - started) / 1e6;
  const memoryGrew = memory.buffer.byteLength > WASM_INITIAL_PAGES * WASM_PAGE_BYTES;
  return { outcome, durationMs, console, memoryGrew };
}

function instructionFailure(): SandboxFailure {
  return {
    kind: 'timeout',
    code: 'instructions',
    message: 'The script ran more instructions than it is allowed',
  };
}

// Recursion inside the engine's own parsers runs on the host thread's stack, and overflowing that
// surfaces as a host error rather than a script one.
function hostFailure(error: unknown): SandboxFailure {
  if (error instanceof RangeError) {
    return { kind: 'error', code: 'thrown', message: 'The script nested too deeply' };
  }
  return { kind: 'error', code: 'thrown', message: 'The interpreter stopped the script' };
}

function hostMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'unknown error';
}

function describedCharsMax(limits: SandboxLimits): number {
  return 16 + JSON_ESCAPE_CHARS * (2 * limits.errorMessageChars + STACK_CHARS);
}

function readDescription(json: string | null): [name: string, message: string, stack: string] {
  const parts: unknown = json === null ? null : JSON.parse(json);
  if (!Array.isArray(parts) || parts.length !== 3 || !parts.every((p) => typeof p === 'string')) {
    return ['', 'the thrown value could not be read', ''];
  }
  return parts as [string, string, string];
}

function positionIn(stack: string): Pick<SandboxFailure, 'line' | 'column'> {
  const at = /script\.js:(\d{1,7}):(\d{1,7})/.exec(stack);
  return at === null ? {} : { line: Number(at[1]), column: Number(at[2]) };
}
