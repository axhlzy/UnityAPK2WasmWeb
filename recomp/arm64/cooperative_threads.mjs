// Cooperative pthreads run on one JS agent, but each has its own Wasm instance,
// guest registers, native stack pointer, TLS and Asyncify continuation.
export function makeCooperativeThreads(memory) {
  const waiters = new Map();
  const addresses = new WeakSet();
  const privateWaiters = new WeakMap();
  function queue(cell) {
    const {buffer} = cell;
    if (buffer === memory.buffer) addresses.add(buffer);
    if (addresses.has(buffer)) return waiters;
    let map = privateWaiters.get(buffer);
    if (!map) privateWaiters.set(buffer, map = new Map());
    return map;
  }
  const keyOf = (cell, index) => cell.byteOffset + index * cell.BYTES_PER_ELEMENT;
  function wait(cell, index, expected, timeout = Infinity) {
    if (Atomics.load(cell, index) !== expected) return 'not-equal';
    if (timeout <= 0) return 'timed-out';
    const map = queue(cell), key = keyOf(cell, index);
    let pending = map.get(key);
    if (!pending) map.set(key, pending = new Set());
    return new Promise(resolve => {
      let timer;
      const finish = status => {
        clearTimeout(timer);
        pending.delete(finish);
        if (!pending.size) map.delete(key);
        resolve(status);
      };
      pending.add(finish);
      if (Number.isFinite(timeout)) timer = setTimeout(finish, timeout, 'timed-out');
    });
  }
  function notify(cell, index, count = Infinity) {
    const pending = queue(cell).get(keyOf(cell, index));
    let n = 0;
    if (pending) for (const finish of pending) {
      if (n >= count) break;
      finish('ok');
      ++n;
    }
    return n;
  }
  const stackBytes = 1024 * 1024;
  function continuation(onSuspend) {
    let e, reserve, release, current, parked, busy = false;
    const root = {};
    const nativeStackBytes = 256 * 1024;

    async function run(frame, invoke, args) {
      const ambient = () => e.__stack_pointer?.value;
      frame.sp ??= ambient();
      const enter = rewind => {
        const previous = current, previousSp = ambient();
        current = frame;
        if (previousSp !== undefined) e.__stack_pointer.value = frame.sp;
        try {
          const state = e.asyncify_get_state?.() ?? 0;
          if (rewind) {
            // Each activation owns its asyncify buffer; resuming with another
            // frame's buffer is what silently corrupts a nested activation.
            if (state !== 0) throw new Error(`asyncify rewind entered with state ${state}`);
            if (frame.asyncifyOffset !== frame.stack.offset)
              throw new Error('asyncify rewind does not match the suspended activation');
            e.asyncify_start_rewind(frame.stack.offset);
          } else if (state !== 0) {
            throw new Error(`asyncify activation started with state ${state}`);
          }
          const value = invoke(...args);
          if (e.asyncify_get_state?.() === 1) frame.asyncifyOffset = frame.stack?.offset;
          return value;
        } finally {
          frame.sp = ambient();
          if (previousSp !== undefined) e.__stack_pointer.value = previousSp;
          current = previous;
        }
      };
      let value = enter(false);
      while (e.asyncify_get_state() === 1) {
        e.asyncify_stop_unwind();
        const previous = parked;
        parked = frame;
        try {
          try { frame.result = await frame.waiting; }
          finally { while (frame.interrupt) await frame.interrupt; }
        } finally {
          parked = previous;
          frame.waiting = undefined;
          frame.context = 0;
        }
        value = enter(true);
      }
      if (e.asyncify_get_state() !== 0) throw new Error('Wasm did not rewind to its waiting import');
      return value;
    }
    return {
      wait, notify,
      canSuspend: () => current?.depth === 1,
      attach(exports, alloc, free) {
        e = exports;
        reserve = alloc;
        release = free;
        if (typeof e.asyncify_get_state !== 'function') throw new Error('Wasm is missing Asyncify instrumentation');
      },
      wrapImport(invoke) {
        return (...args) => {
          const frame = current;
          if (e?.asyncify_get_state() === 2) {
            e.asyncify_stop_rewind();
            return frame.result;
          }
          if (frame) frame.depth = (frame.depth ?? 0) + 1;
          try {
            const value = invoke(...args);
            if (!(value instanceof Promise)) return value;
            if (!frame || frame.depth !== 1) throw new Error('Wasm wait crossed a synchronous nested JNI boundary');
            onSuspend?.(() => new Error('Wasm wait stack').stack, value, args);
            frame.stack ??= reserve(stackBytes);
            const {offset} = frame.stack;
            const bounds = new DataView(e.memory.buffer, offset, 8);
            bounds.setUint32(0, offset + 8, true);
            bounds.setUint32(4, offset + stackBytes, true);
            frame.waiting = value;
            frame.context = args.length === 11 ? args[10] >>> 0 : 0;
            e.asyncify_start_unwind(offset);
            return 0n;
          } finally { if (frame) --frame.depth; }
        };
      },
      async call(invoke, ...args) {
        if (busy) throw new Error('reentrant Wasm guest thread while suspended');
        busy = true;
        root.sp = e.__stack_pointer?.value;
        try { return await run(root, invoke, args); }
        finally { busy = false; }
      },
      interrupt(invoke, cleanup) {
        const parent = parked;
        if (!parent?.context || parent.interrupt) return false;
        if (!e.__stack_pointer) throw new Error('Wasm signal delivery requires an exported native stack pointer');
        // Asyncify's state globals can be reused once the parent has unwound,
        // but the suspended C activation still owns its native stack memory.
        const native = reserve(nativeStackBytes);
        const frame = {sp: native.offset + nativeStackBytes};
        parent.interrupt = Promise.resolve().then(() => run(frame, invoke, [parent.context])).finally(() => {
          try { cleanup?.(); }
          finally {
            if (frame.stack) release(frame.stack.pointer);
            release(native.pointer);
            parent.interrupt = undefined;
          }
        });
        return parent.interrupt;
      },
      dispose() {
        if (root.stack) release(root.stack.pointer);
        root.stack = undefined;
      },
    };
  }
  return {wait, notify, continuation};
}
