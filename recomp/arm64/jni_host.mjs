import {sharedHeap, sharedHeapControlBytes} from './shared_heap.mjs';
import {makePthreadSync} from './pthread_sync.mjs';
import {spawnBrowserThread} from './thread_browser.mjs';
import {createEgl} from './egl_host.mjs';
import {createGlesState} from './gles_state.mjs';
import {createGlesDraw, glesDrawObjectName} from './gles_draw.mjs';
import {createGlesImages, glesImageObjectName} from './gles_images.mjs';
import {createAssetFds, pollInvalid} from './asset_fds.mjs';
import {createJniMethodTable} from './jni_methods.mjs';
import {formatInetAddress, parseInetAddress} from './inet_address.mjs';
import {createNativeLooper} from './native_looper.mjs';
import {oilConfigImports} from './oil_http.mjs';

const NR_FUTEX = 98n, NR_SCHED_SETAFFINITY = 122n, NR_GETTID = 178n;

// AArch64 guest addresses and JNI table slots are 64-bit even in wasm32.
const VERSION_1_6 = 0x00010006n;
const unityPlayerClass = 'com/unity3d/player/UnityPlayer';
const unityActivityPlayerClass = `${unityPlayerClass}ForActivityOrService`;
const isUnityPlayer = name => name === unityPlayerClass || name === unityActivityPlayerClass;
const TOKEN_BASE = 0x7fff000000000000n;

export async function loadJni(wasm, image, classNames, imports = {}, natives = {}, assets = new Map(), options = {}) {
  const clockOrigin = options.clockOrigin ?? performance.timeOrigin;
  const monotonicNs = () => BigInt(Math.floor(((performance.timeOrigin - clockOrigin) + performance.now()) * 1000)) * 1000n;
  const thread = options.thread;
  const instantiate = options.instantiate;
  const continuation = options.continuation;
  let hostEntryDepth = 0;
  const counted = fn => (...args) => {
    ++hostEntryDepth;
    try { return fn(...args); } finally { --hostEntryDepth; }
  };

  const notify = continuation?.notify ?? Atomics.notify;
  const invokeGuest = (fn, ...args) => continuation ? continuation.call(fn, ...args) : fn(...args);
  const after = (value, next) => value instanceof Promise ? value.then(next) : next(value);
  const module = instantiate ? undefined :
    wasm instanceof WebAssembly.Module ? wasm : await WebAssembly.compile(wasm);
  const memory = options.memory ?? (options.threaded ?
    new WebAssembly.Memory({initial: 2048, maximum: 65536, shared: true}) : undefined);
  if (memory && typeof document !== 'undefined') throw new Error('threaded AArch64 must run in a dedicated Worker');
  const controls = options.controls ?? (memory ? new Int32Array(new SharedArrayBuffer(sharedHeapControlBytes)) : undefined);
  if (controls && !thread) { controls[1] = 4096; controls[3] = 1; }
  // A pthread_key_t is process-wide; its associated value remains worker-local.
  const keyDefinitions = options.keyDefinitions ?? (memory ? new BigUint64Array(new SharedArrayBuffer(8192)) : null);
  const signals = options.signals ?? (memory ? {
    eglFences: new Int32Array(new SharedArrayBuffer(4096 * 4)),
    actions: new BigUint64Array(new SharedArrayBuffer(65 * 32)),
    pending: new BigInt64Array(new SharedArrayBuffer(1024 * 8)),
    nativeLoopers: new Int32Array(new SharedArrayBuffer((1 + 1024 * 2) * 4)),
  } : null);
  let guestContext = 0;
  if (memory && !thread) assets = new Map(Array.from(assets, ([name, payload]) => {
    if (payload instanceof SharedArrayBuffer) return [name, payload];
    const bytes = new Uint8Array(payload);
    const storage = new SharedArrayBuffer(bytes.byteLength);
    new Uint8Array(storage).set(bytes);
    return [name, storage];
  }));
  const threadId = thread?.id ?? 1;
  const pthreadId = thread?.record ?? 1n;
  const children = new Map();
  let shared;
  let calendarBuffer = 0n;
  let zoneFormatter;
  const localZoneName = date =>
    (zoneFormatter ??= new Intl.DateTimeFormat('en', {timeZoneName: 'short'}))
      .formatToParts(date).find(part => part.type === 'timeZoneName').value;
  const classes = new Map();
  const names = new Map();
  const javaHeap = options.javaHeap;
  const objects = javaHeap?.objects ?? new Map();
  const windows = new Map();
  const utfCopies = new Map();
  const localFrames = [];
  const globalRefs = javaHeap?.globalRefs ?? new Map();
  const staticFields = new Map();
  const methods = new Map();
  const decoder = new TextDecoder('utf-8', {fatal: true});
  const callbacks = new Map();
  const symbols = new Map(Object.entries(imports).filter(([key]) => !key.startsWith('@') && !key.startsWith('$'))
    .map(([key, name]) => [BigInt(`0x${key}`), name]));
  const functionTokens = new Map(Array.from(symbols, ([token, name]) => [name, token]));
  const libcHandle = 0x7ffd000000000001n;
  const linkedLibraries = new Map();
  const linkedHandles = new Map();
  const linkedRanges = Object.entries(imports.$modules ?? {}).map(([name, [start, end]]) =>
    ({name, start: BigInt(`0x${start}`), end: BigInt(`0x${end}`)}));
  const dlStrings = new Map();
  const eglHandle = libcHandle + 2n;
  const glesHandle = libcHandle + 3n;
  const androidHandle = libcHandle + 4n;
  const cStrings = new Map();
  const graphicsTokenBase = 0x7ffc000000000000n;
  for (const [key, address] of Object.entries(imports.$exports ?? {})) {
    const [library, name] = key.split('!');
    let linked = linkedLibraries.get(library);
    if (!linked) {
      linked = {handle: libcHandle + 256n + BigInt(linkedLibraries.size), symbols: new Map()};
      linkedLibraries.set(library, linked);
      linkedHandles.set(linked.handle, linked);
    }
    linked.symbols.set(name, BigInt(`0x${address}`));
  }
  const descriptors = new Map();
  const descriptorFlags = new Map();
  const directories = new Map();
  const writableDirs = new Set(['/cache', '/files']);
  const parentDir = name => name.slice(0, name.lastIndexOf('/')) || '/';
  const scratchFiles = new Map();
  const cleanScratchPath = name => !/(?:^|\/)\.{1,2}(?:\/|$)/.test(name);
  const environment = new Map();
  const encode = new TextEncoder();
  const proc = new Map([
    ['/proc/cpuinfo', encode.encode('processor\t: 0\nFeatures\t: fp asimd\nCPU architecture: 8\n\n')],
    ['/sys/devices/system/cpu/present', encode.encode('0\n')],
    ['/sys/devices/system/cpu/possible', encode.encode('0\n')],
    ['/sys/devices/system/cpu/online', encode.encode('0\n')],
  ]);
  const assetFds = memory ? createAssetFds([...assets.values(), ...proc.values()], options.assetFdStorage) : null;
  const descriptorEvents = (fd, mask) => assetFds?.events(fd, mask) ?? (descriptors.has(fd) ? mask & 5 : pollInvalid);
  const withDescriptor = (fd, use) => {
    const local = descriptors.get(fd);
    return local || !assetFds ? use(local) : assetFds.locked(() => use(assetFds.get(fd)));
  };
  let nextFd = 3n, dlMessage = '';
  const allocateLocalFd = () => assetFds?.localFd() ?? nextFd++;
  const ioResult = result => {
    if (result >= 0n) return result;
    setErrno(Number(-result));
    return -1n;
  };
  const ioInterrupted = () => { if (controls) checkThreadAbort(); return deliverSignals(); };
  const strSpan = (ptr, chars, accepted) => {
    const set = bytesAt(chars, startup.strlen(chars));
    for (let p = ptr;; ++p) {
      const c = view(p, 1).getUint8(0);
      if (!c || set.includes(c) !== accepted) return p - ptr;
    }
  };
  const threadName = new Uint8Array(16);
  const locales = new Set();
  const localeCategories = new Array(6).fill('C');
  let localeText = 0n;
  let threadLocale = -1n;
  const asciiDigit = c => c >= 48 && c <= 57;
  const asciiLower = c => c >= 97 && c <= 122;
  const asciiUpper = c => c >= 65 && c <= 90;
  const asciiSpace = c => c === 32 || c >= 9 && c <= 13;
  const strInteger = (start, endptr, rawBase, signed) => {
    let radix = Number(BigInt.asIntN(32, rawBase));
    if (radix !== 0 && (radix < 2 || radix > 36)) { setErrno(22); return 0n; }
    const byte = p => view(p, 1).getUint8(0);
    const digit = c => asciiDigit(c) ? c - 48 : asciiUpper(c) ? c - 55 : asciiLower(c) ? c - 87 : 36;
    let p = start, ch = byte(p);
    while (asciiSpace(ch)) ch = byte(++p);
    const negative = ch === 45;
    if (negative || ch === 43) ch = byte(++p);
    if ((radix === 0 || radix === 16) && ch === 48 && (byte(p + 1n) | 32) === 120 &&
        digit(byte(p + 2n)) < 16) {
      radix = 16;
      p += 2n;
    } else if (radix === 0) {
      radix = ch === 48 ? 8 : 10;
    }
    const digits = p, base = BigInt(radix);
    const limit = signed ? (1n << 63n) - BigInt(!negative) : (1n << 64n) - 1n;
    const cutoff = limit / base, last = Number(limit % base);
    let n = 0n, overflow = false;
    for (let d; (d = digit(byte(p))) < radix; ++p) {
      if (overflow || n > cutoff || (n === cutoff && d > last)) overflow = true;
      else n = n * base + BigInt(d);
    }
    if (endptr) put(endptr, p === digits ? start : p);
    if (overflow) { setErrno(34); return signed && negative ? -limit : limit; }
    return negative ? -n : n;
  };
  const asciiHex = c => asciiDigit(c) || (c | 32) >= 97 && (c | 32) <= 102;
  const classify = (test, code) => BigInt(test(Number(BigInt.asIntN(32, code))));
  const locks = new Map();
  const rwlocks = new Map();
  const rwLock = (ptr, write, tryOnly) => {
    if (!valid(ptr)) return 22n;
    view(ptr, 56);
    const state = rwlocks.get(ptr) ?? 0;
    if (state < 0 || (write && state > 0)) return tryOnly ? 16n : 35n;
    rwlocks.set(ptr, write ? -1 : state + 1);
    return 0n;
  };
  const destructors = [];
  const threadKeys = new Map();
  const keyDefinition = key => {
    if (!keyDefinitions) return threadKeys.has(key) ? threadKeys.get(key).destructor || 1n : 0n;
    return key < keyDefinitions.length ? Atomics.load(keyDefinitions, key) : 0n;
  };
  const specific = new Map();
  let nextKey = 0;
  const heap = 0x100000000n;
  const allocated = new Map();
  const available = [];
  let high = heap;
  const mappings = new Map();
  const mmapBase = 0x10000000000n, mmapLimit = mmapBase + (1n << 35n);
  let nextMapping = mmapBase;
  const unmapped = [];
  const recyclePages = (start, end) => {
    let i = 0;
    while (i < unmapped.length && unmapped[i][1] < start) ++i;
    while (i < unmapped.length && unmapped[i][0] <= end) {
      const [a, b] = unmapped.splice(i, 1)[0];
      if (a < start) start = a;
      if (b > end) end = b;
    }
    unmapped.splice(i, 0, [start, end]);
  };
  const reservePages = size => {
    const i = unmapped.findIndex(([a, b]) => b - a >= size);
    if (i !== -1) {
      const [a, b] = unmapped[i];
      if (a + size === b) unmapped.splice(i, 1);
      else unmapped[i][0] += size;
      return a;
    }
    if (controls) {
      const pages = Number(size >> 12n);
      let first;
      do {
        first = Atomics.load(controls, 5);
        if (first + pages > (1 << 23)) return 0n;
      } while (Atomics.compareExchange(controls, 5, first, first + pages) !== first);
      return mmapBase + BigInt(first) * 4096n;
    }
    if (nextMapping + size > mmapLimit) return 0n;
    const ptr = nextMapping;
    nextMapping += size;
    return ptr;
  };
  const pageTable = () => new Uint32Array(e.memory.buffer, e.mmap_page_table() >>> 0, 1 << 23);
  // 1 reserves an address with PROT_NONE, without consuming physical memory.
  const reservePageEntries = (base, size) => {
    const first = Number((base - mmapBase) >> 12n);
    pageTable().fill(1, first, first + Number(size >> 12n));
  };
  const markPages = (base, size, blocked) => {
    const first = Number((base - mmapBase) >> 12n);
    const last = first + Number(size >> 12n);
    let table = pageTable();
    if (blocked) {
      for (let p = first; p < last; ++p) if (table[p]) table[p] |= 1;
      return true;
    }
    for (let p = first; p < last;) {
      if (table[p] > 1) { table[p++] &= ~1; continue; }
      const start = p;
      while (p < last && table[p] <= 1) ++p;
      const run = BigInt(p - start) * 4096n;
      const i = shared ? available.findIndex(([ptr, size]) => ptr % 4096n === 0n && size >= run) : -1;
      let backing;
      if (shared && i !== -1) {
        const [ptr, size] = available[i];
        backing = ptr;
        if (size === run) available.splice(i, 1);
        else available[i] = [ptr + run, size - run];
      } else {
        backing = shared ? shared.reservePages(run) : reserve(run, 4096n);
      }
      if (!backing) return false;
      if (!shared) allocated.delete(backing);
      const physical = (e.heap_origin() >>> 0) + Number(backing - heap);
      table = pageTable();
      new Uint8Array(e.memory.buffer, physical, Number(run)).fill(0);
      for (let i = start; i < p; ++i) table[i] = physical + (i - start) * 4096;
    }
    return true;
  };
  const unbackPages = (base, size) => {
    const first = Number((base - mmapBase) >> 12n);
    const last = first + Number(size >> 12n);
    const table = pageTable();
    const origin = e.heap_origin() >>> 0;
    for (let p = first; p < last;) {
      const physical = (table[p] & ~1) >>> 0;
      if (!physical) { table[p++] = 0; continue; }
      const start = p;
      while (p < last && ((table[p] & ~1) >>> 0) === physical + (p - start) * 4096)
        table[p++] = 0;
      available.push([heap + BigInt(physical - origin), BigInt(p - start) * 4096n]);
    }
  };
  const mappingContains = (base, size) => {
    if (shared) {
      if (base < mmapBase || size < 0n || base + size > mmapLimit) return false;
      const table = pageTable();
      const first = Number((base - mmapBase) >> 12n);
      const last = Number((base + size - mmapBase + 4095n) >> 12n);
      for (let p = first; p < last; ++p) if (!Atomics.load(table, p)) return false;
      return true;
    }
    for (const [start, end] of mappings)
      if (base >= start && base + size <= end) return true;
    return false;
  };
  const reserve = (size, alignment = 16n) => {
    if (shared) return shared.reserve(size, alignment);
    if (size < 0n || size > 0xffffffffn) return 0n;
    size = (size || 1n) + 15n & -16n;
    for (let i = 0; i < available.length; ++i) {
      const [base, bytes] = available[i];
      if (base % alignment || bytes < size) continue;
      if (bytes === size) available.splice(i, 1);
      else available[i] = [base + size, bytes - size];
      allocated.set(base, size);
      return base;
    }
    const ptr = (high + alignment - 1n) & -alignment;
    const end = ptr + size;
    const needed = BigInt(e.heap_origin() >>> 0) + end - heap;
    if (needed > 0xffffffffn) return 0n;
    const additional = Number(needed) - e.memory.buffer.byteLength;
    if (additional > 0) {
      try { e.memory.grow(Math.ceil(additional / 65536)); }
      catch (err) { if (err instanceof RangeError) return 0n; throw err; }
    }
    allocated.set(ptr, size);
    high = end;
    return ptr;
  };
  const release = ptr => {
    if (shared) return shared.free(ptr);
    if (!ptr) return 0n;
    const size = allocated.get(ptr);
    if (size === undefined) throw new Error(`invalid guest free at 0x${ptr.toString(16)}`);
    allocated.delete(ptr);
    available.push([ptr, size]);
    return 0n;
  };
  const valid = ptr => ptr !== 0n && ptr % 4n === 0n;
  const mutexLock = (ptr, tryOnly) => {
    if (!valid(ptr)) return 22n;
    const kind = view(ptr, 2).getUint16(0, true) >>> 14;
    if (kind > 2) return 22n;
    const depth = locks.get(ptr) ?? 0;
    if (depth && kind !== 1) return tryOnly ? 16n : 35n;
    locks.set(ptr, depth + 1);
    return 0n;
  };
  let signalMask = options.signalMask ?? 0n;
  const signalActions = new Map();
  let signalEpoch = 0;
  const takeSignal = () => {
    if (!signals) return null;
    const ready = BigInt.asUintN(64, Atomics.load(signals.pending, threadId)) & ~signalMask;
    if (!ready) return null;
    const bit = ready & -ready;
    Atomics.and(signals.pending, threadId, ~bit);
    const sig = BigInt(bit.toString(2).length), slot = Number(sig) * 4;
    const handler = Atomics.load(signals.actions, slot + 1);
    const mask = signalMask;
    let flags = 0n;
    if (handler > 1n) {
      flags = Atomics.load(signals.actions, slot);
      signalMask |= Atomics.load(signals.actions, slot + 2);
      if (!(flags & 0x40000000n)) signalMask |= bit;
      if (flags & 0x80000000n) Atomics.store(signals.actions, slot + 1, 0n);
    }
    return {handler, sig, mask, siginfo: Number(flags & 4n)};
  };
  let signalSafePoint = 0;
  const deliverSignals = () => {
    // Handlers may block, and a single asyncify stack cannot nest, so signals are
    // only taken at the frame-entry safe point (see pumpSignals).
    if (!signalSafePoint) return false;
    const delivery = guestContext ? takeSignal() : null;
    if (!delivery) return false;
    const {handler, sig, mask, siginfo} = delivery;
    try { if (handler > 1n) e.invoke_signal(guestContext, handler, sig, mask, siginfo); }
    finally { signalMask = mask; ++signalEpoch; }
    return true;
  };
  const pumpSignals = () => {
    if (!signals || !continuation) return false;
    ++signalSafePoint;
    const done = () => { --signalSafePoint; };
    let pending;
    try { pending = continuation.call(() => deliverSignals()); }
    catch (error) { done(); throw error; }
    if (pending instanceof Promise) return pending.finally(done);
    done();
    return pending;
  };
  const deliverParkedSignals = () => {
    if (!continuation || !signals || !(BigInt.asUintN(64, Atomics.load(signals.pending, threadId)) & ~signalMask)) return;
    let delivery;
    const pending = continuation.interrupt(context => {
      delivery ??= takeSignal();
      if (delivery?.handler > 1n) {
        const {handler, sig, mask, siginfo} = delivery;
        e.invoke_signal(context, handler, sig, mask, siginfo);
      }
    }, () => {
      if (!delivery) return;
      signalMask = delivery.mask;
      ++signalEpoch;
      notify(signals.pending, threadId);
    });
    return pending;
  };
  const changeSet = (ptr, sig, add) => {
    if (sig < 1n || sig > 64n) return -1n;
    const bit = 1n << (sig - 1n);
    const mask = get(ptr);
    put(ptr, add ? mask | bit : mask & ~bit);
    return 0n;
  };
  const streamMagic = 0x41574644;
  const streamState = ptr => view(ptr + 152n, 16);
  const files = {
    get(ptr) {
      if (!ptr) return undefined;
      const state = streamState(ptr);
      if (state.getUint32(0, true) !== streamMagic) return undefined;
      const flag = bit => Boolean(state.getUint32(8, true) & bit);
      const setFlag = (bit, value) => state.setUint32(8, value ?
        state.getUint32(8, true) | bit : state.getUint32(8, true) & ~bit, true);
      return {fd: BigInt(state.getInt32(4, true)),
        get eof() { return flag(1); }, set eof(value) { setFlag(1, value); },
        get error() { return flag(2); }, set error(value) { setFlag(2, value); },
        get pushed() { return state.getInt32(12, true); },
        set pushed(value) { state.setInt32(12, value, true); }};
    },
    has(ptr) { return Boolean(this.get(ptr)); },
    delete(ptr) { streamState(ptr).setUint32(0, 0, true); },
  };
  const streamFor = fd => {
    if (fd > 32767n || !withDescriptor(fd, Boolean)) return 0n;
    const ptr = reserve(168n);
    if (!ptr) return 0n;
    bytesAt(ptr, 168n).fill(0);
    view(ptr + 18n, 2).setInt16(0, Number(fd), true);
    const state = streamState(ptr);
    state.setUint32(0, streamMagic, true);
    state.setInt32(4, Number(fd), true);
    state.setInt32(12, -1, true);
    return ptr;
  };
  const seekStream = (ptr, offset, whence) => {
    const f = files.get(ptr);
    if (!f) return -1n;
    return withDescriptor(f.fd, data => {
      if (!data || whence < 0n || whence > 2n) return -1n;
      if (data.pipe) return ioResult(-29n);
      const from = whence === 0n ? 0n : whence === 1n ? BigInt(data.offset - Number(f.pushed >= 0)) : BigInt(data.bytes.length);
      const target = from + offset;
      if (target < 0n || target > BigInt(Number.MAX_SAFE_INTEGER)) return -1n;
      data.offset = Number(target);
      f.eof = false;
      f.pushed = -1;
      return 0n;
    });
  };
  const tellStream = ptr => {
    const f = files.get(ptr);
    return f ? withDescriptor(f.fd, data => !data ? ioResult(-9n) : data.pipe ? ioResult(-29n)
      : BigInt(data.offset - Number(f.pushed >= 0))) : -1n;
  };
  const vaReader = ptr => {
    const ap = view(ptr, 32);
    let gp = ap.getInt32(24, true), fp = ap.getInt32(28, true), sp = get(ptr);
    const top = get(ptr + 8n), fpTop = get(ptr + 16n);
    return floating => {
      if (floating && fp < 0) {
        const at = fpTop + BigInt(fp);
        fp += 16;
        return view(at, 8).getFloat64(0, true);
      }
      if (!floating && gp < 0) {
        const at = top + BigInt(gp);
        gp += 8;
        return get(at);
      }
      const at = sp;
      sp += 8n;
      return floating ? view(at, 8).getFloat64(0, true) : get(at);
    };
  };
  const formatInteger = (format, read) => {
    let cursor = 0, text = '';
    for (;;) {
      const pos = format.indexOf('%', cursor);
      if (pos < 0) return text + format.slice(cursor);
      text += format.slice(cursor, pos);
      const match = /^%([-+ #0]*)(\d*|\*)(?:\.(\d*|\*))?(hh|ll|[hljzt])?([diuxXocspfeE%])/.exec(format.slice(pos));
      if (!match) throw new Error(`unsupported printf conversion: ${format.slice(pos, pos + 20)}`);
      const [, flags, field, digits, length, op] = match;
      cursor = pos + match[0].length;
      if (op === '%') { text += '%'; continue; }
      const integer = field => field === '*' ? Number(BigInt.asIntN(32, read())) : Number(field);
      const width = integer(field), precision = digits === undefined ? -1 : integer(digits);
      if (Math.abs(width) > 65536 || precision > 65536) throw new Error('printf field too large');
      const floating = 'feE'.includes(op);
      const raw = read(floating);
      let value, prefix = '';
      if (floating) {
        const places = precision < 0 ? 6 : precision;
        if (places > 100) throw new Error(`unsupported printf float precision ${places}`);
        const negative = raw < 0 || Object.is(raw, -0), number = Math.abs(raw);
        prefix = negative ? '-' : flags.includes('+') ? '+' : flags.includes(' ') ? ' ' : '';
        if (!Number.isFinite(number)) value = Number.isNaN(number) ? 'nan' : 'inf';
        else {
          value = op === 'f' ? number.toFixed(places) : number.toExponential(places);
          value = value.replace(/e([+-])(\d)$/, 'e$10$2');
          if (flags.includes('#') && !places) value = value.replace(/^([^e]+)(.*)$/, '$1.$2');
        }
        if (op === 'E') value = value.toUpperCase();
      }
      else if (op === 's') value = raw ? cstring(raw, precision) : '(null)';
      else if (op === 'c') value = String.fromCharCode(Number(raw & 255n));
      else if (op === 'p') { prefix = '0x'; value = BigInt.asUintN(64, raw).toString(16); }
      else {
        const bits = length === 'hh' ? 8 : length === 'h' ? 16 : length ? 64 : 32;
        const signed = op === 'd' || op === 'i';
        let n = signed ? BigInt.asIntN(bits, raw) : BigInt.asUintN(bits, raw);
        if (signed) {
          prefix = n < 0 ? '-' : flags.includes('+') ? '+' : flags.includes(' ') ? ' ' : '';
          if (n < 0) n = -n;
        }
        const radix = op === 'o' ? 8 : op === 'x' || op === 'X' ? 16 : 10;
        value = n || precision !== 0 ? n.toString(radix) : '';
        if (precision >= 0) value = value.padStart(precision, '0');
        if (flags.includes('#') && radix === 16 && n) prefix = op === 'X' ? '0X' : '0x';
        if (flags.includes('#') && radix === 8 && !value.startsWith('0')) value = '0' + value;
        if (op === 'X') value = value.toUpperCase();
      }
      const pad = Math.max(0, Math.abs(width) - prefix.length - value.length);
      if (width < 0 || flags.includes('-')) text += prefix + value + ' '.repeat(pad);
      else if (flags.includes('0') && (floating || precision < 0) && !'cs'.includes(op)) text += prefix + '0'.repeat(pad) + value;
      else text += ' '.repeat(pad) + prefix + value;
    }
  };
  const writeFormat = (dst, capacity, text) => {
    const encoded = encode.encode(text);
    if (capacity) {
      const count = Math.min(encoded.byteLength, Number(capacity - 1n));
      const bytes = bytesAt(dst, BigInt(count + 1));
      bytes.set(encoded.subarray(0, count));
      bytes[count] = 0;
    }
    return BigInt(encoded.byteLength);
  };
  const stackedArgs = args => {
    const sp = args.pop();
    let i = 0, fp = 0, overflow = 0;
    return floating => {
      if (floating && fp < 8)
        return new DataView(e.memory.buffer, guestContext + 256 + fp++ * 16, 8).getFloat64(0, true);
      if (!floating && i < args.length) return args[i++];
      const at = sp + BigInt(overflow++ * 8);
      return floating ? view(at, 8).getFloat64(0, true) : get(at);
    };
  };
  const androidLog = (priority, tag, text) => {
    const level = priority >= 6n ? 'error' : priority === 5n ? 'warn' : 'log';
    const message = `[${tag ? cstring(tag) : 'Android'}] ${text}`;
    if ((priority >= 5n || options.verboseNativeLog) && options.onNativeLog) options.onNativeLog(level, message);
    else console[level](message);
    return BigInt(encode.encode(text).byteLength);
  };
  let passwd = 0n;
  const guestPasswd = () => {
    if (passwd) return passwd;
    const ptr = reserve(80n);
    if (!ptr) return 0n;
    bytesAt(ptr, 80n).fill(0);
    bytesAt(ptr + 48n, 6n).set(encode.encode('u0_a0\0'));
    bytesAt(ptr + 56n, 12n).set(encode.encode('/data/files\0'));
    put(ptr, ptr + 48n);
    view(ptr + 16n, 4).setUint32(0, 10000, true);
    view(ptr + 20n, 4).setUint32(0, 10000, true);
    put(ptr + 32n, ptr + 56n);
    put(ptr + 40n, ptr + 68n);
    passwd = ptr;
    return ptr;
  };
  const checkThreadAbort = () => {
    if (controls && Atomics.load(controls, 4)) throw new Error('AArch64 guest thread failed; see worker console');
  };
  let futexLogBudget = options.diagnostics ? 120 : 0;
  const futex = (ptr, op, value, timeout) => {
    if (!valid(ptr)) { setErrno(22); return -1n; }
    const operation = op & ~128n; // FUTEX_PRIVATE_FLAG
    if (!memory || (operation !== 0n && operation !== 1n)) { setErrno(38); return -1n; }
    const cell = word(ptr), expected = Number(BigInt.asIntN(32, value));
    if (operation === 1n) {
      if (expected < 0) { setErrno(22); return -1n; }
      const woken = notify(cell, 0, expected);
      if (woken && futexLogBudget > 0) {
        --futexLogBudget;
        options.onNativeLog?.('info', `[futex-wake] t${threadId} ${ptr.toString(16)} n=${woken}`);
      }
      return BigInt(woken);
    }
    let deadline = Infinity;
    if (timeout) {
      const ts = view(timeout, 16);
      const sec = ts.getBigInt64(0, true), ns = ts.getBigInt64(8, true);
      if (sec < 0n || ns < 0n || ns >= 1000000000n) { setErrno(22); return -1n; }
      deadline = performance.now() + Number(sec) * 1000 + Number(ns) / 1e6;
    }
    const waitStart = threadId === 1 && futexLogBudget > 0 ? performance.now() : Infinity;
    const diagnosticAt = options.diagnostics ? performance.now() + 1000 : Infinity;
    let reported = false;
    function step() {
      for (;;) {
      checkThreadAbort();
      if (!reported && performance.now() >= diagnosticAt) {
        const lr = new DataView(e.memory.buffer).getBigUint64(guestContext + 240, true);
        const label = new TextDecoder().decode(threadName).split('\0')[0];
        options.onNativeLog?.('warn', `[futex] thread ${threadId} ${label}: ${ptr.toString(16)}=${expected}, LR=${lr.toString(16)}, left=${deadline - performance.now()}`);
        if (threadId === 1) {
          const cpu = new DataView(e.memory.buffer, guestContext);
          options.onNativeLog?.('warn', `${new Error('Unity main-thread wait').stack}\n` +
            `completion=${cpu.getBigUint64(19 * 8, true).toString(16)}, head=${get(ptr - 8n).toString(16)}, value=${Atomics.load(cell, 0)}`);
        }
        reported = true;
      }
      if (deliverSignals()) { setErrno(4); return -1n; }
      const remaining = Math.max(deadline - performance.now(), 0);
      const status = (continuation?.wait ?? Atomics.wait)(cell, 0, expected, Math.min(remaining, 250));
      if (status instanceof Promise) return status.then(value => finish(value) ?? step());
      const result = finish(status);
      if (result !== undefined) return result;
      }
    }
    function finish(status) {
      if (status !== 'timed-out' || performance.now() >= deadline) {
        if (waitStart !== Infinity && futexLogBudget > 0) {
          const elapsed = performance.now() - waitStart;
          if (elapsed >= 12) {
            --futexLogBudget;
            const frames = String(new Error().stack).match(/F_[0-9a-f]+/g)?.slice(0, 5).join(',') ?? '';
            options.onNativeLog?.('info', `[futex-return] t1 ${ptr.toString(16)} ${status} ${elapsed.toFixed(1)}ms ${frames}`);
          }
        }
        if (status === 'ok') return 0n;
        setErrno(status === 'not-equal' ? 11 : 110);
        return -1n;
      }
    }
    return step();
  };
  let signalStack;
  const priority = (which, who, nice = 0n) => {
    let error = 0;
    if (which !== 0n) error = 22;
    else if (who !== 0n && who !== 1n && who !== BigInt(threadId) &&
             !Array.from(children.values()).some(child => BigInt(child.id) === who)) error = 3;
    else if (BigInt.asIntN(32, nice) !== 0n) error = 1; // Browser Worker's nice level cannot be changed.
    if (!error) return 0n;
    setErrno(error);
    return -1n;
  };
  // The virtual APK filesystem starts at `/`; no Android process cwd is inherited.
  const workingDirectory = Uint8Array.of(47, 0);
  const virtualFile = name => scratchFiles.get(name)?.contents ?? proc.get(name) ?? assets.get(name) ??
    (name.startsWith('/assets/') ? assets.get(name.slice(8)) : undefined);
  const fileStat = (file, out, missing, mode = 0o100444) => {
    if (file === undefined) { setErrno(missing); return -1n; }
    const size = BigInt(file.byteLength);
    bytesAt(out, 128n).fill(0);
    const stat = view(out, 128);
    stat.setBigUint64(8, 1n, true);
    stat.setUint32(16, mode, true);
    stat.setUint32(20, 1, true);
    stat.setBigUint64(48, size, true);
    stat.setUint32(56, 4096, true);
    stat.setBigUint64(64, (size + 511n) / 512n, true);
    return 0n;
  };
  const startup = {
    uname(out) {
      // Bionic's utsname is six NUL-terminated, 65-byte fields.
      const fields = ['Linux', 'web-runtime', '4.14.0', '#1', 'aarch64', ''];
      const buffer = bytesAt(out, 390n);
      buffer.fill(0);
      for (let i = 0; i < fields.length; ++i) buffer.set(encode.encode(fields[i]), i * 65);
      return 0n;
    },
    abort() {
      const lr = new DataView(e.memory.buffer).getBigUint64(guestContext + 240, true);
      throw new Error(`Android guest called abort() (SIGABRT, LR=0x${lr.toString(16)})`);
    },
    sincosf(sin, cos) {
      const x = f32(0);
      view(sin, 4).setFloat32(0, Math.sin(x), true);
      view(cos, 4).setFloat32(0, Math.cos(x), true);
      return 0n;
    },
    atoi(ptr) {
      const prefix = /^[\t\n\v\f\r ]*([+-]?[0-9]+)/.exec(cstring(ptr));
      return prefix ? BigInt.asIntN(32, BigInt(prefix[1])) : 0n;
    },
    __system_property_get(key, out) {
      const name = cstring(key);
      const value = name === 'ro.product.cpu.abilist' || name === 'ro.product.cpu.abi' ? 'arm64-v8a'
        : name === 'ro.build.version.sdk' ? '22' : '';
      return writeFormat(out, 92n, value);
    },
    sigaltstack(next, prior) {
      const flags = next ? view(next + 8n, 4).getInt32(0, true) : 2;
      if (next && flags !== 0 && flags !== 2) { setErrno(22); return -1n; }
      const address = next && !flags ? get(next) : 0n;
      const length = next && !flags ? get(next + 16n) : 0n;
      if (next && !flags && length < 2048n) { setErrno(12); return -1n; }
      if (prior) {
        put(prior, signalStack?.address ?? 0n);
        put(prior + 8n, signalStack ? 0n : 2n);
        put(prior + 16n, signalStack?.length ?? 0n);
      }
      if (next) signalStack = flags ? undefined : {address, length};
      return 0n;
    },
    getuid: () => 10000n,
    geteuid: () => 10000n,
    getgid: () => 10000n,
    getegid: () => 10000n,
    getpid: () => 1n,
    inet_pton(rawFamily, src, dst) {
      const family = Number(BigInt.asIntN(32, rawFamily));
      if (family !== 2 && family !== 10) return ioResult(-97n);
      let text = '';
      for (let i = 0n; i < (family === 2 ? 16n : 46n); ++i) {
        const byte = view(src + i, 1).getUint8(0);
        if (byte > 127) break;
        if (!byte) {
          const result = parseInetAddress(family, text);
          if (!result) break;
          bytesAt(dst, BigInt(result.length)).set(result);
          return 1n;
        }
        text += String.fromCharCode(byte);
      }
      return 0n;
    },
    inet_ntop(rawFamily, src, dst, rawSize) {
      const family = Number(BigInt.asIntN(32, rawFamily));
      if (family !== 2 && family !== 10) { setErrno(97); return 0n; }
      const text = formatInetAddress(family, bytesAt(src, family === 2 ? 4n : 16n));
      const size = text.length + 1;
      if (BigInt(size) > BigInt.asUintN(32, rawSize)) { setErrno(28); return 0n; }
      const out = bytesAt(dst, BigInt(size));
      for (let i = 0; i < text.length; ++i) out[i] = text.charCodeAt(i);
      out[text.length] = 0;
      return dst;
    },
    // Chromium Workers cannot open POSIX sockets. Let the Android caller handle
    // the unavailable address family rather than terminating the guest thread.
    socket: () => ioResult(-97n),
    socketpair: () => ioResult(-97n),
    getaddrinfo(_node, _service, _hints, out) {
      if (out) put(out, 0n);
      setErrno(38); // The browser does not expose a native DNS resolver.
      return 11n; // Bionic EAI_SYSTEM.
    },
    gethostname(out, capacity) {
      // Report the guest sandbox's name, never the user's actual machine name.
      const name = 'andwasm';
      if (capacity <= 0n) { setErrno(36); return -1n; }
      const count = Math.min(name.length + 1, Number(capacity));
      const bytes = bytesAt(out, BigInt(count));
      for (let i = 0; i < count; ++i) bytes[i] = i < name.length ? name.charCodeAt(i) : 0;
      if (count <= name.length) { setErrno(36); return -1n; }
      return 0n;
    },
    getpwuid(id) { return id === 10000n ? guestPasswd() : 0n; },
    getpwnam(name) { return cstring(name) === 'u0_a0' ? guestPasswd() : 0n; },
    getenv(namePtr) {
      const name = cstring(namePtr);
      return environment.get(name) ?? (Object.hasOwn(options.environment ?? {}, name) ?
        internCString(options.environment[name]) : 0n);
    },
    setenv(namePtr, valuePtr, overwrite) {
      const name = cstring(namePtr);
      const fail = errno => {
        setErrno(errno);
        return -1n;
      };
      if (!name || name.includes('=')) return fail(22);
      const old = environment.get(name);
      if (old && !overwrite) return 0n;
      const n = startup.strlen(valuePtr) + 1n;
      const ptr = reserve(n);
      if (!ptr) return fail(12);
      bytesAt(ptr, n).set(bytesAt(valuePtr, n));
      environment.set(name, ptr);
      if (old) release(old);
      return 0n;
    },
    unsetenv(namePtr) {
      const name = cstring(namePtr);
      if (!name || name.includes('=')) {
        setErrno(22);
        return -1n;
      }
      const old = environment.get(name);
      if (old) { environment.delete(name); release(old); }
      return 0n;
    },
    __android_log_write(priority, tag, text) {
      return androidLog(priority, tag, cstring(text));
    },
    __android_log_vprint(priority, tag, fmt, va) {
      return androidLog(priority, tag, formatInteger(cstring(fmt), vaReader(va)));
    },
    __android_log_print(priority, tag, fmt, ...args) {
      return androidLog(priority, tag, formatInteger(cstring(fmt), stackedArgs(args)));
    },
    prctl(op, arg) {
      if (op === 15n) {
        let i = 0;
        for (; i < 15; ++i) {
          const ch = view(arg + BigInt(i), 1).getUint8(0);
          if (!ch) break;
          threadName[i] = ch;
        }
        threadName.fill(0, i);
        return 0n;
      }
      if (op === 16n) { bytesAt(arg, 16n).set(threadName); return 0n; }
      throw new Error(`unimplemented Android prctl option ${op}`);
    },
    vsnprintf(dst, size, fmt, va) { return writeFormat(dst, size, formatInteger(cstring(fmt), vaReader(va))); },
    snprintf(dst, size, fmt, ...args) { return writeFormat(dst, size, formatInteger(cstring(fmt), stackedArgs(args))); },
    sscanf(src, fmt, ...args) {
      const format = cstring(fmt), next = stackedArgs(args);
      let pos = 0n, assigned = 0n, converted = false;
      const byte = () => view(src + pos, 1).getUint8(0);
      const mismatch = () => !byte() && !converted && !assigned ? -1n : assigned;
      for (let i = 0; i < format.length;) {
        const c = format[i++];
        if (asciiSpace(c.charCodeAt(0))) {
          while (asciiSpace(byte())) ++pos;
          continue;
        }
        if (c !== '%' || format[i] === '%') {
          if (c === '%') ++i;
          if (c.charCodeAt(0) !== byte()) return mismatch();
          ++pos;
          continue;
        }
        const field = /^(\*)?(\d+)?(ll|l)?([diucn[])/.exec(format.slice(i));
        if (!field) throw new Error(`unsupported sscanf format ${format}`);
        i += field[0].length;
        const [, suppress, width, length, op] = field;
        const max = width === undefined ? (op === 'c' ? 1 : Infinity) : Number(width);
        if (op === 'n') {
          if (!suppress) {
            const dst = next();
            if (length) put(dst, pos);
            else view(dst, 4).setInt32(0, Number(pos), true);
          }
          continue;
        }
        let set;
        if (op === '[') {
          const start = i + Number(format[i] === '^');
          const end = format.indexOf(']', start + Number(format[start] === ']'));
          if (end < 0) throw new Error(`invalid sscanf scanset ${format}`);
          set = format.slice(start, end);
          const negate = start !== i;
          i = end + 1;
          const members = new Uint8Array(256);
          for (let j = 0; j < set.length; ++j) {
            const lo = set.charCodeAt(j);
            if (j + 2 < set.length && set[j + 1] === '-' && set.charCodeAt(j + 2) >= lo) {
              members.fill(1, lo, set.charCodeAt(j + 2) + 1);
              j += 2;
            } else members[lo] = 1;
          }
          set = b => Boolean(members[b]) !== negate;
        }
        if (op === 'c' || op === '[') {
          const start = pos;
          while (Number(pos - start) < max && byte() && (!set || set(byte()))) ++pos;
          if (start === pos) return mismatch();
          if (!suppress) {
            const dst = next(), size = pos - start;
            startup.memmove(dst, src + start, size);
            if (set) view(dst + size, 1).setUint8(0, 0);
            ++assigned;
          }
        } else {
          while (asciiSpace(byte())) ++pos;
          if (!byte()) return mismatch();
          const auto = op === 'i';
          const text = cstring(src + pos).slice(0, max);
          const digits = (auto ? /^[+-]?(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9]\d*)/ : /^[+-]?\d+/).exec(text)?.[0];
          if (!digits) return assigned;
          if (!suppress) {
            const body = digits.replace(/^[+-]/, '');
            const number = BigInt(auto && /^0[0-7]+$/.test(body) ? `0o${body}` : body) * (digits[0] === '-' ? -1n : 1n);
            const dst = next();
            if (length) put(dst, BigInt.asUintN(64, number));
            else view(dst, 4).setUint32(0, Number(BigInt.asUintN(32, number)), true);
            ++assigned;
          }
          pos += BigInt(digits.length);
        }
        converted = true;
      }
      return assigned;
    },
    sprintf(dst, fmt, ...args) {
      const text = formatInteger(cstring(fmt), stackedArgs(args));
      return writeFormat(dst, 0xffffffffn, text);
    },
    setvbuf(ptr, _buf, mode) {
      // Virtual read-only streams already read directly from their file bytes.
      if (files.has(ptr) && mode === 2n) return 0n; // _IONBF
      setErrno(22);
      return -1n;
    },
    fopen(path, mode) {
      const m = cstring(mode).replace('b', '');
      const flags = {r: 0n, 'r+': 2n, w: 0x241n, 'w+': 0x242n, a: 0x441n, 'a+': 0x442n}[m];
      if (typeof flags !== 'bigint') { setErrno(22); return 0n; }
      const fd = startup.open(path, flags);
      if (fd < 0n) return 0n;
      const ptr = streamFor(fd);
      if (!ptr) startup.close(fd);
      return ptr;
    },
    fdopen(fd, mode) {
      if (!['r', 'rb'].includes(cstring(mode))) return 0n;
      return streamFor(fd);
    },
    fclose(ptr) {
      const stream = files.get(ptr);
      if (!stream) return -1n;
      files.delete(ptr);
      release(ptr);
      return startup.close(stream.fd);
    },
    fread(dst, size, count, ptr) {
      const stream = files.get(ptr);
      if (!stream || !size || !count) return 0n;
      let copied = 0n;
      if (stream.pushed >= 0) {
        view(dst, 1).setUint8(0, stream.pushed);
        stream.pushed = -1;
        copied = 1n;
      }
      const wanted = size * count;
      const actual = startup.read(stream.fd, dst + copied, wanted - copied);
      if (actual < 0n) stream.error = true;
      else {
        copied += actual;
        if (copied < wanted) stream.eof = true;
      }
      return copied / size;
    },
    fwrite(src, size, count, ptr) {
      const stream = files.get(ptr);
      if (!stream || !size || !count) return 0n;
      const n = startup.write(stream.fd, src, size * count);
      if (n < 0n) { stream.error = true; return 0n; }
      return n / size;
    },
    fgetc(ptr) {
      const stream = files.get(ptr);
      if (!stream) return -1n;
      if (assetFds?.isPipe(stream.fd)) {
        if (stream.pushed >= 0) {
          const c = stream.pushed;
          stream.pushed = -1;
          return BigInt(c);
        }
        const byte = new Uint8Array(1);
        const n = assetFds.transfer(stream.fd, 1, () => byte, false, ioInterrupted);
        if (n === 1n) return BigInt(byte[0]);
        if (n === 0n) stream.eof = true;
        else { stream.error = true; ioResult(n ?? -9n); }
        return -1n;
      }
      return withDescriptor(stream.fd, f => {
        if (!f) return -1n;
        if (stream.pushed >= 0) {
          const c = stream.pushed;
          stream.pushed = -1;
          return BigInt(c);
        }
        if (f.offset < f.bytes.length) return BigInt(f.bytes[f.offset++]);
        stream.eof = true;
        return -1n;
      });
    },
    getc(ptr) { return startup.fgetc(ptr); },
    ungetc(c, ptr) {
      const stream = files.get(ptr);
      if (!stream || c === -1n || stream.pushed >= 0) return -1n;
      stream.pushed = Number(c & 255n);
      stream.eof = false;
      return BigInt(stream.pushed);
    },
    fseek: seekStream,
    fseeko: seekStream,
    ftell: tellStream,
    ftello: tellStream,
    feof: ptr => BigInt(files.get(ptr)?.eof ?? false),
    ferror: ptr => BigInt(files.get(ptr)?.error ?? false),
    clearerr(ptr) {
      const f = files.get(ptr);
      if (f) f.eof = f.error = false;
      return 0n;
    },
    fileno: ptr => files.get(ptr)?.fd ?? -1n,
    __errno: () => errno,
    setlocale(category, namePtr) {
      const cat = Number(BigInt.asIntN(32, category));
      if (cat < 0 || cat > localeCategories.length) { setErrno(22); return 0n; }
      if (namePtr) {
        let name = cstring(namePtr);
        if (name === '') name = 'C.UTF-8';
        if (name === 'POSIX') name = 'C';
        if (name === 'C.utf8') name = 'C.UTF-8';
        if (name !== 'C' && name !== 'C.UTF-8') { setErrno(2); return 0n; }
        if (cat === localeCategories.length) localeCategories.fill(name);
        else localeCategories[cat] = name;
      }
      const names = ['LC_CTYPE', 'LC_NUMERIC', 'LC_TIME', 'LC_COLLATE', 'LC_MONETARY', 'LC_MESSAGES'];
      const current = localeCategories[cat] ?? (localeCategories.every(n => n === localeCategories[0]) ?
        localeCategories[0] : names.map((key, i) => `${key}=${localeCategories[i]}`).join(';'));
      localeText ||= reserve(128n);
      if (!localeText) { setErrno(12); return 0n; }
      writeFormat(localeText, 128n, current);
      return localeText;
    },
    newlocale(raw, namePtr, previous) {
      const name = cstring(namePtr);
      if (raw < 0n || raw > 0xffffffffn || (previous && !locales.has(previous)) ||
          !['', 'C', 'POSIX', 'C.UTF-8', 'C.utf8'].includes(name)) {
        setErrno(22);
        return 0n;
      }
      if (previous) return previous;
      const ref = reserve(16n);
      if (ref) locales.add(ref);
      return ref;
    },
    freelocale(ref) {
      if (!locales.delete(ref)) throw new Error('invalid Android locale handle');
      return release(ref);
    },
    uselocale(ref) {
      const prior = threadLocale;
      if (ref === -1n || locales.has(ref)) threadLocale = ref;
      else if (ref) return 0n;
      return prior;
    },
    isdigit_l: c => classify(asciiDigit, c),
    isxdigit_l: c => classify(asciiHex, c),
    islower_l: c => classify(asciiLower, c),
    isupper_l: c => classify(asciiUpper, c),
    tolower_l: c => classify(asciiUpper, c) ? c + 32n : c,
    tolower: c => startup.tolower_l(BigInt.asIntN(32, c)),
    toupper_l: c => classify(asciiLower, c) ? c - 32n : c,
    iswalpha_l: c => classify(x => asciiLower(x) || asciiUpper(x), c),
    iswblank_l: c => classify(x => x === 9 || x === 32, c),
    iswcntrl_l: c => classify(x => x >= 0 && x < 32 || x === 127, c),
    iswdigit_l: c => classify(asciiDigit, c),
    iswlower_l: c => classify(asciiLower, c),
    iswprint_l: c => classify(x => x >= 32 && x < 127, c),
    iswpunct_l: c => classify(x => x > 32 && x < 127 && !asciiDigit(x) && !asciiLower(x) && !asciiUpper(x), c),
    iswspace_l: c => classify(asciiSpace, c),
    isspace: c => classify(asciiSpace, c),
    iswupper_l: c => classify(asciiUpper, c),
    iswxdigit_l: c => classify(asciiHex, c),
    towlower_l: c => classify(asciiUpper, c) ? c + 32n : c,
    towupper_l: c => classify(asciiLower, c) ? c - 32n : c,
    rename(from, to) {
      const src = cstring(from), dst = cstring(to);
      const file = scratchFiles.get(src);
      if (file) {
        if (!cleanScratchPath(dst) || !writableDirs.has(parentDir(dst))) { setErrno(2); return -1n; }
        if (writableDirs.has(dst)) { setErrno(21); return -1n; }
        if (src !== dst) { scratchFiles.set(dst, file); scratchFiles.delete(src); }
        return 0n;
      }
      if (virtualFile(src) === undefined) { setErrno(2); return -1n; }
      // APK and procfs are mounted read-only. A same-name rename is harmless.
      if (src === dst) return 0n;
      setErrno(30);
      return -1n;
    },
    unlink(path) {
      const name = cstring(path);
      if (scratchFiles.delete(name)) return 0n;
      setErrno(virtualFile(name) === undefined ? 2 : 30);
      return -1n;
    },
    mkdir(path) {
      const name = cstring(path).replace(/\/+$/, '');
      if (writableDirs.has(name) || virtualFile(name) !== undefined) { setErrno(17); return -1n; }
      if ((!writableDirs.has(parentDir(name)) && name !== '/il2cpp') || !cleanScratchPath(name)) {
        setErrno(2);
        return -1n;
      }
      writableDirs.add(name);
      return 0n;
    },
    opendir(path) {
      const name = cstring(path).replace(/\/+$/, '') || '/';
      const entries = new Map([['.', 4], ['..', 4]]);
      if (name === '/') {
        if (assets.has('/base.apk')) entries.set('base.apk', 8);
        for (const dir of ['assets', 'cache', 'files', 'obb', 'proc', 'sys']) entries.set(dir, 4);
      } else {
        const prefix = `${name}/`;
        for (const filename of [...proc.keys(), ...Array.from(assets.keys(), key => key.startsWith('/') ? key : `/assets/${key}`)]) {
          if (!filename.startsWith(prefix)) continue;
          const suffix = filename.slice(prefix.length), slash = suffix.indexOf('/');
          entries.set(slash < 0 ? suffix : suffix.slice(0, slash), slash < 0 ? 8 : 4);
        }
        for (const file of scratchFiles.keys()) if (parentDir(file) === name)
          entries.set(file.slice(prefix.length), 8);
        for (const dir of writableDirs) if (parentDir(dir) === name)
          entries.set(dir.slice(prefix.length), 4);
        if (entries.size === 2 && name !== '/obb' && !writableDirs.has(name)) {
          setErrno(virtualFile(name) === undefined ? 2 : 20);
          return 0n;
        }
      }
      const ptr = reserve(280n);
      if (!ptr) { setErrno(12); return 0n; }
      directories.set(ptr, {entries: entries.entries(), index: 0n});
      return ptr;
    },
    readdir(ptr) {
      const directory = directories.get(ptr);
      if (!directory) { setErrno(9); return 0n; }
      const entry = directory.entries.next();
      if (entry.done) return 0n;
      const [name, type] = entry.value;
      const pos = ++directory.index;
      put(ptr, pos);
      put(ptr + 8n, pos);
      view(ptr + 16n, 2).setUint16(0, 280, true);
      view(ptr + 18n, 1).setUint8(0, type);
      writeFormat(ptr + 19n, 256n, name);
      return ptr;
    },
    readdir64(ptr) { return startup.readdir(ptr); },
    closedir(ptr) {
      if (!directories.delete(ptr)) { setErrno(9); return -1n; }
      release(ptr);
      return 0n;
    },
    readlink(path, dst, capacity) {
      const name = cstring(path);
      if (!capacity) { setErrno(22); return -1n; }
      if ((name === '/proc/1/exe' || name === '/proc/self/exe') && assets.has('/base.apk')) {
        const value = encode.encode('/base.apk');
        const size = capacity < BigInt(value.length) ? capacity : BigInt(value.length);
        bytesAt(dst, size).set(value.subarray(0, Number(size)));
        return size;
      }
      setErrno(virtualFile(name) === undefined ? 2 : 22);
      return -1n;
    },
    getcwd(dst, size) {
      const length = BigInt(workingDirectory.length);
      if (dst && !size) { setErrno(22); return 0n; }
      if (size && size < length) { setErrno(34); return 0n; }
      const result = dst || reserve(size || length);
      if (!result) { setErrno(12); return 0n; }
      bytesAt(result, length).set(workingDirectory);
      return result;
    },
    access(path, mode) {
      const name = cstring(path);
      const directory = writableDirs.has(name) || name === '/obb' || name === '/';
      const writable = writableDirs.has(name) || scratchFiles.has(name);
      if (mode & ~7n) setErrno(22);
      else if (!directory && virtualFile(name) === undefined) setErrno(2);
      else if (((mode & 2n) && !writable) || ((mode & 1n) && !directory)) setErrno(13);
      else return 0n;
      return -1n;
    },
    open(path, flags) {
      const name = cstring(path);
      const access = flags & 3n;
      const file = virtualFile(name);
      let scratch = scratchFiles.get(name);
      if (writableDirs.has(name)) { setErrno(21); return -1n; }
      if (file !== undefined && (flags & 0xc0n) === 0xc0n) { setErrno(17); return -1n; }
      if (access && file !== undefined && !scratch) { setErrno(30); return -1n; }
      if (file === undefined) {
        if (!(flags & 0x40n) || !cleanScratchPath(name) || !writableDirs.has(parentDir(name))) {
          setErrno(2);
          return -1n;
        }
        scratch = {buffer: new Uint8Array(0), size: 0, get contents() { return this.buffer.subarray(0, this.size); }};
        scratchFiles.set(name, scratch);
      }
      if (scratch && access && (flags & 0x200n)) scratch.size = 0;
      if (assetFds && !scratch) {
        const fd = assetFds.open(file, flags);
        if (fd === -1n) setErrno(24); // EMFILE
        if (fd !== null) return fd;
      }
      const fd = allocateLocalFd();
      const bytes = scratch ? undefined : new Uint8Array(file);
      if (flags & 0x80000n) descriptorFlags.set(fd, 1n);
      descriptors.set(fd, {get bytes() { return scratch?.contents ?? bytes; }, scratch, flags: flags & ~0x80000n, offset: 0});
      return fd;
    },
    stat(path, out) {
      const name = cstring(path).replace(/\/+$/, '');
      if (writableDirs.has(name) || name === '/obb') return fileStat({byteLength: 0}, out, 2, 0o40700);
      return fileStat(virtualFile(name), out, 2);
    },
    stat64: (path, out) => startup.stat(path, out),
    lstat: (path, out) => startup.stat(path, out),
    lstat64: (path, out) => startup.lstat(path, out),
    fstat: (fd, out) => withDescriptor(fd, f => f?.pipe ? fileStat({byteLength: 0}, out, 9, 0o10600) : fileStat(f?.bytes, out, 9)),
    fstat64: (fd, out) => startup.fstat(fd, out),
    read(fd, dst, count) {
      if (assetFds?.isPipe(fd)) {
        if (count < 0n || count > BigInt(Number.MAX_SAFE_INTEGER)) return ioResult(-22n);
        return ioResult(assetFds.transfer(fd, Number(count), n => bytesAt(dst, BigInt(n)), false, ioInterrupted) ?? -9n);
      }
      return withDescriptor(fd, f => {
        if (!f || f.pipe || (f.flags & 3n) === 1n || count < 0n) {
          setErrno(f && count < 0n ? 22 : 9);
          return -1n;
        }
        const offset = f.offset;
        const remaining = BigInt(Math.max(0, f.bytes.length - offset));
        const n = Number(count < remaining ? count : remaining);
        if (n) bytesAt(dst, BigInt(n)).set(f.bytes.subarray(offset, offset + n));
        f.offset = offset + n;
        return BigInt(n);
      });
    },
    write(fd, src, count) {
      if (assetFds?.isPipe(fd)) {
        if (count < 0n || count > BigInt(Number.MAX_SAFE_INTEGER)) return ioResult(-22n);
        const result = assetFds.transfer(fd, Number(count), n => bytesAt(src, BigInt(n)), true, ioInterrupted) ?? -9n;
        if (result === -32n) startup.pthread_kill(pthreadId, 13n);
        return ioResult(result);
      }
      const f = descriptors.get(fd), scratch = f?.scratch;
      if (!scratch || !(f.flags & 3n)) { setErrno(9); return -1n; }
      if (count < 0n || count > 0x7fffffffn) { setErrno(22); return -1n; }
      if (!count) return 0n;
      const at = f.flags & 0x400n ? scratch.size : f.offset, end = at + Number(count);
      if (end > 0x7fffffff) { setErrno(27); return -1n; }
      if (end > scratch.buffer.length) {
        const next = new Uint8Array(Math.max(end, Math.min(scratch.buffer.length * 2, 0x7fffffff)));
        next.set(scratch.contents);
        scratch.buffer = next;
      } else if (at > scratch.size) {
        scratch.buffer.fill(0, scratch.size, at);
      }
      scratch.buffer.set(bytesAt(src, count), at);
      scratch.size = Math.max(scratch.size, end);
      f.offset = end;
      return count;
    },
    lseek(fd, offset, whence) {
      return withDescriptor(fd, f => {
        if (!f) { setErrno(9); return -1n; }
        if (f.pipe) return ioResult(-29n);
        const origin = whence === 0n ? 0 : whence === 1n ? f.offset : whence === 2n ? f.bytes.length : undefined;
        const pos = offset + BigInt(origin ?? 0);
        if (origin === undefined || pos < 0n || pos > BigInt(Number.MAX_SAFE_INTEGER)) {
          setErrno(22);
          return -1n;
        }
        f.offset = Number(pos);
        return pos;
      });
    },
    lseek64(fd, offset, whence) { return startup.lseek(fd, offset, whence); },
    open64(path, flags) { return startup.open(path, flags); },
    dup(fd) {
      const existing = descriptors.get(fd);
      if (!existing) {
        const copy = assetFds?.dup(fd);
        if (copy === -1n) setErrno(24);
        if (copy != null) return copy;
        setErrno(9);
        return -1n;
      }
      const result = allocateLocalFd();
      descriptors.set(result, existing);
      return result;
    },
    close(fd) {
      descriptorFlags.delete(fd);
      if (descriptors.delete(fd) || assetFds?.close(fd)) return 0n;
      setErrno(9);
      return -1n;
    },
    pipe: out => startup.pipe2(out, 0n),
    pipe2(out, rawFlags) {
      const flags = BigInt.asUintN(32, rawFlags);
      if (!assetFds) return ioResult(-38n);
      if (flags & ~0x80800n) return ioResult(-22n);
      if (!out) return ioResult(-14n);
      const pairs = view(out, 8);
      const fds = assetFds.pipe(flags);
      if (!fds) return ioResult(-24n);
      pairs.setInt32(0, fds[0], true);
      pairs.setInt32(4, fds[1], true);
      return 0n;
    },
    fcntl(rawFd, rawCommand, arg) {
      const fd = BigInt.asIntN(32, rawFd), command = Number(BigInt.asIntN(32, rawCommand));
      const sharedResult = assetFds?.fcntl(fd, command, arg);
      if (sharedResult != null) return ioResult(sharedResult);
      const file = descriptors.get(fd);
      if (!file) return ioResult(-9n);
      if (command === 1) return descriptorFlags.get(fd) ?? 0n;
      if (command === 2) { descriptorFlags.set(fd, arg & 1n); return 0n; }
      if (command === 3) return file.flags;
      if (command === 4) { file.flags = (file.flags & ~0xc00n) | (arg & 0xc00n); return 0n; }
      return ioResult(-22n);
    },
    poll(ptr, count, rawTimeout) {
      if (count < 0n || count > 4096n) return ioResult(-22n);
      const timeout = Number(BigInt.asIntN(32, rawTimeout));
      const end = timeout < 0 ? Infinity : performance.now() + timeout;
      const size = Number(count) * 8;
      for (;;) {
        const seq = assetFds?.epoch();
        const fds = size ? view(ptr, size) : null;
        let ready = 0n;
        for (let at = 0; at < size; at += 8) {
          const fd = BigInt(fds.getInt32(at, true)), request = fds.getUint16(at + 4, true);
          const events = fd < 0n ? 0 : descriptorEvents(fd, request);
          fds.setUint16(at + 6, events, true);
          if (events) ++ready;
        }
        const remaining = end - performance.now();
        if (ready || timeout === 0 || remaining <= 0) return ready;
        if (!assetFds) return ioResult(-38n);
        if (ioInterrupted()) return ioResult(-4n);
        assetFds.wait(seq, Math.min(250, remaining));
      }
    },
    getauxval(kind) {
      if (kind === 16n) return 3n; // HWCAP_FP | HWCAP_ASIMD, no LSE or PAuth.
      if (kind === 26n) return 0n;
      if (kind === 6n) return 4096n;
      setErrno(2);
      return 0n;
    },
    strerror(raw) {
      const code = Number(BigInt.asIntN(32, raw));
      const names = {0: 'Success', 1: 'Operation not permitted', 2: 'No such file or directory',
        4: 'Interrupted system call', 5: 'Input/output error', 9: 'Bad file descriptor',
        11: 'Resource temporarily unavailable', 12: 'Cannot allocate memory', 13: 'Permission denied',
        16: 'Device or resource busy', 17: 'File exists', 19: 'No such device', 20: 'Not a directory',
        21: 'Is a directory', 22: 'Invalid argument', 27: 'File too large', 28: 'No space left on device',
        30: 'Read-only file system', 34: 'Numerical result out of range', 38: 'Function not implemented',
        110: 'Connection timed out'};
      return internCString(names[code] ?? `Unknown error ${code}`);
    },
    dlopen(path) {
      const name = path ? cstring(path).split('/').at(-1) : '';
      if (name === 'libc.so') return libcHandle;
      if (name === 'libandroid.so') return androidHandle;
      if (name === 'libEGL.so') return eglHandle;
      if (name === 'libGLESv2.so' || name === 'libGLESv3.so') return glesHandle;
      if (linkedLibraries.has(name)) return linkedLibraries.get(name).handle;
      dlMessage = `library not loaded: ${name}`;
      return 0n;
    },
    dlsym(lib, symbol) {
      const name = cstring(symbol);
      if (lib === eglHandle || lib === glesHandle) return graphicsProc(name);
      const address = linkedHandles.get(lib)?.symbols.get(name);
      if (address !== undefined) return address;
      if (lib === libcHandle && name === 'getauxval') {
        if (!functionTokens.has(name)) {
          const token = libcHandle + 1n;
          functionTokens.set(name, token);
          symbols.set(token, name);
        }
        return functionTokens.get(name);
      }
      dlMessage = `unknown dynamic symbol: ${name}`;
      return 0n;
    },
    dl_iterate_phdr(callback, data, _x2, _x3, _x4, _x5, _x6, _x7, sp) {
      const size = 64n;
      const info = reserve(size);
      if (!info) { setErrno(12); return -1n; }
      try {
        for (const {name, start} of linkedRanges) {
          const elf = view(start, 64);
          if (elf.getUint32(0, true) !== 0x464c457f || elf.getUint8(4) !== 2)
            throw new Error(`missing ELF64 program headers: ${name}`);
          const phoff = elf.getBigUint64(32, true), phnum = elf.getUint16(56, true);
          bytesAt(info, size).fill(0);
          put(info, start);
          put(info + 8n, internDlString(name));
          put(info + 16n, start + phoff);
          view(info + 24n, 2).setUint16(0, phnum, true);
          put(info + 32n, BigInt(linkedRanges.length));
          const result = BigInt.asIntN(32, invokeNested(callback, info, sp, size, data));
          if (result) return result;
        }
        return 0n;
      } finally { release(info); }
    },
    dladdr(address, out) {
      const range = linkedRanges.find(entry => entry.start <= address && address < entry.end);
      if (!range) return 0n;
      put(out, internDlString(range.name));
      put(out + 8n, range.start);
      let symbol = 0n;
      for (const [name, pc] of linkedLibraries.get(range.name)?.symbols ?? []) {
        if (pc === address) { symbol = internDlString(name); break; }
      }
      put(out + 16n, symbol);
      put(out + 24n, symbol ? address : 0n);
      return 1n;
    },
    dlclose(lib) {
      if (lib === libcHandle || linkedHandles.has(lib)) return 0n;
      if (lib === eglHandle || lib === glesHandle || lib === androidHandle) return 0n;
      dlMessage = 'invalid dynamic library handle';
      return -1n;
    },
    dlerror() {
      if (!dlMessage) return 0n;
      const text = encode.encode(dlMessage);
      if (text.byteLength > 1023) throw new Error('dynamic loader error too long');
      const address = base + 2560n;
      const bytes = bytesAt(address, BigInt(text.byteLength + 1));
      bytes.set(text);
      bytes[text.byteLength] = 0;
      dlMessage = '';
      return address;
    },
    // The browser Worker exposes no Android NDK hardware sensors.
    ASensorManager_getInstance: () => 0n,
    ASensorManager_getDefaultSensor: () => 0n,
    ANativeWindow_fromSurface(jni, surface) {
      if (jni !== env) return 0n;
      const object = objects.get(surface);
      if (object?.clazz !== classes.get('android/view/Surface')) return 0n;
      const canvas = object.value;
      if (!canvas || typeof canvas.getContext !== 'function') throw new Error('JNI Surface needs a browser canvas');
      let window = windows.get(surface);
      if (!window) windows.set(surface, window = {canvas, width: canvas.width, height: canvas.height, refs: 0});
      ++window.refs;
      return surface;
    },
    ANativeWindow_acquire(ref) {
      const window = windows.get(ref);
      if (!window) throw new Error('invalid ANativeWindow acquire');
      ++window.refs;
      return 0n;
    },
    ANativeWindow_release(ref) {
      const window = windows.get(ref);
      if (!window) throw new Error('invalid ANativeWindow release');
      if (!--window.refs) windows.delete(ref);
      return 0n;
    },
    ANativeWindow_getWidth: ref => BigInt(windows.get(ref)?.canvas.width ?? -22),
    ANativeWindow_getHeight: ref => BigInt(windows.get(ref)?.canvas.height ?? -22),
    ANativeWindow_getFormat: ref => windows.has(ref) ? 1n : -22n,
    ANativeWindow_setBuffersGeometry(ref, w, h, format) {
      const window = windows.get(ref);
      if (!window || (format !== 0n && format !== 1n) || w < 0n || h < 0n ||
          (w === 0n) !== (h === 0n) || w > 0x7fffffffn || h > 0x7fffffffn) return -22n;
      const width = w ? Number(w) : window.width, height = h ? Number(h) : window.height;
      if (window.canvas.width !== width) window.canvas.width = width;
      if (window.canvas.height !== height) window.canvas.height = height;
      return 0n;
    },
    pthread_attr_init(attr) {
      if (!attr) return 22n;
      bytesAt(attr, 56n).fill(0);
      return 0n;
    },
    pthread_attr_setstacksize(attr, size) {
      if (!attr || size < 16384n) return 22n;
      put(attr + 16n, size);
      return 0n;
    },
    pthread_getattr_np(id, attr) {
      if (!attr) return 22n;
      const target = id === pthreadId ? thread ??
        {low: base - 65616n, top: base - 80n} : children.get(id);
      if (!target) return 3n;
      startup.pthread_attr_init(attr);
      put(attr + 8n, target.low);
      put(attr + 16n, target.top - target.low);
      return 0n;
    },
    pthread_attr_getstack(attr, low, size) {
      if (!attr || !low || !size) return 22n;
      put(low, get(attr + 8n));
      put(size, get(attr + 16n));
      return 0n;
    },
    pthread_attr_setdetachstate(attr, state) {
      if (!attr || (state !== 0n && state !== 1n)) return 22n;
      const flags = view(attr, 4);
      flags.setUint32(0, (flags.getUint32(0, true) & ~1) | Number(state), true);
      return 0n;
    },
    pthread_attr_destroy(attr) { return attr ? 0n : 22n; },
    pthread_create: (out, attr, entry, arg) => startup.spawnThread(out, attr, entry, arg),
    spawnThread(out, attr, entry, arg, looper, onMessage) {
      if (!shared) {
        if (entry && options.onNativeThreadUnavailable) {
          const caller = guestContext ? new DataView(e.memory.buffer).getBigUint64(guestContext + 240, true) : 0n;
          options.onNativeThreadUnavailable(entry, caller);
        }
        return 11n;
      }
      if (!(entry || looper)) return 22n;
      const requested = attr ? view(attr + 16n, 8).getBigUint64(0, true) : 0n;
      const stack = (requested || 1048576n) + 15n & -16n;
      if (stack < 16384n || stack > 0x10000000n) return 22n;
      const size = stack + 256n + 131072n;
      const record = reserve(size);
      if (!record) return 11n;
      const low = record + 64n, top = low + stack, tls = top + 8n;
      const nativeTop = (e.heap_origin() >>> 0) + Number(record + size - heap);
      const id = Atomics.add(controls, 3, 1) + 1;
      if (id >= signals.pending.length) { release(record); return 11n; }
      bytesAt(record, 64n).fill(0);
      bytesAt(top, 80n).fill(0);
      view(record + 16n, 4).setInt32(0, id, true);
      put(tls + 40n, 0x9b4fd062ad871e00n);
      const recordOffset = e.guest_address(record, 16) >>> 0;
      try {
        children.set(record, {id, low, top, detached: Boolean(looper || (attr && (view(attr, 4).getUint32(0, true) & 1)))});
        const port = (options.spawnThread ?? spawnBrowserThread)({module, memory, controls, keyDefinitions, signals, signalMask, looper,
          recordOffset, imports, classes: classNames, assets, assetFdStorage: assetFds.storage,
          methodHeads: methodRefs.heads,
          clockOrigin, verboseNativeLog: options.verboseNativeLog, diagnostics: options.diagnostics,
          thread: {id, record, entry, arg, low, top, tls, nativeTop}}, data => {
          if (data.exited && children.get(record)?.detached) {
            children.delete(record);
            release(record);
          }
          onMessage?.(data);
        });
        if (looper) return port;
      } catch (err) {
        children.delete(record);
        release(record);
        throw err;
      }
      put(out, record);
      return 0n;
    },
    pthread_join(record, result) {
      if (record === pthreadId) return 35n;
      const info = children.get(record);
      if (!info) return 3n;
      if (info.detached) return 22n;
      const state = word(record);
      const collect = () => {
        if (Atomics.load(state, 0) < 0) throw new Error(`AArch64 pthread ${record.toString(16)} failed`);
        if (result) put(result, get(record + 8n));
        children.delete(record);
        release(record);
        return 0n;
      };
      return after((continuation?.wait ?? Atomics.wait)(state, 0, 0), collect);
    },
    pthread_detach(record) {
      const info = children.get(record);
      if (!info) return 3n;
      if (info.detached) return 22n;
      info.detached = true;
      if (Atomics.load(word(record), 0)) { children.delete(record); release(record); }
      return 0n;
    },
    pthread_equal: (a, b) => BigInt(a === b),
    pthread_once(control, callback, _a2, _a3, _a4, _a5, _a6, _a7, sp) {
      if (!valid(control) || !callback) return 22n;
      const state = view(control, 4).getUint32(0, true);
      if (state === 2) return 0n;
      if (state === 1) throw new Error('recursive pthread_once on the same guest thread');
      if (state !== 0) return 22n;
      view(control, 4).setUint32(0, 1, true);
      try {
        invokeNested(callback, 0n, sp);
        view(control, 4).setUint32(0, 2, true);
        return 0n;
      } catch (err) {
        view(control, 4).setUint32(0, 0, true);
        throw err;
      }
    },
    sigemptyset(ptr) { put(ptr, 0n); return 0n; },
    sigfillset(ptr) { put(ptr, 0xffffffffffffffffn); return 0n; },
    sigaddset: (ptr, sig) => changeSet(ptr, sig, true),
    sigdelset: (ptr, sig) => changeSet(ptr, sig, false),
    pthread_sigmask(how, src, old) {
      if (src && (how < 0n || how > 2n)) return 22n;
      const desired = src && get(src);
      if (old) put(old, signalMask);
      if (src) {
        const next = how === 0n ? signalMask | desired : how === 1n ? signalMask & ~desired : desired;
        signalMask = next & ~((1n << 8n) | (1n << 18n));
      }
      return 0n;
    },
    pthread_kill(record, raw) {
      const sig = BigInt.asIntN(32, raw);
      if (sig < 0n || sig > 64n) return 22n;
      const id = record === pthreadId ? threadId : record === 1n ? 1 :
        shared?.capacity(record) ? Atomics.load(word(record + 16n), 0) : 0;
      if (!id) return 3n;
      if (!sig) return 0n;
      if (!signals || Atomics.load(signals.actions, Number(sig) * 4 + 1) === 0n) return 95n;
      Atomics.or(signals.pending, id, 1n << (sig - 1n));
      notify(signals.pending, id);
      if (id === threadId) deliverSignals();
      else options.signalThread?.(id);
      return 0n;
    },
    sigsuspend(maskPtr) {
      if (!signals) { setErrno(38); return -1n; }
      const old = signalMask;
      signalMask = get(maskPtr);
      if (continuation) {
        const start = signalEpoch;
        const resume = () => {
          checkThreadAbort();
          const expected = Atomics.load(signals.pending, threadId);
          if (signalEpoch !== start || deliverSignals()) { setErrno(4); return -1n; }
          const next = continuation.wait(signals.pending, threadId, expected, 250);
          return next instanceof Promise ? next.then(resume) : Promise.resolve().then(resume);
        };
        return Promise.resolve(resume()).finally(() => { signalMask = old; });
      }
      try {
        for (;;) {
          checkThreadAbort();
          const expected = Atomics.load(signals.pending, threadId);
          if (deliverSignals()) { setErrno(4); return -1n; }
          Atomics.wait(signals.pending, threadId, expected, 250);
        }
      } finally { signalMask = old; }
    },
    sigaction(raw, next, prev) {
      const sig = BigInt.asIntN(32, raw);
      if (sig < 1n || sig > 64n || (next && (sig === 9n || sig === 19n))) return -1n;
      if (signals) {
        const slot = Number(sig) * 4;
        if (prev) for (let i = 0; i < 4; ++i)
          put(prev + BigInt(i * 8), Atomics.load(signals.actions, slot + i));
        if (next) for (const i of [0, 2, 3, 1])
          Atomics.store(signals.actions, slot + i, get(next + BigInt(i * 8)));
        return 0n;
      }
      const incoming = next ? bytesAt(next, 32n).slice() : null;
      if (prev) {
        const dest = bytesAt(prev, 32n), saved = signalActions.get(sig);
        if (saved) dest.set(saved);
        else dest.fill(0);
      }
      // Record the guest disposition. Browser/Wasm exceptions are not POSIX signals.
      if (incoming) signalActions.set(sig, incoming);
      return 0n;
    },
    pthread_condattr_init(ptr) {
      if (!valid(ptr)) return 22n;
      view(ptr, 4).setUint32(0, 0, true);
      return 0n;
    },
    pthread_condattr_setclock(ptr, clock) {
      if (!valid(ptr) || (clock !== 0n && clock !== 1n)) return 22n;
      view(ptr, 4).setUint32(0, Number(clock) << 1, true);
      return 0n;
    },
    pthread_condattr_destroy(ptr) {
      if (!valid(ptr)) return 22n;
      view(ptr, 4).setUint32(0, 0xffffffff, true);
      return 0n;
    },
    pthread_cond_init(ptr, attr) {
      if (!valid(ptr) || (attr && !valid(attr))) return 22n;
      const flags = attr ? view(attr, 4).getUint32(0, true) : 0;
      if (flags & ~2) return 22n;
      bytesAt(ptr, 48n).fill(0);
      view(ptr, 4).setUint32(0, flags, true);
      return 0n;
    },
    pthread_cond_destroy(ptr) {
      if (!valid(ptr)) return 22n;
      view(ptr, 4).setUint32(0, 0xffffffff, true);
      return 0n;
    },
    pthread_cond_signal(ptr) { return startup.pthread_cond_broadcast(ptr); },
    pthread_rwlock_init(ptr, attr) {
      if (!valid(ptr)) return 22n;
      if (attr) throw new Error('unsupported pthread_rwlock attributes');
      bytesAt(ptr, 56n).fill(0);
      rwlocks.set(ptr, 0);
      return 0n;
    },
    pthread_rwlock_rdlock: ptr => rwLock(ptr, false, false),
    pthread_rwlock_wrlock: ptr => rwLock(ptr, true, false),
    pthread_rwlock_tryrdlock: ptr => rwLock(ptr, false, true),
    pthread_rwlock_trywrlock: ptr => rwLock(ptr, true, true),
    pthread_rwlock_unlock(ptr) {
      const state = rwlocks.get(ptr);
      if (!state) return 1n;
      rwlocks.set(ptr, state < 0 ? 0 : state - 1);
      return 0n;
    },
    pthread_rwlock_destroy(ptr) {
      if (!valid(ptr)) return 22n;
      if (rwlocks.get(ptr)) return 16n;
      rwlocks.delete(ptr);
      return 0n;
    },
    gettid: () => BigInt(threadId),
    getpriority: (which, who) => priority(which, who),
    setpriority: (which, who, nice) => priority(which, who, nice),
    pthread_self: () => pthreadId,
    pthread_setname_np(id, name) {
      if (id !== pthreadId) return children.has(id) ? 95n : 3n;
      if (startup.strlen(name) >= 16n) return 34n;
      return startup.prctl(15n, name);
    },
    syscall(number, address, op, value, timeout) {
      if (number === NR_GETTID) return BigInt(threadId);
      if (number === NR_FUTEX) return futex(address, op, value, timeout);
      if (number === 123n) return startup.sched_getaffinity(address, op, value) === 0n ? 8n : -1n;
      if (number === NR_SCHED_SETAFFINITY) return startup.sched_setaffinity(address, op, value);
      throw new Error(`unimplemented AArch64 syscall ${number}`);
    },
    sched_setaffinity(_pid, size, src) {
      if (size < 8n || !(view(src, 1).getUint8(0) & 1)) { setErrno(22); return -1n; }
      return 0n; // The virtual CPU is already the only eligible CPU.
    },
    sched_getaffinity(_pid, size, dst) {
      if (size < 8n) { setErrno(22); return -1n; }
      const mask = bytesAt(dst, size);
      mask.fill(0);
      mask[0] = 1; // The same single guest CPU exposed by sysconf and /proc.
      return 0n;
    },
    sched_yield() {
      // The browser cannot reorder OS threads; park briefly to let another Worker run.
      if (signals) startup.sleepFor(0.1, 0n);
      return 0n;
    },
    lldiv(num, den) {
      const n = BigInt.asIntN(64, num), d = BigInt.asIntN(64, den);
      new DataView(e.memory.buffer).setBigInt64(guestContext + 8, n % d, true);
      return n / d;
    },
    // Browsers do not expose process CPU time. Return the POSIX unavailable value.
    clock: () => -1n,
    usleep(usec) {
      return startup.sleepFor(Number(BigInt.asUintN(32, usec)) / 1000, 0n);
    },
    nanosleep(request, remaining) {
      const ts = view(request, 16), sec = ts.getBigInt64(0, true), ns = ts.getBigInt64(8, true);
      if (sec < 0n || ns < 0n || ns >= 1000000000n) { setErrno(22); return -1n; }
      return startup.sleepFor(Number(sec) * 1000 + Number(ns) / 1e6, remaining);
    },
    sleepFor(ms, out) {
      if (!signals) { setErrno(38); return -1n; }
      const deadline = performance.now() + ms;
      const interrupted = () => {
        if (out) {
          const ns = BigInt(Math.max(0, Math.ceil((deadline - performance.now()) * 1e6)));
          put(out, ns / 1000000000n);
          put(out + 8n, ns % 1000000000n);
        }
        setErrno(4);
        return -1n;
      };
      const step = () => {
        for (;;) {
          checkThreadAbort();
          const expected = Atomics.load(signals.pending, threadId);
          if (deliverSignals()) return interrupted();
          // When resuming an async sleep the CPU context is still unwound.
          // Leave the signal pending for the next in-guest checkpoint.
          if (continuation && !guestContext && (BigInt.asUintN(64, expected) & ~signalMask))
            return interrupted();
          const remaining = deadline - performance.now();
          if (remaining <= 0) return 0n;
          const result = (continuation?.wait ?? Atomics.wait)(signals.pending, threadId, expected, Math.min(250, remaining));
          if (result instanceof Promise) return result.then(step);
        }
      };
      return step();
    },
    srand48(seed) {
      put(base + 4040n, (BigInt.asUintN(32, seed) << 16n) | 0x330en);
      return 0n;
    },
    lrand48() {
      const state = BigInt.asUintN(48, get(base + 4040n) * 0x5deece66dn + 11n);
      put(base + 4040n, state);
      return state >> 17n;
    },
    time(out) {
      const seconds = BigInt(Math.floor(Date.now() / 1000));
      if (out) put(out, seconds);
      return seconds;
    },
    mktime(ptr) {
      const tm = view(ptr, 56);
      const field = n => tm.getInt32(n * 4, true);
      const requestedDst = field(8);
      const date = new Date(0);
      date.setFullYear(field(5) + 1900, field(4), field(3));
      date.setHours(field(2), field(1), field(0), 0);
      if (!Number.isFinite(+date)) { setErrno(75); return -1n; }
      const year = date.getFullYear();
      const winter = Math.max(new Date(year, 0, 1).getTimezoneOffset(), new Date(year, 6, 1).getTimezoneOffset());
      const summer = Math.min(new Date(year, 0, 1).getTimezoneOffset(), new Date(year, 6, 1).getTimezoneOffset());
      if (requestedDst >= 0 && winter !== summer) {
        const desired = requestedDst ? summer : winter;
        date.setTime(+date + (desired - date.getTimezoneOffset()) * 60000);
      }
      const calendar = new Date(0);
      calendar.setUTCFullYear(date.getFullYear(), date.getMonth(), date.getDate());
      const first = new Date(0);
      first.setUTCFullYear(date.getFullYear(), 0, 1);
      const values = [date.getSeconds(), date.getMinutes(), date.getHours(), date.getDate(), date.getMonth(),
        date.getFullYear() - 1900, date.getDay(), (+calendar - +first) / 86400000,
        Number(date.getTimezoneOffset() < winter)];
      values.forEach((value, n) => tm.setInt32(n * 4, value, true));
      put(ptr + 40n, BigInt(-date.getTimezoneOffset() * 60));
      put(ptr + 48n, internDlString(localZoneName(date)));
      return BigInt(+date / 1000);
    },
    difftime(end, start) {
      const fp = new DataView(e.memory.buffer, guestContext + 256, 16);
      fp.setFloat64(0, Number(BigInt.asIntN(64, end) - BigInt.asIntN(64, start)), true);
      fp.setBigUint64(8, 0n, true);
      return 0n;
    },
    gmtime_r(timer, out) { return startup.readCalendar(timer, out, true); },
    localtime_r(timer, out) { return startup.readCalendar(timer, out, false); },
    localtime(timer) {
      calendarBuffer ||= reserve(56n);
      if (!calendarBuffer) { setErrno(12); return 0n; }
      return startup.localtime_r(timer, calendarBuffer);
    },
    readCalendar(timer, out, utc) {
      const date = new Date(Number(view(timer, 8).getBigInt64(0, true)) * 1000);
      if (!Number.isFinite(+date)) { setErrno(75); return 0n; }
      const first = new Date(0);
      const year = utc ? date.getUTCFullYear() : date.getFullYear();
      first.setUTCFullYear(year, 0, 1);
      const tm = view(out, 56);
      const day = new Date(0);
      const month = utc ? date.getUTCMonth() : date.getMonth(), mday = utc ? date.getUTCDate() : date.getDate();
      day.setUTCFullYear(year, month, mday);
      const offset = utc ? 0 : date.getTimezoneOffset();
      const standard = utc ? 0 : Math.max(new Date(year, 0, 1).getTimezoneOffset(), new Date(year, 6, 1).getTimezoneOffset());
      const values = [utc ? date.getUTCSeconds() : date.getSeconds(), utc ? date.getUTCMinutes() : date.getMinutes(),
        utc ? date.getUTCHours() : date.getHours(), mday, month, year - 1900,
        utc ? date.getUTCDay() : date.getDay(), (+day - +first) / 86400000, Number(offset < standard)];
      values.forEach((value, n) => tm.setInt32(n * 4, value, true));
      put(out + 40n, BigInt(-offset * 60));
      put(out + 48n, internDlString(utc ? 'UTC' : localZoneName(date)));
      return out;
    },
    strftime(out, capacity, format, ptr) {
      const tm = view(ptr, 56);
      const [sec, min, hour, day, month, years, wday, yday] = Array.from({length: 8}, (_, i) => tm.getInt32(i * 4, true));
      const week = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'][wday];
      const monthName = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August',
        'September', 'October', 'November', 'December'][month];
      const pad = (n, width = 2, fill = '0') => String(n).padStart(width, fill);
      const year = years + 1900, offset = Number(tm.getBigInt64(40, true)) / 60;
      const zone = tm.getBigUint64(48, true);
      const f = `${pad(year, 4)}-${pad(month + 1)}-${pad(day)}`, t = `${pad(hour)}:${pad(min)}:${pad(sec)}`;
      const date = `${pad(month + 1)}/${pad(day)}/${pad(year % 100)}`;
      const values = {a: week?.slice(0, 3), A: week, b: monthName?.slice(0, 3), B: monthName,
        C: pad(Math.floor(year / 100)), d: pad(day), D: date, e: pad(day, 2, ' '), F: f, H: pad(hour),
        I: pad(hour % 12 || 12), j: pad(yday + 1, 3), m: pad(month + 1), M: pad(min),
        n: '\n', p: hour < 12 ? 'AM' : 'PM', R: `${pad(hour)}:${pad(min)}`, S: pad(sec), t: '\t', T: t,
        u: wday || 7, U: pad(Math.floor((yday + 7 - wday) / 7)),
        W: pad(Math.floor((yday + 7 - (wday + 6) % 7) / 7)), w: wday, x: date, X: t,
        y: pad(year % 100), Y: pad(year, 4), z: `${offset < 0 ? '-' : '+'}${pad(Math.floor(Math.abs(offset) / 60))}${pad(Math.abs(offset) % 60)}`,
        Z: zone ? cstring(zone) : '', '%': '%'};
      values.h = values.b;
      values.c = `${values.a} ${values.b} ${values.e} ${t} ${values.Y}`;
      values.r = `${values.I}:${values.M}:${values.S} ${values.p}`;
      const text = cstring(format).replace(/%(?:[EO])?([^%]|%)/g, (whole, code) => values[code] ?? whole);
      const bytes = encode.encode(text);
      if (BigInt(bytes.length) >= capacity) return 0n;
      const dest = bytesAt(out, BigInt(bytes.length + 1));
      dest.set(bytes);
      dest[bytes.length] = 0;
      return BigInt(bytes.length);
    },
    gmtime(timer) {
      calendarBuffer ||= reserve(56n);
      if (!calendarBuffer) { setErrno(12); return 0n; }
      return startup.gmtime_r(timer, calendarBuffer);
    },
    gettimeofday(out, zone) {
      if (out) {
        const ms = BigInt(Date.now());
        put(out, ms / 1000n);
        put(out + 8n, ms % 1000n * 1000n);
      }
      if (zone) put(zone, 0n); // Android supplies UTC for the obsolete timezone parameter.
      return 0n;
    },
    clock_getres(clock, out) {
      if (![0n, 1n, 4n, 7n].includes(clock)) {
        setErrno(22);
        return -1n;
      }
      if (out) {
        put(out, 0n);
        put(out + 8n, clock === 0n ? 1000000n : 1000n);
      }
      return 0n;
    },
    clock_gettime(clock, out) {
      let ns;
      if (clock === 0n) ns = BigInt(Date.now()) * 1000000n;
      else if (clock === 1n || clock === 4n || clock === 7n)
        ns = monotonicNs();
      else throw new Error(`unsupported Android clock id ${clock}`);
      const ts = view(out, 16);
      ts.setBigInt64(0, ns / 1000000000n, true);
      ts.setBigInt64(8, ns % 1000000000n, true);
      return 0n;
    },
    pthread_key_create(out, destructor) {
      if (!valid(out)) return 22n;
      const key = keyDefinitions ? Atomics.add(controls, 6, 1) : nextKey++;
      if (key >= (keyDefinitions?.length ?? 128)) return 11n;
      if (keyDefinitions) Atomics.store(keyDefinitions, key, destructor || 1n);
      else threadKeys.set(key, {destructor});
      view(out, 4).setUint32(0, key, true);
      return 0n;
    },
    pthread_key_delete(key) {
      const index = Number(BigInt.asUintN(32, key));
      if (!keyDefinition(index)) return 22n;
      if (keyDefinitions) Atomics.store(keyDefinitions, index, 0n);
      else threadKeys.delete(index);
      specific.delete(index);
      return 0n;
    },
    pthread_getspecific(key) {
      const index = Number(BigInt.asUintN(32, key));
      return keyDefinition(index) ? specific.get(index) ?? 0n : 0n;
    },
    pthread_setspecific(key, value) {
      const index = Number(BigInt.asUintN(32, key));
      if (!keyDefinition(index)) return 22n;
      if (value) specific.set(index, value);
      else specific.delete(index);
      return 0n;
    },
    __cxa_atexit(callback, arg, dso) {
      if (!callback) return -1n;
      if (atexitLogs < 6) {
        ++atexitLogs;
        options.onNativeLog?.('warn', `[atexit] cb=0x${callback.toString(16)} arg=0x${arg.toString(16)} dso=0x${dso.toString(16)} sp=0x${(guestSp?.() ?? 0n).toString(16)}`);
      }
      destructors.push({callback, arg, dso});
      return 0n;
    },
    __cxa_finalize(dso, _a1, _a2, _a3, _a4, _a5, _a6, _a7, sp) {
      for (let i = destructors.length - 1; i >= 0; --i) {
        const row = destructors[i];
        if (!row || (dso && row.dso !== dso)) continue;
        destructors[i] = null;
        invokeNested(row.callback, row.arg, sp);
      }
      while (destructors.length && !destructors.at(-1)) destructors.pop();
      return 0n;
    },
    getpagesize: () => 4096n,
    sysconf(raw) {
      const name = BigInt.asIntN(32, raw);
      if (name === 0x27n) return 4096n; // _SC_PAGESIZE
      if (name === 0x60n || name === 0x61n) return 1n; // guest CPU topology in /proc/cpuinfo
      setErrno(22);
      return -1n;
    },
    mmap(hint, length, protection, flags, fd, offset) {
      // Anonymous private mappings may also request MAP_GROWSDOWN,
      // MAP_NORESERVE or MAP_STACK; the guest manages its stack bounds.
      const masked = flags & ~(0x100n | 0x4000n | 0x20000n);
      const anonymous = (masked & 0x20n) !== 0n;
      if (masked === 0x32n && protection === 0n && length > 0n && !offset && BigInt.asIntN(32, fd) === -1n) {
        const size = (length + 4095n) & -4096n;
        // GC decommit: replace existing pages with a fresh inaccessible reservation.
        if (hint % 4096n || !mappingContains(hint, size)) { setErrno(22); return -1n; }
        unbackPages(hint, size);
        reservePageEntries(hint, size);
        return hint;
      }
      const file = anonymous ? undefined : withDescriptor(BigInt.asIntN(32, fd), f => f?.bytes);
      // Without MAP_FIXED, Linux treats the address as a nonbinding hint.
      if (length <= 0n || offset < 0n || offset % 4096n ||
          (anonymous ? masked !== 0x22n || offset || BigInt.asIntN(32, fd) !== -1n ||
                       (protection !== 0n && protection !== 3n)
                     : !file || (masked !== 1n && masked !== 2n) ||
                       (protection !== 1n && !(protection === 3n && masked === 2n))))
        throw new Error(`unsupported Android mmap: hint=${hint}, len=${length}, prot=${protection}, flags=${flags}, fd=${fd}, offset=${offset}`);
      const size = (length + 4095n) & -4096n;
      const address = reservePages(size);
      if (!address) {
        setErrno(12);
        console.warn(`[arm64] mmap ENOMEM: ${size} bytes requested, ${e.memory.buffer.byteLength} bytes mapped`);
        return -1n;
      }
      if (shared) reservePageEntries(address, size);
      else mappings.set(address, address + size);
      if (protection !== 0n && !markPages(address, size, false)) {
        mappings.delete(address);
        unbackPages(address, size);
        recyclePages(address, address + size);
        setErrno(12);
        return -1n;
      }
      if (file) {
        const view = file;
        if (offset < BigInt(view.byteLength)) {
          const start = Number(offset);
          const data = view.subarray(start, start + Number(length));
          bytesAt(address, BigInt(data.byteLength)).set(data);
        }
      }
      return address;
    },
    mmap64(...args) { return startup.mmap(...args); },
    mprotect(base, length, protection) {
      const size = (length + 4095n) & -4096n;
      if (base % 4096n || length < 0n || !mappingContains(base, size)) return -1n;
      if (protection !== 0n && protection !== 3n)
        throw new Error('unsupported Android mprotect flags');
      if (!markPages(base, size, protection === 0n)) return -1n;
      return 0n;
    },
    munmap(base, length) {
      if (base % 4096n || length <= 0n) return -1n;
      const size = (length + 4095n) & -4096n;
      const end = base + size;
      if (shared) {
        if (!mappingContains(base, size)) return -1n;
        unbackPages(base, size);
        recyclePages(base, end);
        return 0n;
      }
      for (const [start, finish] of mappings) {
        if (base < start || end > finish) continue;
        mappings.delete(start);
        if (start < base) mappings.set(start, base);
        if (end < finish) mappings.set(end, finish);
        unbackPages(base, size);
        recyclePages(base, end);
        return 0n;
      }
      return -1n;
    },
    madvise(base, length, advice) {
      if (base % 4096n || length < 0n || !mappingContains(base, length)) return -1n;
      if (advice !== 0n) {
        // WebAssembly cannot discard pages and re-fault them from their backing file.
        setErrno(38);
        return -1n;
      }
      // MADV_NORMAL selects the default access policy; there is no alternate
      // paging policy for a 4 KiB guest page backed by Wasm linear memory.
      return 0n;
    },
    malloc: size => reserve(size),
    memalign(alignment, size) {
      if (alignment <= 0n || (alignment & (alignment - 1n))) {
        setErrno(22);
        return 0n;
      }
      const ptr = reserve(size, alignment < 16n ? 16n : alignment);
      if (!ptr) setErrno(12);
      return ptr;
    },
    posix_memalign(out, alignment, size) {
      if (alignment < 8n || (alignment & (alignment - 1n))) return 22n;
      const ptr = reserve(size, alignment < 16n ? 16n : alignment);
      if (!ptr) return 12n;
      put(out, ptr);
      return 0n;
    },
    free: release,
    calloc(count, size) {
      const total = count * size;
      const ptr = reserve(total);
      if (ptr && total) bytesAt(ptr, total).fill(0);
      return ptr;
    },
    realloc(ptr, size) {
      if (!ptr) return reserve(size);
      if (!size) return release(ptr);
      const old = shared ? shared.capacity(ptr) : allocated.get(ptr);
      if (old === undefined) throw new Error(`invalid guest realloc at 0x${ptr.toString(16)}`);
      if (old >= size) return ptr;
      const dst = reserve(size);
      if (!dst) return 0n;
      bytesAt(dst, old).set(bytesAt(ptr, old));
      release(ptr);
      return dst;
    },
    strncpy(dst, src, size) {
      if (!size) return dst;
      const out = bytesAt(dst, size);
      let i = 0;
      for (; i < out.length; ++i) {
        const byte = view(src + BigInt(i), 1).getUint8(0);
        if (!byte) break;
        out[i] = byte;
      }
      out.fill(0, i);
      return dst;
    },
    qsort(start, count, width, compare, _a4, _a5, _a6, _a7, sp) {
      if (count < 2n || !width) return 0n;
      const size = count * width;
      if (size > 0xffffffffn) throw new RangeError('qsort exceeds guest addressable memory');
      const less = (a, b) => BigInt.asIntN(32, invokeNested(compare, start + a * width, sp, start + b * width)) < 0n;
      const swap = (a, b) => {
        const bytes = bytesAt(start, size);
        let i = Number(a * width), j = Number(b * width);
        const end = i + Number(width);
        for (; i < end; ++i, ++j) {
          const tmp = bytes[i];
          bytes[i] = bytes[j];
          bytes[j] = tmp;
        }
      };
      const sift = (root, end) => {
        for (let next = root * 2n + 1n; next < end; next = root * 2n + 1n) {
          if (next + 1n < end && less(next, next + 1n)) ++next;
          if (!less(root, next)) return;
          swap(root, next);
          root = next;
        }
      };
      for (let root = count / 2n; root; ) sift(--root, count);
      for (let end = count - 1n; end; --end) { swap(0n, end); sift(0n, end); }
      return 0n;
    },
    bsearch(key, start, count, width, compare, _a5, _a6, _a7, sp) {
      let low = 0n, high = BigInt.asUintN(64, count);
      while (low < high) {
        const mid = low + ((high - low) >> 1n);
        const ptr = start + mid * width;
        const order = BigInt.asIntN(32, invokeNested(compare, key, sp, ptr));
        if (order === 0n) return ptr;
        if (order < 0n) high = mid;
        else low = mid + 1n;
      }
      return 0n;
    },
    strlcpy(dst, src, size) {
      const length = startup.strlen(src);
      if (size) {
        const copied = length < size ? length : size - 1n;
        if (copied) bytesAt(dst, copied).set(bytesAt(src, copied));
        view(dst + copied, 1).setUint8(0, 0);
      }
      return length;
    },
    strcpy(dst, src) {
      const count = startup.strlen(src) + 1n;
      bytesAt(dst, count).set(bytesAt(src, count));
      return dst;
    },
    strcat(dst, src) {
      startup.strcpy(dst + startup.strlen(dst), src);
      return dst;
    },
    strdup(src) {
      const count = startup.strlen(src) + 1n;
      const dst = reserve(count);
      if (dst) bytesAt(dst, count).set(bytesAt(src, count));
      return dst;
    },
    strlen(ptr) {
      let end = ptr;
      while (view(end, 1).getUint8(0)) ++end;
      return end - ptr;
    },
    strcspn: (ptr, reject) => strSpan(ptr, reject, false),
    strspn: (ptr, accept) => strSpan(ptr, accept, true),
    strtol: (str, end, base) => strInteger(str, end, base, true),
    strtoll: (str, end, base) => strInteger(str, end, base, true),
    strtoll_l: (str, end, base) => strInteger(str, end, base, true),
    strtoul: (str, end, base) => strInteger(str, end, base, false),
    strtoull: (str, end, base) => strInteger(str, end, base, false),
    strtoull_l: (str, end, base) => strInteger(str, end, base, false),
    strchr(ptr, needle) {
      const b = Number(needle & 255n);
      for (let p = ptr;; ++p) {
        const c = view(p, 1).getUint8(0);
        if (c === b) return p;
        if (!c) return 0n;
      }
    },
    strrchr(ptr, needle) {
      const size = startup.strlen(ptr);
      const i = bytesAt(ptr, size + 1n).lastIndexOf(Number(needle & 255n));
      return i < 0 ? 0n : ptr + BigInt(i);
    },
    strstr(haystack, needle) {
      const length = startup.strlen(needle);
      if (!length) return haystack;
      const s = bytesAt(haystack, startup.strlen(haystack));
      const key = bytesAt(needle, length);
      for (let i = s.indexOf(key[0]); i !== -1 && i + key.length <= s.length; i = s.indexOf(key[0], i + 1)) {
        let j = 1;
        while (j < key.length && s[i + j] === key[j]) ++j;
        if (j === key.length) return haystack + BigInt(i);
      }
      return 0n;
    },
    strncmp(a, b, size) {
      for (let i = 0n; i < size; ++i) {
        const lhs = view(a + i, 1).getUint8(0), rhs = view(b + i, 1).getUint8(0);
        if (lhs !== rhs || !lhs) return BigInt(lhs - rhs);
      }
      return 0n;
    },
    strncasecmp(a, b, count) {
      const lower = c => asciiUpper(c) ? c + 32 : c;
      while (count-- > 0n) {
        const lhs = lower(view(a++, 1).getUint8(0)), rhs = lower(view(b++, 1).getUint8(0));
        if (lhs !== rhs || !lhs) return BigInt(lhs - rhs);
      }
      return 0n;
    },
    strcasecmp(a, b) { return startup.strncasecmp(a, b, 0xffffffffffffffffn); },
    strcmp(a, b) {
      for (;;) {
        const lhs = view(a++, 1).getUint8(0), rhs = view(b++, 1).getUint8(0);
        if (lhs !== rhs || !lhs) return BigInt(lhs - rhs);
      }
    },
    memset(dst, value, size) {
      const byte = Number(value & 255n);
      for (let offset = 0n; offset < size;) {
        const count = memoryRun(dst + offset, size - offset);
        bytesAt(dst + offset, count).fill(byte);
        offset += count;
      }
      return dst;
    },
    wcslen(ptr) {
      let p = ptr;
      while (view(p, 4).getUint32(0, true)) p += 4n;
      return (p - ptr) >> 2n;
    },
    wmemchr(ptr, needle, count) {
      const value = Number(BigInt.asUintN(32, needle));
      for (let i = 0n; i < count; ++i, ptr += 4n)
        if (view(ptr, 4).getUint32(0, true) === value) return ptr;
      return 0n;
    },
    wmemcmp(lhs, rhs, count) {
      for (let i = 0n; i < count; ++i, lhs += 4n, rhs += 4n) {
        const a = view(lhs, 4).getUint32(0, true), b = view(rhs, 4).getUint32(0, true);
        if (a !== b) return a < b ? -1n : 1n;
      }
      return 0n;
    },
    memchr(ptr, needle, size) {
      if (!size) return 0n;
      const i = bytesAt(ptr, size).indexOf(Number(needle & 255n));
      return i < 0 ? 0n : ptr + BigInt(i);
    },
    memcmp(lhs, rhs, size) {
      if (!size) return 0n;
      const a = bytesAt(lhs, size), b = bytesAt(rhs, size);
      for (let i = 0; i < a.length; ++i) if (a[i] !== b[i]) return BigInt(a[i] - b[i]);
      return 0n;
    },
    memcpy(dst, src, size) {
      return startup.memmove(dst, src, size);
    },
    memmove(dst, src, size) {
      const backward = dst > src && dst - src < size;
      for (let done = 0n; done < size;) {
        const remaining = size - done;
        const a = backward ? dst + remaining - 1n : dst + done;
        const b = backward ? src + remaining - 1n : src + done;
        const av = memoryRun(a, remaining, backward), bv = memoryRun(b, remaining, backward);
        const count = av < bv ? av : bv;
        const offset = backward ? remaining - count : done;
        bytesAt(dst + offset, count).set(bytesAt(src + offset, count));
        done += count;
      }
      return dst;
    },
    pthread_mutexattr_init(ptr) {
      if (!valid(ptr)) return 22n;
      view(ptr, 4).setUint32(0, 0, true);
      return 0n;
    },
    pthread_mutexattr_settype(ptr, type) {
      if (!valid(ptr) || type < 0n || type > 2n) return 22n;
      view(ptr, 4).setUint32(0, Number(type), true);
      return 0n;
    },
    pthread_mutexattr_destroy(ptr) {
      if (!valid(ptr)) return 22n;
      view(ptr, 4).setUint32(0, 0xffffffff, true);
      return 0n;
    },
    pthread_mutex_init(ptr, attr) {
      if (!valid(ptr) || (attr && !valid(attr))) return 22n;
      const type = attr ? view(attr, 4).getUint32(0, true) : 0;
      if (type > 2) return 22n;
      locks.delete(ptr);
      const mutex = view(ptr, 40);
      for (let i = 0; i < 40; i += 4) mutex.setUint32(i, 0, true);
      mutex.setUint16(0, type << 14, true);
      return 0n;
    },
    pthread_mutex_lock: ptr => mutexLock(ptr, false),
    pthread_mutex_trylock: ptr => mutexLock(ptr, true),
    pthread_mutex_unlock(ptr) {
      const depth = locks.get(ptr);
      if (!depth) return 1n;
      if (depth === 1) locks.delete(ptr);
      else locks.set(ptr, depth - 1);
      return 0n;
    },
    pthread_mutex_destroy(ptr) {
      if (!valid(ptr)) return 22n;
      if (locks.has(ptr)) return 16n;
      view(ptr, 2).setUint16(0, 0xffff, true);
      return 0n;
    },
    pthread_cond_broadcast(ptr) {
      if (!valid(ptr)) return 22n;
      view(ptr, 4);
      return 0n; // No blocked guest threads in this runtime.
    },
  };
  let e;
  const TRAP_NAMES = ['', 'noreturn call returned', 'return address mismatch', 'invalid unwind frame', 'unmatched resume target', 'export entry unwind left set', 'signal handler unwind left set', '', '', '', 'guest brk/udf', 'register jump out of range', 'unaligned vector load', 'unaligned vector store', 'invalid thread stack range', 'setjmp key clobbered', 'bad setjmp frame', 'unaligned atomic slot', 'skin hook return mismatch', 'skin hook resume mismatch', 'api entry stack out of range', 'signal frame below stack', 'callback returned still unwinding', 'invalid thread stack arguments', '', 'thread constructor still unwinding', 'entry returned still unwinding', 'self-recursive dispatch', 'host call recursion'];
  const guestTrap = (kind, pc, a, b) => {
    const name = TRAP_NAMES[kind] ?? `kind ${kind}`;
    const hex = v => (typeof v === 'bigint' ? '0x' + v.toString(16) : String(v));
    throw new Error(`guest trap: ${name} pc=${hex(pc)} a=${hex(a)} b=${hex(b)}`);
  };
  let atexitLogs = 0, importTraces = 0;
  const guestSp = () => guestContext ? new DataView(e.memory.buffer).getBigUint64(guestContext + 248, true) : 0n;
  const hostImports = {
    ...(memory ? {env: {memory}} : {}),
    arm64: {trap: guestTrap, fault(address, size, kind, pc) {
      const reason = ['', 'unresolved data relocation', 'protected guest page', 'unmapped guest address'][kind];
      const target = BigInt.asUintN(64, address).toString(16);
      if (kind === 4) throw new Error(`unhandled AArch64 unwind to 0x${target}, from PC 0x${pc.toString(16)}`);
      if (kind === 5) throw new Error(`AArch64 MTE instruction executed without MTE support, PC 0x${pc.toString(16)}`);
      throw new Error(`${reason} 0x${target} (${size} bytes), ARM64 PC 0x${pc.toString(16)}`);
    }, call(target, ...args) {
      const previous = guestContext;
      guestContext = args.length === 10 ? args.pop() >>> 0 : 0;
      try {
      if (target === 0x7ffb000000000000n) {
        if (options.trace) {
          const cpu = new DataView(e.memory.buffer, guestContext);
          options.trace('checkpoint', args[0], () => [cpu.getBigUint64(19 * 8, true),
            cpu.getFloat32(256 + 8 * 16, true), cpu.getFloat32(256 + 9 * 16, true)]);
        }
        checkThreadAbort();
        // Suspending here lets the handler run on its own activation: the current
        // frame keeps its asyncify buffer while the handler gets a separate one.
        if (signals && (BigInt.asUintN(64, Atomics.load(signals.pending, threadId)) & ~signalMask))
          return Promise.resolve().then(deliverParkedSignals).then(() => 0n);
        return 0n;
      }
      if (target === 0n) {
        const lr = guestContext ? new DataView(e.memory.buffer).getBigUint64(guestContext + 240, true) : 0n;
        throw new Error(`null AArch64 function pointer, LR=0x${lr.toString(16)}`);
      }
      if (importTraces < 24 && target >= 0x7ffe000000000000n) {
        const cpu = guestContext ? new DataView(e.memory.buffer) : null;
        options.onNativeLog?.('warn', `[import] t=0x${target.toString(16)} lr=0x${(cpu ? cpu.getBigUint64(guestContext + 240, true) : 0n).toString(16)} sp=0x${(cpu ? cpu.getBigUint64(guestContext + 248, true) : 0n).toString(16)} ret=0x${(args.length === 9 ? args[8] : 0n).toString(16)}`);
        ++importTraces;
      }
      const fn = callbacks.get(target);
      if (!fn) {
        const name = symbols.get(target) ?? (target >= graphicsTokenBase ?
          graphicsNames[Number(target - graphicsTokenBase)] : undefined);
        const lr = guestContext ? new DataView(e.memory.buffer).getBigUint64(guestContext + 240, true) : 0n;
        options.trace?.(name ?? 'indirect', lr);
        if (name && Object.hasOwn(natives, name)) return natives[name](...args);
        if (name && Object.hasOwn(startup, name)) return startup[name](...args);
        throw new Error(name ? `unimplemented Android import: ${name}` :
          `unresolved AArch64 call at 0x${target.toString(16)}, LR=0x${lr.toString(16)}`);
      }
      return fn(...args);
      } finally { guestContext = previous; }
    }},
  };
  const syncCall = hostImports.arm64.call;
  hostImports.arm64.wait = counted(continuation ? continuation.wrapImport(syncCall) : syncCall);
  if (continuation) hostImports.arm64.call = counted(continuation.wrapImport(syncCall));
  const instance = instantiate ? await instantiate(wasm, hostImports) : new WebAssembly.Instance(module, hostImports);
  e = memory ? {...instance.exports, memory} : instance.exports;
  if (thread) e.__stack_pointer.value = thread.nativeTop;
  if (memory) shared = sharedHeap(memory, e.heap_origin() >>> 0, controls, heap);
  continuation?.attach(e, size => {
    const pointer = reserve(BigInt(size));
    if (!pointer) throw new Error('could not allocate Wasm continuation stack');
    return {pointer, offset: e.guest_address(pointer, size) >>> 0};
  }, release);
  if (!thread) {
    const bytes = ArrayBuffer.isView(image)
      ? new Uint8Array(image.buffer, image.byteOffset, image.byteLength)
      : new Uint8Array(image);
    new Uint8Array(e.memory.buffer).set(bytes, e.image_address() >>> 0);
  }
  const base = e.bridge_base();
  const vm = base;
  const env = base + 8n;
  const vmTable = base + 16n;
  const envTable = base + 80n;
  const view = (addr, size) => new DataView(e.memory.buffer, e.guest_address(addr, size) >>> 0, size);
  if (options.oilHttp) Object.assign(startup, oilConfigImports({
    state: options.oilHttp, reserve, release, view,
    string(ptr) {
      const units = view(ptr + 16n, 4).getUint32(0, true);
      if (units > 512) return '';
      const chars = view(ptr + 20n, units * 2);
      let url = '';
      for (let i = 0; i < units; ++i) {
        const unit = chars.getUint16(i * 2, true);
        if (unit > 0x7f) return ''; // The allowlist contains only ASCII URLs.
        url += String.fromCharCode(unit);
      }
      return url;
    },
  }));
  const word = addr => new Int32Array(e.memory.buffer, e.guest_address(addr, 4) >>> 0, 1);
  const errno = thread ? thread.record + 24n : base + 4032n;
  const setErrno = value => view(errno, 4).setUint32(0, Number(value), true);
  const internDlString = value => {
    let ptr = dlStrings.get(value);
    if (!ptr) {
      const bytes = encode.encode(value);
      const size = BigInt(bytes.length + 1);
      ptr = reserve(size);
      if (!ptr) throw new Error('AArch64 dynamic loader string allocation failed');
      const dest = bytesAt(ptr, size);
      dest.set(bytes);
      dest[bytes.length] = 0;
      dlStrings.set(value, ptr);
    }
    return ptr;
  };
  const invokeNested = (target, arg, sp, second = 0n, third = 0n) => {
    const top = thread?.top ?? base - 80n, low = thread?.low ?? e.guest_stack_base();
    if ((sp & 15n) || sp < low || sp > top)
      throw new Error(`unaligned or out-of-range callback stack: target=0x${target.toString(16)}, sp=0x${sp.toString(16)}, range=0x${low.toString(16)}..0x${top.toString(16)}`);
    return e.invoke_callback(target, arg, second, sp, thread?.low ?? 0n, thread?.top ?? 0n, thread?.tls ?? 0n, third);
  };
  if (memory) Object.assign(startup, makePthreadSync({word, threadId, view, setErrno, monotonicNs,
    waitAsync: continuation?.wait, notify,
    checkAbort() { checkThreadAbort(); deliverSignals(); },
    onBlocked: options.diagnostics ? expected => {
      const lr = new DataView(e.memory.buffer).getBigUint64(guestContext + 240, true);
      options.onNativeLog?.('warn', `[pthread] thread ${threadId}: expected=${expected}, LR=${lr.toString(16)}`);
    } : undefined,
  }));
  else {
    const sync = makePthreadSync({word, threadId, setErrno, monotonicNs, canBlock: false});
    for (const name of Object.keys(sync)) {
      if (name.startsWith('sem_')) startup[name] = sync[name];
    }
  }
  const canWaitForLooper = typeof SharedArrayBuffer === 'function';
  const nativeLooper = createNativeLooper({threadId, storage: signals?.nativeLoopers ??
    (canWaitForLooper ? new Int32Array(new SharedArrayBuffer(5 * 4)) : new Int32Array(5)),
    pipeEvents: assetFds, canWait: canWaitForLooper,
    events: descriptorEvents, interrupted: ioInterrupted,
    invoke: (target, fd, sp, mask, data) => sp ? invokeNested(target, fd, sp, mask, data)
      : e.invoke_native(target, fd, mask, data, 0n, 0n, 0n, 0n, 0n),
    writeInt: (ptr, value) => view(ptr, 4).setInt32(0, value, true), writePtr: (ptr, value) => put(ptr, value)});
  Object.assign(startup, nativeLooper);
  // Android prepares the Activity's main Looper before loading JNI libraries.
  if (options.androidActivity) nativeLooper.ALooper_prepare(0n);
  const bytesAt = (addr, size) => {
    if (size < 0n || size > 0xffffffffn) throw new RangeError('guest byte range exceeds wasm32');
    const n = Number(size);
    return new Uint8Array(e.memory.buffer, e.guest_address(addr, n) >>> 0, n);
  };
  function memoryRun(address, size, backward = false) {
    if (address < mmapBase || address >= mmapLimit) return size;
    const index = Number((address - mmapBase) >> 12n);
    const table = pageTable(), physical = table[index];
    const step = backward ? -1 : 1;
    const within = address & 4095n;
    let length = backward ? within + 1n : 4096n - within;
    if (!physical || physical & 1) return size; // Preserve the guest protection fault.
    for (let page = index + step; length < size && table[page] === physical + (page - index) * 4096; page += step) {
      if (!table[page]) break;
      length += 4096n;
    }
    return length < size ? length : size;
  }
  const readBytes = (addr, size) => {
    if (size < 0n || size > 0xffffffffn) throw new RangeError('guest byte range exceeds wasm32');
    const first = memoryRun(addr, size);
    if (first === size) return bytesAt(addr, size);
    // A contiguous guest mapping can span multiple nonadjacent Wasm allocations.
    const copy = new Uint8Array(Number(size));
    for (let offset = 0n, run = first; offset < size;) {
      copy.set(bytesAt(addr + offset, run), Number(offset));
      offset += run;
      if (offset < size) run = memoryRun(addr + offset, size - offset);
    }
    return copy;
  };
  const get = addr => view(addr, 8).getBigUint64(0, true);
  const put = (addr, val) => view(addr, 8).setBigUint64(0, val, true);
  const streams = base + 2048n;
  const dataSymbols = {__sF: streams, stdin: streams + 456n, stdout: streams + 464n, stderr: streams + 472n};
  if (!thread) {
  for (let fd = 0; fd < 3; ++fd) {
    // Android LP64 FILE uses 152 bytes. _file is the int16 field at offset 18.
    view(streams + BigInt(fd * 152), 152).setInt16(18, fd, true);
    put(streams + BigInt(456 + fd * 8), streams + BigInt(fd * 152));
  }
  for (const [key, record] of Object.entries(imports)) {
    if (!key.startsWith('@')) continue;
    const [name, addend] = record;
    const target = Object.hasOwn(dataSymbols, name) ? dataSymbols[name] :
      ['malloc', 'calloc', 'realloc', 'free', 'memset', 'strdup', 'pthread_create',
       'fputc', 'fread', 'fseek', 'fwrite'].includes(name) && Object.hasOwn(startup, name) ?
        functionTokens.get(name) : undefined;
    if (target === undefined) continue;
    if (!e.bind_data(BigInt(`0x${key.slice(1)}`), target + BigInt(addend)))
      throw new Error(`missing relocation slot ${key} for ${name}`);
  }
  }
  const cstring = (addr, limit = -1, maxBytes = 4096) => {
    const bytes = [];
    if (!addr) throw new Error('null JNI string pointer');
    const end = BigInt(limit >= 0 ? Math.min(limit, maxBytes) : maxBytes);
    for (let i = 0n; i < end; ++i) {
      const c = view(addr + i, 1).getUint8(0);
      if (!c) return decoder.decode(Uint8Array.from(bytes));
      bytes.push(c);
    }
    if (limit >= 0 && limit <= maxBytes) return decoder.decode(Uint8Array.from(bytes));
    throw new Error('unterminated JNI string');
  };
  const internCString = value => {
    let ptr = cStrings.get(value);
    if (ptr) return ptr;
    const payload = encode.encode(value);
    const len = BigInt(payload.length + 1);
    ptr = reserve(len);
    if (!ptr) throw new Error('EGL string allocation failed');
    const dest = bytesAt(ptr, len);
    dest.set(payload);
    dest[payload.length] = 0;
    cStrings.set(value, ptr);
    return ptr;
  };
  const graphicsProc = name => {
    if (!Object.hasOwn(graphicsApi, name)) return 0n;
    return graphicsTokenIds.get(name);
  };
  const egl = createEgl({windows, view, text: internCString, proc: name => graphicsProc(cstring(name)),
    presentEvery: options.presentEvery,
    sharedFences: signals?.eglFences,
    onPresent: options.onPresent});
  const gl = () => {
    const ctx = egl.gl();
    if (!ctx) throw new Error('GLES call without a current EGL context');
    return ctx;
  };
  // Cpu begins with 31 integer registers and SP, then 32 16-byte SIMD slots.
  const f32 = i => {
    if (!guestContext || i < 0 || i > 7) throw new Error(`invalid AArch64 float argument s${i}`);
    return new DataView(e.memory.buffer).getFloat32(guestContext + 256 + i * 16, true);
  };
  const glHost = {gl, view, bytesAt, readBytes, cstring, text: internCString, f32, reserve, release,
    onShaderError: options.onShaderError,
    objectName: object => glesDrawObjectName(gl(), object) ?? glesImageObjectName(gl(), object)};
  const graphicsApi = {
    ...egl.api,
    ...createGlesState(glHost),
    ...createGlesDraw(glHost),
    ...createGlesImages(glHost),
  };
  const graphicsNames = Object.keys(graphicsApi).sort();
  const graphicsTokenIds = new Map(graphicsNames.map((name, i) => [name, graphicsTokenBase + BigInt(i)]));
  Object.assign(startup, graphicsApi);
  const math = {
    acos: Math.acos, asin: Math.asin, atan: Math.atan, atan2: Math.atan2,
    cos: Math.cos, exp: Math.exp, exp2: x => 2 ** x, fmod: (x, y) => x % y,
    remainder(x, y) {
      const d = Math.abs(y);
      const a = Math.abs(x);
      const r = a % d;
      const rest = d - r;
      const value = r > rest || (r === rest && a % (2 * d) >= d) ? r - d : r;
      return x < 0 || Object.is(x, -0) ? -value : value;
    },
    hypot: (x, y) => Math.hypot(x, y), log: Math.log, log10: Math.log10,
    log2: Math.log2, pow: Math.pow, sin: Math.sin, sqrt: Math.sqrt, tan: Math.tan,
  };
  for (const [name, fn] of Object.entries(math)) for (const single of [false, true]) {
    startup[name + (single ? 'f' : '')] = x0 => {
      if (!guestContext) throw new Error('libm call lacks an AArch64 CPU context');
      const registers = new DataView(e.memory.buffer, guestContext + 256, 32);
      if (single) {
        registers.setFloat32(0, fn(registers.getFloat32(0, true), registers.getFloat32(16, true)), true);
        registers.setUint32(4, 0, true);
      } else registers.setFloat64(0, fn(registers.getFloat64(0, true), registers.getFloat64(16, true)), true);
      registers.setBigUint64(8, 0n, true);
      return x0;
    };
  }
  for (const single of [false, true]) {
    startup[single ? 'modff' : 'modf'] = integral => {
      const registers = new DataView(e.memory.buffer, guestContext + 256, 16);
      const getter = single ? 'getFloat32' : 'getFloat64', setter = single ? 'setFloat32' : 'setFloat64';
      const value = registers[getter](0, true), whole = Math.trunc(value);
      const fraction = !Number.isFinite(value) || value === whole
        ? Number.isNaN(value) ? NaN : value < 0 || Object.is(value, -0) ? -0 : 0
        : value - whole;
      view(integral, single ? 4 : 8)[setter](0, whole, true);
      registers.setBigUint64(0, 0n, true);
      registers.setBigUint64(8, 0n, true);
      registers[setter](0, fraction, true);
      return integral;
    };
  }
  for (const single of [false, true]) {
    const scale = exp => {
      const registers = new DataView(e.memory.buffer, guestContext + 256, 16);
      let value = single ? registers.getFloat32(0, true) : registers.getFloat64(0, true);
      let n = Number(BigInt.asIntN(32, exp));
      if (value && Number.isFinite(value)) {
        n = Math.max(-2200, Math.min(2200, n));
        while (n > 1023) { value *= 2 ** 1023; n -= 1023; }
        while (n < -1022) { value *= 2 ** -969; n += 969; }
        value *= 2 ** n;
      }
      registers.setBigUint64(0, 0n, true);
      registers.setBigUint64(8, 0n, true);
      if (single) registers.setFloat32(0, value, true);
      else registers.setFloat64(0, value, true);
      return exp;
    };
    startup[single ? 'ldexpf' : 'ldexp'] = scale;
    startup[single ? 'scalbnf' : 'scalbn'] = scale;
  }
  const bind = (owner, table, index, callback) => {
    const token = TOKEN_BASE + BigInt((owner === vm ? 256 : 1) + index);
    callbacks.set(token, (self, ...args) => {
      if (self !== owner) throw new Error(`invalid JNI receiver for slot ${index}`);
      return callback(...args);
    });
    if (!thread) put(table + BigInt(index * 8), token);
  };
  if (!thread) { put(vm, vmTable); put(env, envTable); }
  // JNI references are opaque, not addresses in the guest's 32-bit linear memory.
  let handle = 0x100000000n;
  const allocateHandle = () => {
    const result = javaHeap?.next ?? handle;
    if (result >= TOKEN_BASE) throw new Error('JNI handle space exhausted');
    if (javaHeap?.next !== undefined) javaHeap.next += 8n;
    else handle += 8n;
    return result;
  };
  const systemClasses = ['java/lang/Object', 'java/lang/Class', 'java/lang/ClassLoader',
    'java/lang/String', 'java/lang/StringBuilder', 'android/content/Context',
    'android/content/Intent', 'android/os/Bundle', 'android/app/Activity',
    'android/content/ServiceConnection',
    'android/app/NativeActivity', 'android/view/WindowManager',
    'android/content/pm/ApplicationInfo', 'java/io/File', '[Ljava/io/File;',
    'android/hardware/display/DisplayManager', 'android/view/Display', '[Landroid/view/Display;',
    'android/view/Display$Mode', '[Landroid/view/Display$Mode;',
    'android/media/AudioManager',
    'android/media/AudioDeviceInfo', '[Landroid/media/AudioDeviceInfo;',
    'android/os/Vibrator',
    'android/content/res/Resources',
    'java/nio/ByteBuffer',
    'android/content/pm/PackageManager', 'android/content/pm/PackageInfo', 'android/content/pm/PackageItemInfo',
    'android/content/pm/PackageManager$NameNotFoundException',
    'java/util/List',
    'android/content/SharedPreferences', 'android/content/SharedPreferences$Editor',
    'java/util/Map', 'java/util/Map$Entry', 'java/util/Set', 'java/util/Iterator', 'java/lang/Integer',
    'java/lang/Float',
    'android/content/res/AssetManager', 'android/content/res/AssetManager$AssetInputStream',
    'android/content/ContentResolver', 'android/provider/Settings$Secure',
    'android/os/Process', 'android/os/Environment', 'android/location/LocationListener',
    'android/view/View$OnSystemUiVisibilityChangeListener', 'android/view/View$OnLayoutChangeListener',
    'android/util/DisplayMetrics', 'android/net/Uri', 'android/content/pm/ActivityInfo',
    'android/hardware/display/DisplayManager$DisplayListener', 'android/view/InputDevice',
    'android/hardware/input/InputManager$InputDeviceListener', 'android/media/MediaRouter', '[I',
    'android/view/InputEvent', 'android/view/MotionEvent', 'android/view/KeyEvent',
    'android/media/AudioManager$OnAudioFocusChangeListener',
    'android/os/Build', 'android/os/Build$VERSION',
    'java/lang/System', 'java/lang/Long', 'java/lang/Boolean', 'java/lang/Thread', 'java/lang/Runnable',
    'java/lang/reflect/Method', '[Ljava/lang/Object;', '[Ljava/lang/Class;',
    'java/lang/reflect/Field', 'java/lang/reflect/Constructor', 'java/lang/Throwable',
    'java/lang/NoSuchFieldError', 'android/util/Log', 'java/util/Locale',
    'java/lang/NoSuchMethodError', 'java/util/ArrayList',
    'java/lang/ClassCastException',
    'android/os/HandlerThread', 'android/os/Looper', 'android/os/Handler', 'android/os/Handler$Callback',
    'android/os/Message', 'android/view/Choreographer', 'android/view/Choreographer$FrameCallback',
    'bitter/jnibridge/JNIBridge', 'bitter/jnibridge/JNIBridge$InterfaceProxy',
    'java/util/Scanner', 'java/io/InputStream', 'java/io/FileNotFoundException',
    'java/io/IOException',
    'java/util/NoSuchElementException', 'java/lang/NoClassDefFoundError'];
  const mobileAds = 'com/google/android/gms/ads/MobileAds';
  const adsInit = 'com/google/android/gms/ads/initialization/';
  const adsInitListener = adsInit + 'OnInitializationCompleteListener';
  const adsInitStatus = adsInit + 'InitializationStatus';
  const adSize = 'com/google/android/gms/ads/AdSize';
  const adRequest = 'com/google/android/gms/ads/AdRequest';
  const adRequestBuilder = adRequest + '$Builder';
  const adError = 'com/google/android/gms/ads/LoadAdError';
  if (classNames.includes(mobileAds))
    systemClasses.push(adsInitListener, adsInitStatus, adSize, adRequest, adRequestBuilder, adError);
  for (const name of new Set([...classNames, ...systemClasses])) {
    const ref = handle;
    handle += 8n;
    classes.set(name, ref);
    names.set(ref, name);
  }
  // Class handles are deterministic across instances; object handles must
  // instead be unique across all JNI environments sharing a Java heap.
  if (javaHeap) javaHeap.next ??= handle + 32n; // Reserve four deterministic primitive array classes.
  const freeObjectHandles = [];
  const dropObject = ref => {
    if (objects.delete(ref)) freeObjectHandles.push(ref);
  };
  const javaObject = (name, value) => {
    const clazz = classes.get(name);
    if (!clazz) throw new Error(`unknown object class: ${name}`);
    return {clazz, value};
  };
  const localObject = object => {
    const ref = freeObjectHandles.pop() ?? allocateHandle();
    objects.set(ref, object);
    localFrames.at(-1)?.add(ref);
    return ref;
  };
  const newObject = (name, value) => localObject(javaObject(name, value));
  const loader = newObject('java/lang/ClassLoader');
  const intent = newObject('android/content/Intent');
  const assetManager = newObject('android/content/res/AssetManager');
  const appResources = newObject('android/content/res/Resources');
  const contentResolver = newObject('android/content/ContentResolver');
  const applicationInfo = newObject('android/content/pm/ApplicationInfo');
  const instanceFields = new Map();
  const packageManager = newObject('android/content/pm/PackageManager');
  const packageInfo = newObject('android/content/pm/PackageInfo');
  const displayManager = newObject('android/hardware/display/DisplayManager', {listeners: new Set()});
  const audioManager = newObject('android/media/AudioManager');
  const vibrator = newObject('android/os/Vibrator');
  const fmodClass = 'org/fmod/FMODAudioDevice';
  const directBufferClass = 'java/nio/ByteBuffer';
  const stopAudio = state => {
    state.running = false;
    state.restart = false;
    state.port?.postMessage({type: 'quit'});
    clearTimeout(state.timer);
    if (state.buffer) {
      release(state.buffer.address);
      dropObject(state.buffer.ref);
      state.buffer = null;
    }
  };
  const startAudio = (receiver, state) => {
    const native = methods.get(fmodClass);
    const {info = native?.get('fmodGetInfo(I)I'),
      mix = native?.get('fmodProcess(Ljava/nio/ByteBuffer;)I'), onPcm, onError} = options.fmod ?? {};
    if (!info || !mix || !onPcm || !onError) throw new Error('FMOD PCM backend is not configured');
    if (state.port) {
      if (!state.running) state.restart = true;
      return;
    }
    if (shared && !thread) {
      const port = startup.spawnThread(0n, 0n, 0n, 0n, {audio: {info, mix}}, data => {
        if (data.exited) {
          const restart = state.restart;
          state.port = null;
          stopAudio(state);
          if (restart) startAudio(receiver, state);
        }
      });
      if (typeof port === 'bigint') throw new Error(`could not start FMOD worker: ${port}`);
      state.port = port;
      state.running = true;
      return;
    }
    pumpAudio(receiver, state, info, mix, onPcm, onError);
  };
  const pumpAudio = (receiver, state, info, mix, onPcm, onError) => {
    const invoke = (target, arg) => thread
      ? e.invoke_jni_thread(target, thread.low, thread.top, thread.tls, env, receiver, arg, 0n, 0n, 0n, 0n, 0n)
      : e.invoke_native(target, env, receiver, arg, 0n, 0n, 0n, 0n, 0n);
    const ask = index => Number(BigInt.asIntN(32, invoke(info, BigInt(index))));
    stopAudio(state);
    state.running = true;
    let deadline = performance.now();
    const pump = () => {
      if (!state.running) return;
      try {
        if (ask(3) !== 1) {
          deadline = performance.now();
          state.timer = setTimeout(pump, 10);
          return;
        }
        if (!state.buffer) {
          const rate = ask(0), frames = ask(1), channels = ask(4);
          if (rate < 8000 || rate > 192000 || frames <= 0 || frames > 8192 || channels < 1 || channels > 2)
            throw new Error(`unsupported FMOD PCM format: ${rate} Hz, ${frames} frames, ${channels} channels`);
          const size = BigInt(frames * channels * 2);
          const address = reserve(size);
          if (!address) throw new Error('could not allocate the FMOD PCM buffer');
          const ref = newObject(directBufferClass, {address, size});
          state.buffer = {rate, frames, channels, address, ref, size};
        }
        const {ref, address, size, rate, frames, channels} = state.buffer;
        const frameMs = frames * 1000 / rate;
        // Catch up in one event-loop turn: chained zero-delay timers are clamped.
        const now = performance.now();
        deadline = Math.max(deadline, now - 120);
        for (let i = 0; i < 4; ++i) {
          if (BigInt.asIntN(32, invoke(mix, ref)) !== 0n) throw new Error('FMOD native mixer failed');
          onPcm(bytesAt(address, size).slice().buffer, rate, frames, channels);
          deadline += frameMs;
          const current = performance.now();
          if (deadline > current || current - now >= 8) break;
        }
        state.timer = setTimeout(pump, Math.max(0, deadline - performance.now()));
      } catch (error) {
        stopAudio(state);
        onError(error);
      }
    };
    state.timer = setTimeout(pump, 0);
  };
  const missingMembers = new Set();
  const jniUnavailable = (type, member) => {
    exception ??= javaObject(type, member);
    const key = `${type}: ${member}`;
    if (!missingMembers.has(key)) {
      missingMembers.add(key);
      options.onNativeLog?.('warn', `[jni unavailable] ${key}`);
    }
    return 0n;
  };
  const primaryDisplay = newObject('android/view/Display');
  const primaryDisplayMode = newObject('android/view/Display$Mode');
  const windowManager = newObject('android/view/WindowManager');
  const preferenceFiles = new Map();
  let requestedOrientation = -1n;
  const swappyCallback = 'com/google/androidgamesdk/ChoreographerCallback';
  const motionClass = 'android/view/MotionEvent';
  const inputClass = 'android/view/InputEvent';
  let swappyLoop;
  const constructObject = (clazz, method, args) => {
    const entry = methodRefs.get(method);
    const name = names.get(clazz);
    if (options.verboseNativeLog && name && /Handler|Looper/.test(name))
      options.onNativeLog?.('warn', `[jni] new ${name}${entry?.sig} ${args.slice(0, 2).join(',')}`);
    if (entry?.owner === name && entry.name === '<init>') {
      const {sig} = entry;
      if ((name === 'java/lang/Object' || name === 'java/lang/String') && sig === '()V')
        return newObject(name, name === 'java/lang/String' ? '' : undefined);
      if (name === consentBuilder && sig === '()V') return newObject(name, {});
      if (name === 'android/content/Intent' && sig === '(Ljava/lang/String;)V')
        return newObject(name, {action: args[0] ? javaString(args[0]) : null, categories: new Set(), flags: 0n});
      if (name === 'android/os/Bundle' && sig === '()V') return newObject(name, new Map());
      if (name === debugBuilder && args.length === 1 && args[0] === currentActivity) return newObject(name, {});
      const thinkUpIface = thinkUpHelpers.get(name);
      if (thinkUpIface && sig === `(L${thinkUpIface};)V`) {
        const listener = objects.get(promoteWeak(args[0]))?.value;
        if (listener?.interface === classes.get(thinkUpIface)) return newObject(name, {listener});
      }
      if ((name === interstitial || name === banner) && args.length === 2 && args[0] === currentActivity) {
        const listener = objects.get(promoteWeak(args[1]))?.value;
        if (listener?.interface === classes.get(name === banner ? bannerCallback : interstitialCallback))
          return newObject(name, {listener, destroyed: false});
      }
      if (name === adRequestBuilder && sig === '()V') return newObject(name, {});
      if (name === adSize && sig === '(II)V') return newObject(name, {width: args[0], height: args[1]});
      if (name === swappyCallback && sig === '(J)V') {
        const target = methods.get(name)?.get('nOnChoreographer(JJ)V');
        if (!target) throw new Error('Swappy nOnChoreographer(JJ)V is not registered');
        const port = startup.spawnThread(0n, 0n, 0n, 0n, {target, swappyPeer: args[0]});
        if (typeof port === 'bigint') throw new Error(`could not start Swappy Choreographer: ${port}`);
        return newObject(name, {port});
      }
      if (name === 'java/lang/Boolean' && sig === '(Z)V')
        return newObject(name, BigInt.asUintN(8, args[0]) ? 1n : 0n);
      if (name === 'android/util/DisplayMetrics' && sig === '()V')
        return newObject(name, {widthPixels: 0n, heightPixels: 0n, densityDpi: 160n});
      if (name === 'android/os/Handler' && sig === '(Landroid/os/Looper;)V')
        return newObject(name, {port: objects.get(args[0])?.value?.port, callback: 0n});
      if (name === 'android/os/HandlerThread' && ['(Ljava/lang/String;)V', '(Ljava/lang/String;I)V'].includes(sig))
        return newObject(name, {looper: 0n});
      if (name === 'android/os/Handler' && sig === '(Landroid/os/Looper;Landroid/os/Handler$Callback;)V')
        return newObject(name, {port: objects.get(args[0])?.value?.port, callback: args[1]});
      if (name === 'android/os/Handler' && sig === '()V')
        return newObject(name, {port: null, callback: 0n});
      if (name === 'org/fmod/FMODAudioDevice' && entry.sig === '()V')
        return newObject(name, {generation: 0, running: false});
      if (name === 'java/lang/StringBuilder' && entry.sig === '()V') return newObject(name, '');
      if (name === 'java/lang/String' && entry.sig === '([BLjava/lang/String;)V') {
        const charset = javaString(args[1]);
        return newObject(name, new TextDecoder(charset, {ignoreBOM: true}).decode(byteArray(args[0])));
      }
      if (name === 'java/util/Scanner' && entry.sig === '(Ljava/io/InputStream;Ljava/lang/String;)V') {
        const stream = objects.get(args[0]);
        if (stream?.clazz !== classes.get('android/content/res/AssetManager$AssetInputStream') || javaString(args[1]) !== 'UTF-8')
          throw new Error('unsupported Scanner source or charset');
        return newObject(name, {stream: stream.value, delimiter: false, consumed: false});
      }
    }
    return jniUnavailable('java/lang/NoSuchMethodError', `${name}.<init>${entry?.sig ?? ''}`);
  };
  const methodRefs = createJniMethodTable({heap, reserve, release, view, threaded: Boolean(memory),
    heads: options.methodHeads});
  const methodId = (owner, name, signature, isStatic) =>
    methodRefs.intern(owner, name, signature.replaceAll('.', '/'), isStatic);
  const reflectionHelper = 'com/unity3d/player/ReflectionHelper';
  const interstitial = 'com/google/unity/ads/Interstitial';
  const interstitialCallback = 'com/google/unity/ads/UnityInterstitialAdCallback';
  const banner = 'com/google/unity/ads/Banner';
  const bannerCallback = 'com/google/unity/ads/UnityAdListener';
  const ump = 'com/google/android/ump/';
  const consentClass = ump + 'ConsentInformation';
  const consentParams = ump + 'ConsentRequestParameters';
  const consentBuilder = consentParams + '$Builder';
  const debugSettings = ump + 'ConsentDebugSettings';
  const debugBuilder = debugSettings + '$Builder';
  const formErrorClass = ump + 'FormError';
  const playGames = 'com/google/android/gms/games/';
  const gamesTask = 'com/google/android/gms/tasks/Task';
  const billing = 'com/android/billingclient/api/';
  const billingClient = billing + 'BillingClient', billingResult = billing + 'BillingResult';
  const billingMessage = 'Google Play Billing is unavailable in this browser';
  const thinkUpInit = 'com/thinkup/unitybridge/sdkinit/';
  const thinkUpAds = 'com/thinkup/unitybridge/interstitial/';
  const thinkUpHelpers = new Map([
    [thinkUpInit + 'SDKInitHelper', thinkUpInit + 'SDKInitListener'],
    [thinkUpAds + 'InterstitialAutoAdHelper', thinkUpAds + 'InterstitialListener'],
    [thinkUpAds + 'InterstitialHelper', thinkUpAds + 'InterstitialListener'],
  ]);
  const thinkUpUnavailable = 'ThinkUp Android ads are unavailable in this browser';
  const thinkUpSetup = new Set(['setDebugLogOpen(Z)V', 'setChannel(Ljava/lang/String;)V',
    'setSubChannel(Ljava/lang/String;)V', 'setGDPRLevel(I)V', 'setSDKArea(I)V',
    'initCustomMap(Ljava/lang/String;)V', 'initPlacementCustomMap(Ljava/lang/String;Ljava/lang/String;)V']);
  const reflectionInvoke = 'nativeProxyInvoke(JLjava/lang/String;[Ljava/lang/Object;)Ljava/lang/Object;';
  const deliverReflectionCallback = ({peer, methodName, argClass, argValue, extraClass}) => {
    const frame = new Set();
    localFrames.push(frame);
    try {
      const target = methods.get(reflectionHelper)?.get(reflectionInvoke);
      if (!target) throw new Error(`JNI ReflectionHelper nativeProxyInvoke is not registered for ${methodName}`);
      const method = newObject('java/lang/String', methodName);
      const values = argClass === 'java/lang/String' && Array.isArray(argValue)
        ? argValue.map(value => newObject(argClass, value)) : [newObject(argClass, argValue)];
      if (extraClass) values.push(newObject(extraClass, extraClass === 'java/lang/String' ? '' : []));
      const args = newObject('[Ljava/lang/Object;', values);
      e.invoke_native(target, env, classes.get(reflectionHelper), peer, method, args, 0n, 0n, 0n);
    } catch (error) {
      options.onNativeLog?.('error', error.stack ?? String(error));
    } finally {
      localFrames.pop();
      for (const ref of frame) if (!globalRefs.has(ref)) dropObject(ref);
    }
  };
  const scheduleReflectionCallback = (listener, iface, methodName, argClass, argValue, extraClass) =>
    scheduleProxyCallback(objects.get(promoteWeak(listener))?.value, iface, methodName, argClass, argValue, extraClass);
  const scheduleProxyCallback = (proxy, iface, methodName, argClass, argValue, extraClass) => {
    const peer = proxy?.reflectionPeer;
    if (!peer || proxy.interface !== classes.get(iface))
      throw new Error(`invalid JNI proxy callback ${iface}.${methodName}`);
    const callback = {peer, methodName, argClass, argValue, extraClass};
    if (thread) options.postReflectionCallback(callback);
    else queueMicrotask(() => deliverReflectionCallback(callback));
  };
  const lookupMethod = (clazz, name, sig, isStatic) => {
    const owner = names.get(clazz), member = cstring(name), descriptor = cstring(sig);
    return owner ? methodId(owner, member, descriptor, isStatic) :
      jniUnavailable('java/lang/NoSuchMethodError', `${member}${descriptor} (no declaring class)`);
  };
  const bridge = 'bitter/jnibridge/JNIBridge';
  const proxyClass = `${bridge}$InterfaceProxy`;
  const proxyInvoke = 'invoke(JLjava/lang/Class;Ljava/lang/reflect/Method;[Ljava/lang/Object;)Ljava/lang/Object;';
  const createJavaLooper = () => {
    const target = methods.get(bridge)?.get(proxyInvoke);
    if (!target) throw new Error('JNIBridge.invoke is not registered');
    if (!shared) {
      // Java callbacks run on the host event loop, after the current guest
      // invocation unwinds. This is not a replacement for native pthreads.
      let closed = false;
      const tasks = new Set();
      const context = makeJavaLooper(target, error => {
        quit();
        if (options.onJavaLooperError) options.onJavaLooperError(error);
        else throw error;
      });
      function quit() {
        closed = true;
        for (const timer of tasks) clearTimeout(timer);
        tasks.clear();
        context.close();
      }
      return {postMessage(data) {
        if (closed) return false;
        if (data.type === 'quit') { quit(); return true; }
        const timer = setTimeout(() => {
          tasks.delete(timer);
          context.deliver(data.type, data.peer, data.value);
        }, data.delay);
        tasks.add(timer);
        return true;
      }};
    }
    const port = startup.spawnThread(0n, 0n, 0n, 0n, {target});
    if (typeof port === 'bigint') throw new Error(`could not start Java Looper: ${port}`);
    return port;
  };
  let activityPort;
  const assetDeliveryClasses = new Set(['com/unity3d/player/PlayAssetDeliveryUnityWrapper',
    'com/unity3d/player/AssetPackManagerWrapper']);
  const assetDelivery = new Map();
  let mainLooper;
  const postJava = (port, type, proxy, value, delay = 0) => {
    const peer = objects.get(proxy)?.value?.peer;
    if (!peer || !port) return false;
    if (options.verboseNativeLog) options.onNativeLog?.('warn', `[jni] post ${type}: ${proxy}, peer=${peer}, port=${!!port}`);
    if (!shared) return port.postMessage({type, peer, value, delay});
    const proxies = [];
    for (const [ref, obj] of objects)
      if (obj.clazz === classes.get(proxyClass) && obj.value.peer) proxies.push([ref, obj.value.peer]);
    port.postMessage({type, peer, value, delay, proxies});
    return true;
  };
  const callObject = (receiver, method, args, nonvirtual = false) => {
    const record = methodRefs.get(method);
    if (!record) throw new Error('invalid JNI method ID');
    const {owner, name, sig, isStatic} = record;
    if (!isStatic && owner === swappyCallback && sig === '()V') {
      if (receiver === swappyLoop?.receiver && name === 'postFrameCallback') {
        swappyLoop.schedule();
        return 0n;
      }
      const port = objects.get(receiver)?.value?.port;
      if (port && (name === 'postFrameCallback' || name === 'terminate')) {
        port.postMessage({type: name === 'terminate' ? 'quit' : 'frame', receiver});
        return 0n;
      }
    }
    if (options.verboseNativeLog && /Handler|Looper|Thread|JNIBridge|Message|ReflectionHelper|Choreographer|android\/content|java\/io\/File/.test(owner))
      options.onNativeLog?.('warn', `[jni] ${owner}.${name}${sig} ${args.slice(0, 3).join(',')}`);
    const object = objects.get(receiver);
    if (!isStatic && owner === 'android/os/Bundle' && object?.clazz === classes.get(owner)) {
      if (name === 'putString' && sig === '(Ljava/lang/String;Ljava/lang/String;)V') {
        object.value.set(javaString(args[0]), args[1] ? javaString(args[1]) : null);
        return 0n;
      }
      if ((name === 'putBoolean' && sig === '(Ljava/lang/String;Z)V') ||
          (name === 'putInt' && sig === '(Ljava/lang/String;I)V')) {
        object.value.set(javaString(args[0]), args[1]);
        return 0n;
      }
    }
    if (!isStatic && thinkUpHelpers.has(owner) && object?.clazz === classes.get(owner)) {
      const iface = thinkUpHelpers.get(owner);
      const notify = (method, values) =>
        scheduleProxyCallback(object.value.listener, iface, method, 'java/lang/String', values);
      if (owner === thinkUpInit + 'SDKInitHelper') {
        if (name === 'initAppliction' && sig === '(Ljava/lang/String;Ljava/lang/String;)V') {
          notify('initSDKError', ['-1', thinkUpUnavailable]);
          return 0n;
        }
        if (thinkUpSetup.has(name + sig)) return 0n; // No Android SDK to configure.
      } else {
        const auto = owner === thinkUpAds + 'InterstitialAutoAdHelper';
        const placementSig = auto ? 'Ljava/lang/String;' : '';
        if (name === 'isAdReady' && sig === `(${placementSig})Z`) return 0n;
        if (name === 'getValidAdCaches' && sig === `(${placementSig})Ljava/lang/String;`)
          return newObject('java/lang/String', '[]');
        if (name === 'checkAdStatus' && sig === `(${placementSig})Ljava/lang/String;`)
          return newObject('java/lang/String', '{"isReady":false,"isLoading":false}');
        if (auto && name === 'addPlacementIds' && sig === '(Ljava/lang/String;)V') return 0n;
        if (!auto && name === 'initInterstitial' && sig === '(Ljava/lang/String;)V') {
          object.value.placement = javaString(args[0]);
          return 0n;
        }
        if (!auto && name === 'loadInterstitialAd' && sig === '(Ljava/lang/String;)V') {
          notify('onInterstitialAdLoadFail', [object.value.placement ?? '', '-1', thinkUpUnavailable]);
          return 0n;
        }
        if ((name === 'removePlacementIds' && sig === '(Ljava/lang/String;)V') ||
            (['entryAdScenario', 'setAdExtraData'].includes(name) && sig === '(Ljava/lang/String;Ljava/lang/String;)V'))
          return 0n;
        if (name === 'show' && sig === '(Ljava/lang/String;Ljava/lang/String;)V') {
          notify('onInterstitialAdVideoError', [javaString(args[0]), '-1', thinkUpUnavailable]);
          return 0n;
        }
      }
    }
    if (isStatic && owner === 'com/unity3d/ads/UnityAds') {
      if (sig === '()Z' && ['isInitialized', 'isSupported', 'isReady'].includes(name)) return 0n;
      if (sig === '(Ljava/lang/String;)Z' && name === 'isReady') return 0n;
    }
    if (isStatic && (owner === mobileAds || owner === 'com/google/unity/ads/UnityMobileAds')) {
      if (name === 'initialize' && sig.endsWith(')V') && args[0] === currentActivity) {
        const rest = sig.slice(sig.indexOf(';') + 1, -2);
        if (rest === `L${adsInitListener};`) {
          if (args[1]) scheduleReflectionCallback(args[1], adsInitListener, 'onInitializationComplete', adsInitStatus);
          return 0n;
        }
        // Before the listener overload, this method took an app ID and
        // optional settings. There is no Android ad adapter on this host.
        if (rest === '' || rest === 'Ljava/lang/String;' ||
            rest === 'Ljava/lang/String;Lcom/google/android/gms/ads/MobileAds$Settings;') return 0n;
      }
      if (name === 'setPlugin' && sig === '(Ljava/lang/String;)V') return 0n;
    }
    if (!isStatic && owner === adsInitStatus && object?.clazz === classes.get(owner) &&
        name === 'getAdapterStatusMap' && sig.startsWith('()L'))
      return newObject('java/util/Map', new Map()); // No Android ad adapters initialized.
    if (!isStatic && owner === adRequestBuilder && object?.clazz === classes.get(owner)) {
      if (['setRequestAgent', 'addKeyword', 'addNetworkExtrasBundle', 'setPlacementId'].includes(name) && sig.endsWith(';')) {
        object.value[name] = args.slice(0, argumentTypes(method).length);
        return receiver;
      }
      if (name === 'build' && sig.startsWith('()L')) return newObject(adRequest);
    }
    if (isStatic && owner === adSize && name === 'getCurrentOrientationAnchoredAdaptiveBannerAdSize' &&
        sig.endsWith(';') && args[0] === currentActivity)
      return newObject(adSize, {width: args[1], height: 0n}); // No banner container on this host.
    if (!isStatic && (owner === interstitial || owner === banner) && object?.clazz === classes.get(owner)) {
      const ad = object.value;
      if (owner === banner) {
        if (name === 'create' && sig.endsWith(')V') && args.length >= 3) {
          ad.unit = javaString(args[0]);
          return 0n;
        }
        if ((name === 'isVisible' || name === 'isCollapsible') && sig === '()Z') return 0n;
        if ((name === 'getHeightInPixels' || name === 'getWidthInPixels') && sig === '()F') return 0;
        if ((name === 'hide' || name === 'show') && sig === '()V') return 0n; // No banner was displayed.
        if (name === 'setPosition' && (sig === '(I)V' || sig === '(II)V')) { ad.position = args.slice(0, args.length); return 0n; }
      }
      if (name === 'destroy' && sig === '()V') { ad.destroyed = true; ad.listener = null; return 0n; }
      if (name === 'isAdAvailable' && sig === '(Ljava/lang/String;)Z') return 0n;
      if (name === 'getAdUnitId' && sig === '()Ljava/lang/String;')
        return ad.unit ? newObject('java/lang/String', ad.unit) : 0n;
      if (name === 'setPlacementId' && sig === '(J)V') { ad.placement = args[0]; return 0n; }
      if (name === 'getPlacementId' && sig === '()J') return ad.placement ?? 0n;
      if (name === 'getResponseInfo' && sig.startsWith('()L')) return 0n;
      if ((name === 'loadAd' || name === 'pollAd') && sig.endsWith(')V') && args.length) {
        if (owner !== banner) ad.unit = javaString(args[0]);
        if (ad.destroyed) return 0n;
        if (!classes.has(adError)) return jniUnavailable('java/lang/NoClassDefFoundError', adError);
        scheduleProxyCallback(ad.listener, owner === banner ? bannerCallback : interstitialCallback,
          owner === banner ? 'onAdFailedToLoad' : 'onInterstitialAdFailedToLoad',
          adError, {adsUnavailable: true});
        return 0n;
      }
      if (name === 'show' && sig === '()V')
        return jniUnavailable('java/lang/NoSuchMethodError', `${owner}.show: no ad is available`);
    }
    if (!isStatic && object?.value?.adsUnavailable) {
      if (name === 'getCode' && sig === '()I') return 3n; // No fill.
      if ((name === 'getMessage' || name === 'toString') && sig === '()Ljava/lang/String;')
        return newObject('java/lang/String', 'Android ads are unavailable in this browser');
      if (name === 'getDomain' && sig === '()Ljava/lang/String;') return newObject('java/lang/String', 'com.google.android.gms.ads');
      if ((name === 'getCause' || name === 'getResponseInfo') && sig.startsWith('()L')) return 0n;
    }
    if (owner.startsWith(billing)) {
      const result = () => newObject(billingResult);
      const builder = owner.endsWith('$Builder');
      if (isStatic && name === 'newBuilder' && (owner === billingClient
          ? args.length === 1 && args[0] === currentActivity
          : ['SkuDetailsParams', 'QueryPurchasesParams', 'QueryProductDetailsParams',
             'BillingFlowParams', 'BillingFlowParams$SubscriptionUpdateParams', 'ConsumeParams',
             'AcknowledgePurchaseParams', 'PendingPurchasesParams'].some(type => owner === billing + type) && !args.length))
        return newObject(owner + '$Builder', new Map());
      if (!isStatic && object?.clazz === classes.get(owner)) {
        if (builder && object.value instanceof Map) {
          const setters = ['setListener', 'enablePendingPurchases', 'setSkuType', 'setType', 'setSkusList',
            'setProductType', 'setProductList', 'setSkuDetails', 'setOldPurchaseToken', 'setPurchaseToken',
            'setReplaceSkusProrationMode', 'setSubscriptionUpdateParams', 'setObfuscatedAccountId',
            'setObfuscatedProfileId', 'enableOneTimeProducts', 'enablePrepaidPlans'];
          if (setters.includes(name)) { object.value.set(name, args[0] ?? true); return receiver; }
          if (name === 'build' && !args.length) return newObject(owner.slice(0, -8), new Map(object.value));
        }
        if (owner === billingResult) {
          if (name === 'getResponseCode' && sig === '()I') return 3n;
          if (name === 'getDebugMessage' && sig === '()Ljava/lang/String;') return newObject('java/lang/String', billingMessage);
        }
        if (owner === billingClient) {
          if (name === 'getConnectionState' && sig === '()I') return object.value.closed ? 3n : 0n;
          if (name === 'isReady' && sig === '()Z') return 0n;
          if (name === 'endConnection' && sig === '()V') { object.value.closed = true; return 0n; }
          if (name === 'startConnection' && sig.endsWith(')V') && args.length === 1) {
            scheduleReflectionCallback(args[0], billing + 'BillingClientStateListener', 'onBillingSetupFinished', billingResult);
            options.onNativeLog?.('info', '[billing] queued onBillingSetupFinished: BILLING_UNAVAILABLE (3)');
            return 0n;
          }
          if ((name === 'launchBillingFlow' || name === 'isFeatureSupported') && sig.endsWith(';')) return result();
          const failures = {
            queryPurchasesAsync: ['PurchasesResponseListener', 'onQueryPurchasesResponse', 'java/util/ArrayList'],
            querySkuDetailsAsync: ['SkuDetailsResponseListener', 'onSkuDetailsResponse', 'java/util/ArrayList'],
            queryProductDetailsAsync: ['ProductDetailsResponseListener', 'onProductDetailsResponse', 'java/util/ArrayList'],
            acknowledgePurchase: ['AcknowledgePurchaseResponseListener', 'onAcknowledgePurchaseResponse'],
            consumeAsync: ['ConsumeResponseListener', 'onConsumeResponse', 'java/lang/String'],
          };
          if (Object.hasOwn(failures, name) && sig.endsWith(')V') && args.length === 2) {
            const [iface, callback, extra] = failures[name];
            scheduleReflectionCallback(args[1], billing + iface, callback, billingResult, undefined, extra);
            return 0n;
          }
        }
      }
    }
    if (!isStatic && owner === 'java/lang/Class' && names.has(receiver) && sig === '()Z') {
      if (name === 'isArray') return BigInt(names.get(receiver).startsWith('['));
      if (name === 'isPrimitive') return BigInt(/^(?:boolean|byte|char|short|int|long|float|double|void)$/.test(names.get(receiver)));
    }
    if (!isStatic && name === 'getClass' && (sig === '()Ljava/lang/Class;' || sig === '()Ljava/lang/Object;'))
      return object?.clazz ?? (names.has(receiver) ? classes.get('java/lang/Class') : 0n);
    if (isStatic && owner === ump + 'UserMessagingPlatform' && name === 'getConsentInformation' &&
        args[0] === currentActivity && args.length === 1)
      return newObject(consentClass);
    // The web host has no Play Services sign-in or account. Return a failed Task,
    // so the game's original completion listeners can select offline play.
    const signInClient = playGames + 'GamesSignInClient';
    const gamesUnavailable = 'Google Play Games is not available in this browser';
    if (isStatic && owner === playGames + 'PlayGamesSdk' && name === 'initialize' &&
        sig.endsWith(')V') && args.length === 1 && args[0] === currentActivity) return 0n;
    if (isStatic && owner === playGames + 'PlayGames' && name === 'getGamesSignInClient' &&
        args.length === 1 && args[0] === currentActivity) return newObject(signInClient);
    if (!isStatic && object?.clazz === classes.get(owner)) {
      if (owner === signInClient && (name === 'isAuthenticated' || name === 'signIn') && sig.startsWith('()'))
        return newObject(gamesTask, gamesUnavailable);
      if (owner === gamesTask) {
        const taskPackage = 'com/google/android/gms/tasks/';
        if (name === 'isSuccessful' && sig === '()Z') return 0n;
        if (name === 'isComplete' && sig === '()Z') return 1n;
        if (name === 'isCanceled' && sig === '()Z') return 0n;
        if (name === 'getException' && sig.startsWith('()'))
          return newObject('java/lang/Throwable', object.value);
        if (name === 'addOnCompleteListener' && args.length === 1) {
          scheduleReflectionCallback(args[0], taskPackage + 'OnCompleteListener', 'onComplete', gamesTask, object.value);
          return receiver;
        }
        if (name === 'addOnFailureListener' && args.length === 1) {
          scheduleReflectionCallback(args[0], taskPackage + 'OnFailureListener', 'onFailure', 'java/lang/Throwable', object.value);
          return receiver;
        }
        if (name === 'addOnSuccessListener' && args.length === 1) return receiver;
      }
    }
    if (!isStatic && object?.clazz === classes.get(owner)) {
      if (owner === consentClass) {
        if (name === 'canRequestAds' && sig === '()Z') return 0n;
        if ((name === 'getConsentStatus' || name === 'getPrivacyOptionsRequirementStatus') && sig === '()I') return 0n;
        if (name === 'isConsentFormAvailable' && sig === '()Z') return 0n;
        if (name === 'requestConsentInfoUpdate' && sig.endsWith(')V') && args.length === 4) {
          scheduleReflectionCallback(args[3], consentClass + '$OnConsentInfoUpdateFailureListener',
            'onConsentInfoUpdateFailure', formErrorClass, 'Android consent SDK is not available in this browser');
          return 0n;
        }
      }
      if (owner === consentBuilder) {
        if (name === 'setTagForUnderAgeOfConsent' && sig.startsWith('(Z)')) {
          object.value.underAge = Boolean(args[0]);
          return receiver;
        }
        if (name === 'setConsentDebugSettings' && objects.get(args[0])?.clazz === classes.get(debugSettings)) {
          object.value.debugSettings = objects.get(args[0]).value;
          return receiver;
        }
        if (name === 'build' && sig.startsWith('()')) return newObject(consentParams, {...object.value});
      }
      if (owner === debugBuilder) {
        if (name === 'setDebugGeography' && sig.startsWith('(I)')) {
          object.value.geography = args[0];
          return receiver;
        }
        if (name === 'addTestDeviceHashedId' && sig.startsWith('(Ljava/lang/String;)')) {
          (object.value.devices ??= []).push(javaString(args[0]));
          return receiver;
        }
        if (name === 'build' && sig.startsWith('()')) return newObject(debugSettings, {...object.value});
      }
      if (owner === formErrorClass) {
        if (name === 'getErrorCode' && sig === '()I') return 1n; // UMP INTERNAL_ERROR.
        if (name === 'getMessage' && sig === '()Ljava/lang/String;') return newObject('java/lang/String', object.value);
      }
    }
    if (isStatic && owner === reflectionHelper) {
      if (name === 'newProxyInstance' && sig === '(JLjava/lang/Class;)Ljava/lang/Object;')
        return newObject(proxyClass, {reflectionPeer: args[0], interface: args[1]});
      if (name === 'newProxyInstance' && sig === '(Lcom/unity3d/player/UnityPlayer;JLjava/lang/Class;)Ljava/lang/Object;')
        return newObject(proxyClass, {reflectionPeer: args[1], interface: args[2]});
      if (name === 'getMethodID' && sig === '(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/String;Z)Ljava/lang/reflect/Method;') {
        const [clazz, member, descriptor, flag] = args;
        return newObject('java/lang/reflect/Method', {id: methodId(names.get(clazz), javaString(member),
          javaString(descriptor), Boolean(flag))});
      }
      if (name === 'getConstructorID' && sig === '(Ljava/lang/Class;Ljava/lang/String;)Ljava/lang/reflect/Constructor;')
        return newObject('java/lang/reflect/Constructor', {id: methodId(names.get(args[0]), '<init>', javaString(args[1]), false)});
      if (name === 'getFieldID' && sig === '(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/String;Z)Ljava/lang/reflect/Field;') {
        const [clazz, member, descriptor, flag] = args;
        const fieldSig = javaString(descriptor);
        const fieldName = javaString(member);
        const owner = names.get(clazz);
        let actualSig = fieldSig;
        if (fieldSig === 'Ljava/lang/Object;') {
          if (owner === unityPlayerClass && fieldName === 'currentActivity') actualSig = 'Landroid/app/Activity;';
          if (owner === 'com/unity3d/player/UnityPlayerActivity' && fieldName === 'mUnityPlayer') {
            const player = objects.get(objects.get(currentActivity)?.value?.player);
            actualSig = `L${names.get(player?.clazz) ?? unityPlayerClass};`;
          }
        }
        const id = (flag ? lookupStaticField : lookupInstanceField)(clazz, fieldName, actualSig);
        if (id) return newObject('java/lang/reflect/Field', {id, clazz, sig: actualSig});
        return jniUnavailable('java/lang/NoSuchFieldError', `${names.get(clazz)}.${fieldName}:${fieldSig}`);
      }
      if (name === 'getFieldSignature' && sig === '(Ljava/lang/reflect/Field;)Ljava/lang/String;') {
        const field = objects.get(args[0]);
        if (field?.clazz === classes.get('java/lang/reflect/Field')) return newObject('java/lang/String', field.value.sig);
      }
    }
    if (!isStatic && owner === 'java/lang/reflect/Field' && object?.clazz === classes.get(owner) &&
        name === 'getDeclaringClass' && sig === '()Ljava/lang/Class;') return object.value.clazz;
    if (isStatic && owner === 'android/util/Log' && name === 'getStackTraceString' &&
        sig === '(Ljava/lang/Throwable;)Ljava/lang/String;') {
      const error = objects.get(args[0]);
      const type = names.get(error?.clazz)?.replaceAll('/', '.');
      const detail = typeof error?.value === 'string' ? error.value : '';
      return newObject('java/lang/String', type ? `${type}${detail ? ': ' + detail : ''}` : '');
    }
    if (isStatic && owner === 'java/util/Locale' && name === 'getDefault' && sig === '()Ljava/util/Locale;')
      return newObject(owner, new Intl.Locale(globalThis.navigator?.language ?? 'en'));
    if (!isStatic && owner === 'java/util/Locale' && object?.clazz === classes.get(owner) && sig === '()Ljava/lang/String;') {
      if (name === 'getLanguage') return newObject('java/lang/String', object.value.language);
      if (name === 'getCountry') return newObject('java/lang/String', object.value.region ?? '');
      if (name === 'toLanguageTag') return newObject('java/lang/String', object.value.toString());
    }
    if (isStatic && owner === motionClass && name === 'obtain' && sig === '(Landroid/view/MotionEvent;)Landroid/view/MotionEvent;') {
      const source = objects.get(args[0]);
      if (source?.clazz !== classes.get(motionClass)) throw new Error('invalid MotionEvent source');
      return newObject(motionClass, {...source.value});
    }
    if (!isStatic && (owner === inputClass || owner === motionClass) && object?.clazz === classes.get(motionClass)) {
      const event = object.value;
      if (name === 'recycle' && sig === '()V') { dropObject(receiver); return 0n; }
      if (sig.endsWith(')F')) {
        if (name === 'getX' || name === 'getRawX') return event.x;
        if (name === 'getY' || name === 'getRawY') return event.y;
        if (name === 'getPressure' || name === 'getSize') return event.action < 1 || event.action === 2 ? 1 : 0;
        if (name === 'getTouchMajor' || name === 'getToolMajor') return event.major;
        if (name === 'getTouchMinor' || name === 'getToolMinor') return event.minor;
        if (name === 'getOrientation') return 0;
        if (name === 'getAxisValue') return args[0] === 0n ? event.x : args[0] === 1n ? event.y : 0;
      }
      if (sig === '()J') {
        if (name === 'getEventTime') return event.time;
        if (name === 'getDownTime') return event.down;
      }
      if (sig.endsWith(')I')) {
        if (name === 'getAction' || name === 'getActionMasked') return BigInt(event.action);
        if (name === 'getPointerCount' || name === 'getDeviceId' || name === 'getToolType') return 1n;
        if (name === 'getSource') return 0x1002n;
        if (name === 'getPointerId' || name === 'getHistorySize' || name === 'getActionIndex' ||
            name === 'getMetaState' || name === 'getButtonState' || name === 'getFlags' || name === 'getEdgeFlags') return 0n;
      }
    }
    if (options.verboseNativeLog && ['start', 'getLooper', 'obtainMessage', 'sendToTarget'].includes(name))
      options.onNativeLog?.('warn', `[jni] ${name} receiver=${receiver}, class=${names.get(object?.clazz)}, active=${!!object?.value?.looper}, callback=${object?.value?.callback}`);
    if (isStatic && owner === 'java/lang/System' && name === 'nanoTime' && sig === '()J') return monotonicNs();
    if (isStatic && owner === 'android/os/Looper' && name === 'getMainLooper' && sig === '()Landroid/os/Looper;')
      return mainLooper ??= newObject(owner, {port: activityPort ??= createJavaLooper()});
    if (isStatic && owner === 'android/os/Environment' && name === 'getExternalStorageState' &&
        sig === '()Ljava/lang/String;') return newObject('java/lang/String', 'removed');
    if (!isStatic && owner === 'java/lang/String' && object && name === 'toString' && sig === '()Ljava/lang/String;')
      return receiver;
    if (!isStatic && owner === 'java/lang/String' && object?.clazz === classes.get(owner) && name === 'getBytes') {
      if (sig === '()[B' || (sig === '(Ljava/lang/String;)[B' && /^utf-?8$/i.test(javaString(args[0]))))
        return newObject(byteArrayName, new TextEncoder().encode(object.value.replace(/[\uD800-\uDFFF]/gu, '?')));
    }
    if (!isStatic && owner === 'java/lang/String' && object && name === 'equals' && sig === '(Ljava/lang/Object;)Z') {
      const other = objects.get(args[0]);
      return BigInt(other?.clazz === classes.get(owner) && object.value === other.value);
    }
    if (isStatic && owner === 'android/os/Process') {
      if (name === 'myTid' && sig === '()I') return BigInt(threadId);
      if (name === 'myPid' && sig === '()I') return 1n;
      if (name === 'setThreadPriority' && (sig === '(I)V' || sig === '(II)V')) return 0n;
      if (name === 'getThreadPriority' && sig === '(I)I') return 0n;
    }
    if (isStatic && owner === 'android/view/InputDevice' && name === 'getDeviceIds' && sig === '()[I')
      return newObject('[I', []);
    if (isStatic && owner === bridge) {
      if (name === 'newInterfaceProxy' && sig === '(J[Ljava/lang/Class;)Ljava/lang/Object;')
        return newObject(proxyClass, {peer: args[0]});
      if (name === 'disableInterfaceProxy' && sig === '(Ljava/lang/Object;)V') {
        const proxy = objects.get(args[0]);
        if (proxy?.clazz === classes.get(proxyClass)) proxy.value.peer = 0n;
        return 0n;
      }
    }
    if (!isStatic && owner === 'java/lang/Long' && name === 'longValue' && sig === '()J') return object.value;
    if (!isStatic && owner === 'java/lang/Boolean' && name === 'booleanValue' && sig === '()Z') return object.value;
    if (!isStatic && owner === 'java/lang/reflect/Method' && name === 'getName' && sig === '()Ljava/lang/String;')
      return newObject('java/lang/String', object.value.name);
    if (!isStatic && (owner === 'java/lang/Thread' || owner === 'android/os/HandlerThread') &&
        object?.clazz === classes.get('android/os/HandlerThread')) {
      if (name === 'start' && sig === '()V' && !object.value.looper) {
        object.value.looper = newObject('android/os/Looper', {port: createJavaLooper()});
        return 0n;
      }
      if (name === 'getLooper' && sig === '()Landroid/os/Looper;') return object.value.looper;
      if (['quit', 'quitSafely'].includes(name) && sig === '()Z') {
        objects.get(object.value.looper)?.value.port.postMessage({type: 'quit'});
        return BigInt(!!object.value.looper);
      }
    }
    if (!isStatic && owner === 'android/os/Handler' && object?.clazz === classes.get(owner)) {
      const {port, callback} = object.value;
      if (name === 'obtainMessage' && sig === '(I)Landroid/os/Message;')
        return newObject('android/os/Message', {what: args[0], port, callback});
      if (name === 'post' && sig === '(Ljava/lang/Runnable;)Z')
        return BigInt(postJava(port, 'run', args[0], null));
      if (name === 'postDelayed' && sig === '(Ljava/lang/Runnable;J)Z')
        return BigInt(postJava(port, 'run', args[0], null, Math.max(0, Number(args[1]))));
    }
    if (!isStatic && owner === 'android/os/Message' && name === 'sendToTarget' && sig === '()V') {
      const {port, callback, what} = object.value;
      postJava(port, 'handleMessage', callback, what);
      return 0n;
    }
    if (owner === 'android/view/Choreographer' && looperContext) {
      if (isStatic && name === 'getInstance' && sig === '()Landroid/view/Choreographer;')
        return looperContext.choreographer ??= newObject(owner);
      if (!isStatic && sig === '(Landroid/view/Choreographer$FrameCallback;)V') {
        const peer = looperContext.proxies.get(args[0]) ?? objects.get(args[0])?.value?.peer;
        if (name === 'postFrameCallback' && peer) {
          if (!looperContext.frames.has(peer)) {
            const timer = setTimeout(() => {
              looperContext.frames.delete(peer);
              looperContext.deliver('doFrame', peer, monotonicNs());
            }, 1000 / 60);
            looperContext.frames.set(peer, timer);
          }
          return 0n;
        }
        if (name === 'removeFrameCallback') {
          clearTimeout(looperContext.frames.get(peer));
          looperContext.frames.delete(peer);
          return 0n;
        }
      }
    }
    if (!isStatic && owner === fmodClass && object?.clazz === classes.get(fmodClass)) {
      if (name === 'isRunning' && sig === '()Z') return BigInt(object.value.running);
      if (sig === '()V') {
        if (name === 'start') { startAudio(receiver, object.value); return 0n; }
        if (name === 'stop' || name === 'close') { stopAudio(object.value); return 0n; }
      }
    }
    if (!isStatic && (owner === 'android/app/Activity' || owner === 'android/app/NativeActivity') &&
        object && name === 'getWindowManager' && sig === '()Landroid/view/WindowManager;')
      return windowManager;
    if (!isStatic && receiver === windowManager && name === 'getDefaultDisplay' &&
        sig === '()Landroid/view/Display;') return primaryDisplay;
    if (!isStatic && owner === 'android/app/Activity' && object &&
        (object.clazz === classes.get(owner) || object.clazz === classes.get('com/unity3d/player/UnityPlayerActivity'))) {
      if (name === 'runOnUiThread' && sig === '(Ljava/lang/Runnable;)V') {
        // Unity's optional startup wake lock has no Android task when proxy creation failed.
        if (!args[0]) return 0n;
        if (!postJava(activityPort ??= createJavaLooper(), 'run', args[0], null))
          throw new Error(`invalid Activity Runnable ${args[0]} (${names.get(objects.get(args[0])?.clazz)})`);
        return 0n;
      }
      if (name === 'setRequestedOrientation' && sig === '(I)V') {
        // Preserve the Android preference without forcing browser viewport rotation.
        requestedOrientation = BigInt.asIntN(32, args[0]);
        return 0n;
      }
      if (name === 'getRequestedOrientation' && sig === '()I') return requestedOrientation;
    }
    if (!isStatic && object && name === 'getSystemService' && sig === '(Ljava/lang/String;)Ljava/lang/Object;' &&
        ['android/content/Context', 'android/app/Activity', `${unityPlayerClass}Activity`].includes(owner)) {
      const service = javaString(args[0]);
      if (service === 'display') return displayManager;
      if (service === 'audio') return audioManager;
      if (service === 'vibrator') return vibrator;
      if (['media_router', 'location', 'input'].includes(service)) return 0n;
    }
    if (!isStatic && receiver === vibrator) {
      // No Android vibrator is exposed to the browser Worker.
      if ((name === 'hasVibrator' || name === 'hasAmplitudeControl') && sig === '()Z') return 0n;
      if ((name === 'cancel' && sig === '()V') || (name === 'vibrate' && ['(J)V', '([JI)V'].includes(sig))) return 0n;
    }
    if (!isStatic && owner === 'android/content/Context' && object && name === 'getResources' &&
        sig === '()Landroid/content/res/Resources;') return appResources;
    if (!isStatic && receiver === audioManager && name === 'getDevices' &&
        sig === '(I)[Landroid/media/AudioDeviceInfo;')
      return newObject('[Landroid/media/AudioDeviceInfo;', []);
    if (!isStatic && receiver === audioManager && sig === '()Z' &&
        ['isBluetoothA2dpOn', 'isBluetoothScoOn', 'isWiredHeadsetOn'].includes(name)) return 0n;
    if (!isStatic && receiver === audioManager && sig === '(I)I' && args[0] === 3n) {
      if (name === 'getStreamVolume' || name === 'getStreamMaxVolume') return 15n;
      if (name === 'getStreamMinVolume') return 0n;
    }
    if (!isStatic && receiver === audioManager && name === 'getProperty' &&
        sig === '(Ljava/lang/String;)Ljava/lang/String;') {
      // No Android output device is exposed by the browser.
      javaString(args[0]);
      return 0n;
    }
    if (!isStatic && receiver === displayManager) {
      if (name === 'getDisplay' && sig === '(I)Landroid/view/Display;')
        return args[0] === 0n ? primaryDisplay : 0n;
      if (name === 'getDisplays' && sig === '()[Landroid/view/Display;')
        return newObject('[Landroid/view/Display;', [primaryDisplay]);
      if (name === 'registerDisplayListener' &&
          sig === '(Landroid/hardware/display/DisplayManager$DisplayListener;Landroid/os/Handler;)V') {
        object.value.listeners.add(args[0]);
        return 0n;
      }
      if (name === 'unregisterDisplayListener' &&
          sig === '(Landroid/hardware/display/DisplayManager$DisplayListener;)V') {
        object.value.listeners.delete(args[0]);
        return 0n;
      }
    }
    if (!isStatic && receiver === primaryDisplay && ['getMetrics', 'getRealMetrics'].includes(name) &&
        sig === '(Landroid/util/DisplayMetrics;)V') {
      const metrics = objects.get(args[0])?.value, window = windows.values().next().value;
      if (!metrics) throw new Error('invalid DisplayMetrics destination');
      metrics.widthPixels = BigInt(window?.canvas.width ?? 0);
      metrics.heightPixels = BigInt(window?.canvas.height ?? 0);
      return 0n;
    }
    if (isStatic && owner === 'android/net/Uri' && name === 'encode' &&
        sig === '(Ljava/lang/String;)Ljava/lang/String;')
      return args[0] ? newObject('java/lang/String', encodeURIComponent(javaString(args[0]))) : 0n;
    if (!isStatic && receiver === primaryDisplay && name === 'getRefreshRate' && sig === '()F') return 60;
    if (!isStatic && receiver === primaryDisplay) {
      if (name === 'getMode' && sig === '()Landroid/view/Display$Mode;') return primaryDisplayMode;
      if (name === 'getSupportedModes' && sig === '()[Landroid/view/Display$Mode;')
        return newObject('[Landroid/view/Display$Mode;', [primaryDisplayMode]);
    }
    if (!isStatic && receiver === primaryDisplayMode) {
      if (name === 'getRefreshRate' && sig === '()F') return 60;
      if (sig === '()I') {
        const canvas = windows.values().next().value?.canvas;
        if (name === 'getModeId') return 1n;
        if (name === 'getPhysicalWidth') return BigInt(canvas?.width ?? 0);
        if (name === 'getPhysicalHeight') return BigInt(canvas?.height ?? 0);
      }
    }
    if (!isStatic && receiver === primaryDisplay && sig === '()J') {
      if (name === 'getAppVsyncOffsetNanos') return 0n;
      if (name === 'getPresentationDeadlineNanos') return 16666667n;
    }
    if (!isStatic && receiver === primaryDisplay && sig === '()I') {
      const window = windows.values().next().value;
      if (name === 'getDisplayId' || name === 'getRotation') return 0n;
      if (name === 'getWidth') return BigInt(window?.canvas.width ?? 0);
      if (name === 'getHeight') return BigInt(window?.canvas.height ?? 0);
    }
    if (!isStatic && owner === 'java/lang/Object' && name === 'getClass' && sig === '()Ljava/lang/Class;') {
      if (object) return object.clazz;
      if (names.has(receiver)) return classes.get('java/lang/Class');
    }
    if (!isStatic && owner === 'java/lang/Class' && name === 'getName' &&
        sig === '()Ljava/lang/String;' && names.has(receiver))
      return newObject('java/lang/String', names.get(receiver).replaceAll('/', '.'));
    if (!isStatic && (owner === 'android/content/Context' || owner === 'android/app/Activity' ||
        owner === 'com/unity3d/player/UnityPlayerActivity') && name === 'getSharedPreferences' &&
        (sig === '(Ljava/lang/String;I)Landroid/content/SharedPreferences;' || sig === '(Ljava/lang/String;I)Ljava/lang/Object;') &&
        object && args[1] === 0n) {
      const file = javaString(args[0]);
      let prefs = preferenceFiles.get(file);
      if (!prefs) preferenceFiles.set(file, prefs = new Map());
      if (options.verboseNativeLog) options.onNativeLog?.('info', `[prefs] open ${file}: ${prefs.size} entries`);
      return newObject('android/content/SharedPreferences', prefs);
    }
    if (!isStatic && owner === 'android/content/SharedPreferences' && object?.clazz === classes.get(owner)) {
      if (name === 'getAll' && sig === '()Ljava/util/Map;')
        return newObject('java/util/Map', new Map(object.value));
      if (name === 'getInt' && sig === '(Ljava/lang/String;I)I') {
        const key = javaString(args[0]);
        const value = object.value.get(key) ?? args[1];
        if (options.verboseNativeLog) options.onNativeLog?.('info', `[prefs] getInt ${key}=${value}`);
        return value;
      }
      if (name === 'getFloat' && sig === '(Ljava/lang/String;F)F') {
        const value = object.value.get(javaString(args[0]));
        return typeof value === 'number' ? value : args[1];
      }
      if (name === 'getString' && sig === '(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;') {
        const value = object.value.get(javaString(args[0]));
        return typeof value === 'string' ? newObject('java/lang/String', value) : args[1];
      }
      if (name === 'contains' && sig === '(Ljava/lang/String;)Z')
        return BigInt(object.value.has(javaString(args[0])));
      if (name === 'edit' && sig === '()Landroid/content/SharedPreferences$Editor;')
        return newObject('android/content/SharedPreferences$Editor', {prefs: object.value, changes: new Map()});
    }
    if (!isStatic && owner === 'android/content/SharedPreferences$Editor' && object?.clazz === classes.get(owner)) {
      const editor = 'Landroid/content/SharedPreferences$Editor;';
      if ((name === 'putInt' && sig === `(Ljava/lang/String;I)${editor}`) ||
          (name === 'putFloat' && sig === `(Ljava/lang/String;F)${editor}`) ||
          (name === 'putString' && sig === `(Ljava/lang/String;Ljava/lang/String;)${editor}`)) {
        const value = name === 'putString' ? (args[1] ? javaString(args[1]) : undefined) : args[1];
        object.value.changes.set(javaString(args[0]), value);
        return receiver;
      }
      if (name === 'remove' && sig === `(Ljava/lang/String;)${editor}`) {
        object.value.changes.set(javaString(args[0]), undefined);
        return receiver;
      }
      if ((name === 'commit' && sig === '()Z') || (name === 'apply' && sig === '()V')) {
        if (options.verboseNativeLog)
          options.onNativeLog?.('info', `[prefs] ${name}: ${[...object.value.changes].map(([k, v]) =>
            typeof v === 'bigint' ? `${k}=${v}` : k).join(', ')}`);
        for (const [key, value] of object.value.changes) {
          if (value === undefined) object.value.prefs.delete(key);
          else object.value.prefs.set(key, value);
        }
        object.value.changes.clear();
        return name === 'commit' ? 1n : 0n;
      }
    }
    if (!isStatic && object?.clazz === classes.get(owner)) {
      if (owner === 'java/util/Map' && name === 'entrySet' && sig === '()Ljava/util/Set;')
        return newObject('java/util/Set', object.value);
      if (owner === 'java/util/Set' && name === 'iterator' && sig === '()Ljava/util/Iterator;')
        return newObject('java/util/Iterator', {source: [...object.value], index: 0});
      if (owner === 'java/util/Iterator') {
        const iterator = object.value;
        if (name === 'hasNext' && sig === '()Z') return BigInt(iterator.index < iterator.source.length);
        if (name === 'next' && sig === '()Ljava/lang/Object;' && iterator.index < iterator.source.length)
          return newObject('java/util/Map$Entry', iterator.source[iterator.index++]);
      }
      if (owner === 'java/util/Map$Entry' && sig === '()Ljava/lang/Object;') {
        if (name === 'getKey') return newObject('java/lang/String', object.value[0]);
        if (name === 'getValue') {
          const value = object.value[1];
          const boxed = typeof value === 'bigint' ? 'Integer' : typeof value === 'number' ? 'Float' : 'String';
          return newObject(`java/lang/${boxed}`, value);
        }
      }
      if (owner === 'java/lang/Integer' && name === 'intValue' && sig === '()I') return object.value;
      if (owner === 'java/lang/Float' && name === 'floatValue' && sig === '()F') return object.value;
    }
    if (!isStatic && owner === 'android/content/Context' && object &&
        name === 'getContentResolver' && sig === '()Landroid/content/ContentResolver;')
      return contentResolver;
    if (isStatic && owner === 'android/provider/Settings$Secure' && name === 'getString' &&
        sig === '(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;' &&
        args[0] === contentResolver) {
      javaString(args[1]);
      // The browser sandbox exposes no device settings or Android ID.
      return 0n;
    }
    if (nonvirtual && owner === 'java/lang/Object' && object &&
        name === 'toString' && sig === '()Ljava/lang/String;') {
      const type = names.get(object.clazz).replaceAll('/', '.');
      return newObject('java/lang/String', `${type}@${BigInt.asUintN(32, receiver).toString(16)}`);
    }
    if (!isStatic && object && name === 'toString' && sig === '()Ljava/lang/String;' &&
        (owner === 'java/lang/Throwable' || owner === 'java/lang/Object' ||
         object.clazz === classes.get('java/io/FileNotFoundException') ||
         object.clazz === classes.get('java/util/NoSuchElementException') ||
         object.clazz === classes.get('java/lang/NoClassDefFoundError'))) {
      const type = names.get(object.clazz).replaceAll('/', '.');
      if (owner === 'java/lang/Object' && !/(Exception|Error|Throwable)$/.test(type))
        return newObject('java/lang/String', object.clazz === classes.get('java/lang/String') ?
          object.value : `${type}@${receiver.toString(16)}`);
      return newObject('java/lang/String', object.value ? `${type}: ${object.value}` : type);
    }
    if (!isStatic && object?.clazz === classes.get('android/content/res/AssetManager$AssetInputStream') &&
        name === 'close' && sig === '()V') {
      object.value.closed = true;
      return 0n;
    }
    if (!isStatic && owner === 'android/content/Context' && name === 'getAssets' &&
        sig === '()Landroid/content/res/AssetManager;' && object)
      return assetManager;
    if (!isStatic && receiver === assetManager && name === 'open' &&
        (sig === '(Ljava/lang/String;)Ljava/io/InputStream;' || sig === '(Ljava/lang/String;I)Ljava/io/InputStream;')) {
      const path = javaString(args[0]);
      const bytes = assets.get(path);
      if (bytes === undefined) {
        exception = javaObject('java/io/FileNotFoundException', path);
        return 0n;
      }
      return newObject('android/content/res/AssetManager$AssetInputStream', {bytes, closed: false});
    }
    if (!isStatic && object?.clazz === classes.get('java/util/Scanner')) {
      if (name === 'useDelimiter' && sig === '(Ljava/lang/String;)Ljava/util/Scanner;' && javaString(args[0]) === '\\z') {
        object.value.delimiter = true;
        return receiver;
      }
      if (name === 'next' && sig === '()Ljava/lang/String;' && object.value.delimiter) {
        const scan = object.value;
        if (scan.consumed || scan.stream.closed || !scan.stream.bytes.byteLength) {
          exception = javaObject('java/util/NoSuchElementException');
          return 0n;
        }
        scan.consumed = true;
        const bytes = scan.stream.bytes;
        // Chromium's TextDecoder rejects a view backed by SharedArrayBuffer.
        return newObject('java/lang/String', decoder.decode(
          memory && bytes instanceof SharedArrayBuffer ? new Uint8Array(bytes).slice() : bytes));
      }
    }
    if (!isStatic && object?.clazz === classes.get('java/lang/StringBuilder')) {
      if (name === 'append' && sig === '(Ljava/lang/String;)Ljava/lang/StringBuilder;') {
        const str = args[0] ? objects.get(args[0])?.value : 'null';
        if (typeof str !== 'string') throw new Error('invalid StringBuilder.append argument');
        object.value += str;
        return receiver;
      }
      if (name === 'toString' && sig === '()Ljava/lang/String;')
        return newObject('java/lang/String', object.value);
    }
    if (!isStatic && owner === 'java/lang/String' && name === 'length' && sig === '()I')
      return BigInt(javaString(receiver).length);
    if (!isStatic && isUnityPlayer(owner) && isUnityPlayer(names.get(object?.clazz)) &&
        name === 'initializeGoogleAr' && sig === '()Z')
      return 0n; // The browser has no Android ARCore service.
    if (!isStatic && owner === 'android/content/Context' && object &&
        name === 'checkCallingOrSelfPermission' && sig === '(Ljava/lang/String;)I') {
      javaString(args[0]);
      return -1n; // Android process permissions are unavailable in a browser.
    }
    if (!isStatic && owner === 'android/content/Context' && object && name === 'getPackageManager' &&
        sig === '()Landroid/content/pm/PackageManager;') return packageManager;
    if (!isStatic && receiver === packageManager && name === 'hasSystemFeature' &&
        sig === '(Ljava/lang/String;)Z') {
      return BigInt(javaString(args[0]) === 'android.hardware.touchscreen');
    }
    if (!isStatic && receiver === packageManager &&
        ((name === 'getPackageInfo' && sig === '(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;') ||
         (name === 'getApplicationInfo' && sig === '(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;'))) {
      const packageName = args[0] ? javaString(args[0]) : null;
      if (packageName === options.packageName) return name === 'getPackageInfo' ? packageInfo : applicationInfo;
      return jniUnavailable('android/content/pm/PackageManager$NameNotFoundException', packageName ?? 'null');
    }
    if (!isStatic && receiver === packageManager && name === 'queryIntentActivities' &&
        sig === '(Landroid/content/Intent;I)Ljava/util/List;')
      return newObject('java/util/List', []);
    if (!isStatic && owner === 'java/util/List' && object?.clazz === classes.get(owner)) {
      if (name === 'size' && sig === '()I') return BigInt(object.value.length);
      if (name === 'isEmpty' && sig === '()Z') return BigInt(object.value.length === 0);
    }
    if (!isStatic && object && ['android/content/Context', 'android/app/Activity',
        'com/unity3d/player/UnityPlayerActivity'].includes(owner) &&
        name === 'getPackageName' && sig === '()Ljava/lang/String;' && options.packageName)
      return newObject('java/lang/String', options.packageName);
    if (!isStatic && object && name === 'getPackageCodePath' && sig === '()Ljava/lang/String;' &&
        (owner === 'android/content/Context' || owner === 'android/app/Activity' ||
         owner === 'com/unity3d/player/UnityPlayerActivity') && assets.has('/base.apk'))
      return newObject('java/lang/String', '/base.apk');
    if (!isStatic && owner === 'android/content/Context' && object &&
        name === 'getApplicationInfo' && sig === '()Landroid/content/pm/ApplicationInfo;')
      return applicationInfo;
    if (!isStatic && owner === 'android/content/Context' && object &&
        name === 'getObbDirs' && sig === '()[Ljava/io/File;')
      return newObject('[Ljava/io/File;', []);
    if (!isStatic && owner === 'android/content/Context' && object &&
        sig === '(Ljava/lang/String;)Ljava/io/File;' && name === 'getExternalFilesDir')
      return 0n; // No mounted Android external storage.
    if (!isStatic && owner === 'android/content/Context' && object &&
        sig === '()Ljava/io/File;') {
      if (name === 'getObbDir') return newObject('java/io/File', '/obb');
      if (name === 'getCacheDir') return newObject('java/io/File', '/cache');
      if (name === 'getExternalCacheDir') return 0n; // No mounted Android external storage.
      if (name === 'getFilesDir') return newObject('java/io/File', '/files');
    }
    if (!isStatic && owner === 'java/io/File' && object?.clazz === classes.get(owner) &&
        sig === '()Ljava/lang/String;' && ['getAbsolutePath', 'getPath', 'getCanonicalPath'].includes(name))
      return newObject('java/lang/String', object.value);
    if (!isStatic && name === 'getIntent' && sig === '()Landroid/content/Intent;' &&
        (object?.clazz === classes.get('com/unity3d/player/UnityPlayerActivity') ||
         object?.clazz === classes.get('android/app/Activity')))
      return intent;
    if (!isStatic && object?.clazz === classes.get('android/content/Intent')) {
      if (name === 'getAction' && sig === '()Ljava/lang/String;') {
        const action = receiver === intent ? 'android.intent.action.MAIN' : object.value?.action;
        return action == null ? 0n : newObject('java/lang/String', action);
      }
      if (name === 'setPackage' && sig === '(Ljava/lang/String;)Landroid/content/Intent;' && receiver !== intent) {
        object.value.packageName = args[0] ? javaString(args[0]) : null;
        return receiver;
      }
      if (name === 'getPackage' && sig === '()Ljava/lang/String;')
        return object.value?.packageName ? newObject('java/lang/String', object.value.packageName) : 0n;
      if (name === 'addFlags' && sig === '(I)Landroid/content/Intent;' && receiver !== intent) {
        object.value.flags |= args[0];
        return receiver;
      }
      if (name === 'addCategory' && sig === '(Ljava/lang/String;)Landroid/content/Intent;' && receiver !== intent) {
        if (args[0]) object.value.categories.add(javaString(args[0]));
        return receiver;
      }
      if (name === 'hasCategory' && sig === '(Ljava/lang/String;)Z') {
        if (!args[0]) return 0n;
        const category = javaString(args[0]);
        return BigInt(receiver === intent ? category === 'android.intent.category.LAUNCHER' : object.value.categories.has(category));
      }
      if (name === 'getDataString' && sig === '()Ljava/lang/String;') return 0n;
    }
    if (!isStatic && receiver === intent &&
        ((name === 'getExtras' && sig === '()Landroid/os/Bundle;') ||
         (name === 'getStringExtra' && sig === '(Ljava/lang/String;)Ljava/lang/String;')))
      return 0n;
    if (!isStatic && receiver === loader && owner === 'java/lang/ClassLoader' &&
        name === 'findLibrary' && sig === '(Ljava/lang/String;)Ljava/lang/String;') {
      const library = `lib${javaString(args[0])}.so`;
      return linkedLibraries.has(library) ? newObject('java/lang/String', library) : 0n;
    }
    if (!isStatic && (names.has(receiver) || object?.clazz === classes.get('com/unity3d/player/UnityPlayerActivity')) &&
        name === 'getClassLoader' && sig === '()Ljava/lang/ClassLoader;')
      return loader;
    if (!isStatic && receiver === loader && name === 'loadClass' && sig === '(Ljava/lang/String;)Ljava/lang/Class;') {
      const className = javaString(args[0]).replaceAll('.', '/');
      const ref = classes.get(className);
      if (ref) return ref;
      exception = javaObject('java/lang/NoClassDefFoundError', className);
      return 0n;
    }
    if (isStatic && owner === 'java/lang/Class' && name === 'forName' &&
        sig === '(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;') {
      const value = objects.get(args[0])?.value;
      if (typeof value === 'string') {
        const ref = classes.get(value.replaceAll('.', '/'));
        if (ref) return ref;
      }
      exception = javaObject('java/lang/NoClassDefFoundError', value);
      return 0n;
    }
    if (assetDeliveryClasses.has(owner)) {
      if (isStatic && name === 'init' &&
          (sig === `(Landroid/content/Context;)L${owner};` ||
           sig === `(L${unityPlayerClass};Landroid/content/Context;)L${owner};`)) {
        if (!assetDelivery.has(owner)) {
          const ref = newObject(owner);
          globalRefs.set(ref, 1);
          assetDelivery.set(owner, ref);
        }
        return assetDelivery.get(owner);
      }
      if (isStatic && name === 'getInstance' && sig === `()L${owner};`) return assetDelivery.get(owner) ?? 0n;
      if (!isStatic && receiver === assetDelivery.get(owner) && name === 'playCoreApiMissing' && sig === '()Z')
        return 1n; // The browser serves standalone resources, not Play asset packs.
    }
    if (!isStatic && isUnityPlayer(owner) && isUnityPlayer(names.get(object?.clazz))) {
      if (name === 'getLaunchURL' && sig === '()Ljava/lang/String;') return 0n; // No Android deep link.
      // The host manages proxy selection; no Android-specific override is exposed.
      if (name === 'getNetworkProxySettings' && sig === '(Ljava/lang/String;)Ljava/lang/String;')
        return newObject('java/lang/String', '');
      if ((name === 'startActivityIndicator' && sig === '(I)V') ||
          (name === 'stopActivityIndicator' && sig === '()V')) {
        options.onActivityIndicator?.(name === 'startActivityIndicator');
        return 0n;
      }
      if (name === 'isUaaLUseCase' && sig === '()Z') return 0n; // Standalone player.
      if (name === 'shouldSetGameState' && sig === '()Z') return 0n; // No Android GameManager.
      if (name === 'addPhoneCallListener' && sig === '()V') return 0n; // No telephony service.
      // Host-side Java callbacks use the Worker event loop; there is no Java job queue.
      if (name === 'executeMainThreadJobs' && sig === '()V') return 0n;
      if (name === 'supportsWindowInsetController' && sig === '()Z') return 0n;
      if (name === 'applyWindowUIChanges' && sig === '(Z)V') return 0n; // Browser owns its system UI.
      if (name === 'getNetworkConnectivity' && sig === '()I') {
        // Unity InternetReachability: 0 offline, 1 cellular, 2 local-area.
        if (globalThis.navigator?.onLine !== true) return 0n;
        return globalThis.navigator.connection?.type === 'cellular' ? 1n : 2n;
      }
      // Standalone browser player has neither an Android IME nor a restored Activity snapshot.
      if (sig === '()V' && (name === 'hideSoftInput' || name === 'hidePreservedContent')) return 0n;
    }
    jniUnavailable('java/lang/NoSuchMethodError', `${owner}.${name}${sig}`);
    return sig.endsWith(')F') || sig.endsWith(')D') ? 0 : 0n;
  };
  const argumentTypes = method => {
    const sig = methodRefs.get(method)?.sig;
    const list = sig?.slice(1, sig.indexOf(')'));
    if (list === undefined || !/^(?:\[*L[^;]+;|\[+[ZBCSIJFD]|[ZBCSIJFD])*$/.test(list))
      throw new Error(`unsupported JNI argument signature ${sig}`);
    return list.match(/\[*L[^;]+;|\[+[ZBCSIJFD]|[ZBCSIJFD]/g) ?? [];
  };
  const argumentsFrom = (method, ptr, variadic) => {
    const types = argumentTypes(method);
    if (!types.length) return [];
    if (!ptr) throw new Error('null JNI argument list');
    if (variadic) {
      const read = vaReader(ptr);
      return types.map(type => read(type === 'F' || type === 'D'));
    }
    return types.map((type, i) => {
      const at = ptr + BigInt(i * 8);
      if (type === 'F') return view(at, 4).getFloat32(0, true);
      if (type === 'D') return view(at, 8).getFloat64(0, true);
      return get(at);
    });
  };
  const directArguments = (method, args) => {
    const sig = methodRefs.get(method)?.sig;
    if (!sig || !/[FD]/.test(sig.slice(1, sig.indexOf(')')))) return args;
    const types = argumentTypes(method);
    if (!types.includes('F') && !types.includes('D')) return args;
    const read = stackedArgs(args);
    return types.map(type => read(type === 'F' || type === 'D'));
  };
  const supportedVersion = version => [0x10001n, 0x10002n, 0x10004n, VERSION_1_6].includes(BigInt.asUintN(32, version));
  let attached = true;
  const attach = (out, args) => {
    if (args && !supportedVersion(BigInt(view(args, 4).getUint32(0, true)))) return -3n;
    attached = true;
    put(out, env);
    return 0n;
  };
  bind(vm, vmTable, 4, attach);
  bind(vm, vmTable, 5, () => { attached = false; return 0n; });
  bind(vm, vmTable, 6, (out, version) => {
    if (!supportedVersion(version)) return -3n;
    put(out, attached ? env : 0n);
    return attached ? 0n : -2n;
  });
  bind(vm, vmTable, 7, attach);
  bind(env, envTable, 4, () => VERSION_1_6);
  bind(env, envTable, 219, out => {
    if (!out) return -1n;
    put(out, vm);
    return 0n;
  });
  bind(env, envTable, 28, (clazz, method, ...args) => constructObject(clazz, method, args));
  bind(env, envTable, 29, (clazz, method, ptr) => constructObject(clazz, method, argumentsFrom(method, ptr, true)));
  bind(env, envTable, 30, (clazz, method, ptr) => constructObject(clazz, method, argumentsFrom(method, ptr, false)));
  bind(env, envTable, 31, ref => {
    if (names.has(ref)) return classes.get('java/lang/Class');
    const object = objects.get(ref);
    if (!object) throw new Error('invalid object in GetObjectClass');
    return object.clazz;
  });
  bind(env, envTable, 32, (ref, clazz) => {
    const expected = names.get(clazz);
    if (!expected) throw new Error('invalid class in IsInstanceOf');
    if (!ref) return 1n;
    const object = objects.get(ref);
    const actual = names.has(ref) ? 'java/lang/Class' : names.get(object?.clazz);
    if (actual === motionClass && options.verboseNativeLog)
      options.onNativeLog?.('warn', `[touch] IsInstanceOf ${actual} → ${expected}`);
    if (!actual) throw new Error('invalid object in IsInstanceOf');
    if (actual === expected || expected === 'java/lang/Object') return 1n;
    if (actual === unityActivityPlayerClass && expected === unityPlayerClass) return 1n;
    if (actual === motionClass && expected === inputClass) return 1n;
    if (actual === 'java/io/FileNotFoundException' && expected === 'java/io/IOException') return 1n;
    if (actual === 'com/unity3d/player/UnityPlayerActivity')
      return BigInt(expected === 'android/app/Activity' || expected === 'android/content/Context');
    return BigInt(actual === 'android/app/Activity' && expected === 'android/content/Context');
  });
  bind(env, envTable, 33, (clazz, name, sig) => lookupMethod(clazz, name, sig, false));
  bind(env, envTable, 34, (receiver, method, ...args) => callObject(receiver, method, directArguments(method, args)));
  bind(env, envTable, 35, (receiver, method, ptr) => callObject(receiver, method, argumentsFrom(method, ptr, true)));
  bind(env, envTable, 36, (receiver, method, ptr) => callObject(receiver, method, argumentsFrom(method, ptr, false)));
  bind(env, envTable, 37, (receiver, method, ...args) => callObject(receiver, method, args));
  bind(env, envTable, 38, (receiver, method, ptr) => callObject(receiver, method, argumentsFrom(method, ptr, true)));
  bind(env, envTable, 39, (receiver, method, ptr) => callObject(receiver, method, argumentsFrom(method, ptr, false)));
  bind(env, envTable, 49, (receiver, method, ...args) => callObject(receiver, method, args));
  bind(env, envTable, 50, (receiver, method, ptr) => callObject(receiver, method, argumentsFrom(method, ptr, true)));
  bind(env, envTable, 51, (receiver, method, ptr) => callObject(receiver, method, argumentsFrom(method, ptr, false)));
  for (const start of [52, 129, 132, 141]) {
    bind(env, envTable, start, (receiver, method, ...args) => callObject(receiver, method, args));
    bind(env, envTable, start + 1, (receiver, method, ptr) => callObject(receiver, method, argumentsFrom(method, ptr, true)));
    bind(env, envTable, start + 2, (receiver, method, ptr) => callObject(receiver, method, argumentsFrom(method, ptr, false)));
  }
  const returnFloat = value => {
    if (typeof value !== 'number') throw new Error('JNI float method did not return a number');
    new DataView(e.memory.buffer).setFloat32(guestContext + 256, value, true);
    return 0n;
  };
  bind(env, envTable, 55, (receiver, method, ...args) => returnFloat(callObject(receiver, method, directArguments(method, args))));
  bind(env, envTable, 56, (receiver, method, ptr) => returnFloat(callObject(receiver, method, argumentsFrom(method, ptr, true))));
  bind(env, envTable, 57, (receiver, method, ptr) => returnFloat(callObject(receiver, method, argumentsFrom(method, ptr, false))));
  bind(env, envTable, 61, (receiver, method, ...args) => callObject(receiver, method, args));
  bind(env, envTable, 62, (receiver, method, ptr) => callObject(receiver, method, argumentsFrom(method, ptr, true)));
  bind(env, envTable, 63, (receiver, method, ptr) => callObject(receiver, method, argumentsFrom(method, ptr, false)));
  const callNonvirtualObject = (receiver, clazz, method, args, form) => {
    const owner = names.get(clazz), record = methodRefs.get(method);
    if (!record || record.isStatic || record.owner !== owner || !/\)(?:L|\[)/.test(record.sig))
      return jniUnavailable('java/lang/NoSuchMethodError', `${owner ?? 'unknown class'}: invalid nonvirtual object method ID`);
    if (!receiver) return jniUnavailable('java/lang/NullPointerException', `${owner}.${record.name}${record.sig}`);
    return callObject(receiver, method, form === undefined ? args : argumentsFrom(method, args, form), true);
  };
  bind(env, envTable, 64, (receiver, clazz, method, ...args) => callNonvirtualObject(receiver, clazz, method, args));
  bind(env, envTable, 65, (receiver, clazz, method, ptr) => callNonvirtualObject(receiver, clazz, method, ptr, true));
  bind(env, envTable, 66, (receiver, clazz, method, ptr) => callNonvirtualObject(receiver, clazz, method, ptr, false));
  const lookupInstanceField = (clazz, name, sig) => {
    const key = `${names.get(clazz)}.${name}:${sig}`;
    if (key !== 'android/content/pm/ApplicationInfo.splitPublicSourceDirs:[Ljava/lang/String;' &&
        key !== 'android/content/pm/ApplicationInfo.targetSdkVersion:I' &&
        key !== 'android/content/pm/ApplicationInfo.metaData:Landroid/os/Bundle;' &&
        key !== 'android/content/pm/PackageItemInfo.metaData:Landroid/os/Bundle;' &&
        !/^android\/content\/pm\/ApplicationInfo\.(dataDir|sourceDir|publicSourceDir|packageName):Ljava\/lang\/String;$/.test(key) &&
        key !== 'android/content/pm/PackageInfo.versionName:Ljava/lang/String;' &&
        key !== 'android/content/pm/PackageInfo.versionCode:I' && key !== 'android/os/Message.what:I' &&
        !/^com\/unity3d\/player\/UnityPlayerActivity\.mUnityPlayer:L(?:java\/lang\/Object|com\/unity3d\/player\/UnityPlayer(?:ForActivityOrService)?);$/.test(key) &&
        !/^android\/util\/DisplayMetrics\.(widthPixels|heightPixels|densityDpi):I$/.test(key))
      return 0n;
    for (const [ref, field] of instanceFields) if (field.key === key) return ref;
    const ref = allocateHandle();
    const appString = key.startsWith('android/content/pm/ApplicationInfo.') && sig === 'Ljava/lang/String;'
      ? {dataDir: '/data', sourceDir: '/base.apk', publicSourceDir: '/base.apk', packageName: options.packageName}[name]
      : undefined;
    const value = name === 'versionCode' ? BigInt(options.versionCode ?? 0)
      : name === 'targetSdkVersion' ? BigInt(options.targetSdkVersion ?? 1)
      : name === 'versionName' && options.versionName ? newObject('java/lang/String', options.versionName)
      : appString !== undefined ? newObject('java/lang/String', appString) : 0n;
    instanceFields.set(ref, {key, clazz, value, sig});
    return ref;
  };
  bind(env, envTable, 94, (clazz, namePtr, sigPtr) => {
    const name = cstring(namePtr), sig = cstring(sigPtr);
    return lookupInstanceField(clazz, name, sig) || jniUnavailable('java/lang/NoSuchFieldError', `${names.get(clazz)}.${name}:${sig}`);
  });
  const readInstanceField = (receiver, ref, integer) => {
    const field = instanceFields.get(ref);
    const clazz = objects.get(receiver)?.clazz;
    const inherited = field?.key === 'android/content/pm/PackageItemInfo.metaData:Landroid/os/Bundle;' &&
      clazz === classes.get('android/content/pm/ApplicationInfo');
    if (!field || (!inherited && clazz !== field.clazz) || (field.sig === 'I') !== integer)
      throw new Error('invalid Java object field access');
    if (field.key === 'android/os/Message.what:I') return objects.get(receiver).value.what;
    if (field.key.startsWith('com/unity3d/player/UnityPlayerActivity.mUnityPlayer:'))
      return objects.get(receiver).value?.player ?? 0n;
    if (field.key.startsWith('android/util/DisplayMetrics.'))
      return objects.get(receiver).value[field.key.split('.')[1].split(':')[0]];
    return field.value;
  };
  bind(env, envTable, 95, (receiver, ref) => readInstanceField(receiver, ref, false));
  bind(env, envTable, 100, (receiver, ref) => readInstanceField(receiver, ref, true));
  bind(env, envTable, 113, (clazz, name, sig) => lookupMethod(clazz, name, sig, true));
  for (const slot of [114, 117])
    bind(env, envTable, slot, (clazz, method, ...args) => callObject(clazz, method, args));
  for (const slot of [115, 116, 118, 119]) {
    bind(env, envTable, slot, (clazz, method, ptr) => methodRefs.get(method)
      ? callObject(clazz, method, argumentsFrom(method, ptr, slot === 115 || slot === 118))
      : jniUnavailable('java/lang/NoSuchMethodError', `${names.get(clazz) ?? 'unknown class'}: invalid method ID`));
  }
  const staticFieldIds = new Map();
  let currentActivity = javaHeap?.currentActivity ?? 0n;
  const lookupStaticField = (clazz, name, sig) => {
    const owner = names.get(clazz);
    const key = `${owner}.${name}:${sig}`;
    if (staticFieldIds.has(key)) return staticFieldIds.get(key);
    let value;
    if (owner === 'com/unity3d/player/UnityPlayer' && name === 'currentActivity' &&
        (sig === 'Landroid/app/Activity;' || sig === 'Ljava/lang/Object;'))
      value = () => currentActivity;
    else if (key === 'android/content/Intent.ACTION_MAIN:Ljava/lang/String;')
      value = newObject('java/lang/String', 'android.intent.action.MAIN');
    else if (key === 'android/content/Intent.CATEGORY_LAUNCHER:Ljava/lang/String;')
      value = newObject('java/lang/String', 'android.intent.category.LAUNCHER');
    else if (key === 'android/provider/Settings$Secure.ANDROID_ID:Ljava/lang/String;')
      value = newObject('java/lang/String', 'android_id');
    else if (key === 'android/os/Build$VERSION.SDK_INT:I') value = 22n;
    else if (key === 'android/os/Build$VERSION.INCREMENTAL:Ljava/lang/String;')
      value = newObject('java/lang/String', 'web-runtime');
    else if (key === 'android/os/Build$VERSION.RELEASE:Ljava/lang/String;')
      value = newObject('java/lang/String', '5.1'); // Matches the emulated Android API level 22.
    else if (key === 'android/content/Context.MODE_PRIVATE:I') value = 0n;
    else if (key === 'android/content/pm/PackageManager.GET_INTENT_FILTERS:I') value = 32n;
    else if (key === 'android/content/pm/PackageManager.GET_META_DATA:I') value = 128n;
    else if (key === 'android/content/Context.VIBRATOR_SERVICE:Ljava/lang/String;')
      value = newObject('java/lang/String', 'vibrator');
    else if (key === 'android/os/Environment.MEDIA_MOUNTED:Ljava/lang/String;')
      value = newObject('java/lang/String', 'mounted');
    else if (key === 'android/os/Environment.MEDIA_MOUNTED_READ_ONLY:Ljava/lang/String;')
      value = newObject('java/lang/String', 'mounted_ro');
    else if (key === 'android/content/Context.DISPLAY_SERVICE:Ljava/lang/String;')
      value = newObject('java/lang/String', 'display');
    else if (key === 'android/content/Context.AUDIO_SERVICE:Ljava/lang/String;')
      value = newObject('java/lang/String', 'audio');
    else if (key === 'android/content/Context.MEDIA_ROUTER_SERVICE:Ljava/lang/String;')
      value = newObject('java/lang/String', 'media_router');
    else if (key === 'android/content/Context.LOCATION_SERVICE:Ljava/lang/String;')
      value = newObject('java/lang/String', 'location');
    else if (key === 'android/content/Context.INPUT_SERVICE:Ljava/lang/String;')
      value = newObject('java/lang/String', 'input');
    else if (key === 'android/media/AudioManager.PROPERTY_OUTPUT_FRAMES_PER_BUFFER:Ljava/lang/String;')
      value = newObject('java/lang/String', 'android.media.property.OUTPUT_FRAMES_PER_BUFFER');
    else if (key === 'android/media/AudioManager.PROPERTY_OUTPUT_SAMPLE_RATE:Ljava/lang/String;')
      value = newObject('java/lang/String', 'android.media.property.OUTPUT_SAMPLE_RATE');
    else if (key === 'android/media/AudioManager.STREAM_MUSIC:I') value = 3n;
    else if (key === 'android/media/AudioManager.GET_DEVICES_OUTPUTS:I') value = 2n;
    else if (key === 'android/media/MediaRouter.ROUTE_TYPE_LIVE_AUDIO:I') value = 1n;
    else if (key === 'android/media/MediaRouter.ROUTE_TYPE_LIVE_VIDEO:I') value = 2n;
    else if (key === 'android/media/MediaRouter.ROUTE_TYPE_USER:I') value = 0x800000n;
    else if (key === 'android/content/pm/PackageManager.FEATURE_AUDIO_LOW_LATENCY:Ljava/lang/String;')
      value = newObject('java/lang/String', 'android.hardware.audio.low_latency');
    else if (sig === 'Ljava/lang/String;' && names.get(clazz) === 'android/os/Build' &&
             ['MANUFACTURER', 'BRAND', 'MODEL', 'DEVICE', 'PRODUCT', 'HARDWARE', 'BOARD', 'FINGERPRINT', 'DISPLAY', 'ID'].includes(name))
      value = newObject('java/lang/String', name === 'MODEL' ? 'ANDWASM Browser' : 'andwasm');
    else if (owner === 'android/content/pm/ActivityInfo' && sig === 'I' && name.startsWith('SCREEN_ORIENTATION_')) {
      const orientations = ['LANDSCAPE', 'PORTRAIT', 'USER', 'BEHIND', 'SENSOR', 'NOSENSOR',
        'SENSOR_LANDSCAPE', 'SENSOR_PORTRAIT', 'REVERSE_LANDSCAPE', 'REVERSE_PORTRAIT', 'FULL_SENSOR',
        'USER_LANDSCAPE', 'USER_PORTRAIT', 'FULL_USER', 'LOCKED'];
      const orientation = name.slice('SCREEN_ORIENTATION_'.length);
      const index = orientations.indexOf(orientation);
      if (index < 0 && orientation !== 'UNSPECIFIED') return 0n;
      value = BigInt(index);
    }
    else if (key === 'android/content/pm/PackageManager.PERMISSION_GRANTED:I') value = 0n;
    else if (key === 'android/content/pm/PackageManager.PERMISSION_DENIED:I') value = -1n;
    else return 0n;
    if (sig === 'Ljava/lang/String;') {
      const text = javaString(value);
      localFrames.at(-1)?.delete(value);
      dropObject(value);
      value = () => newObject('java/lang/String', text);
    }
    const ref = allocateHandle();
    staticFields.set(ref, {clazz, value, sig});
    staticFieldIds.set(key, ref);
    return ref;
  };
  bind(env, envTable, 144, (clazz, namePtr, sigPtr) => {
    const name = cstring(namePtr), sig = cstring(sigPtr);
    const field = lookupStaticField(clazz, name, sig);
    if (field) return field;
    return jniUnavailable('java/lang/NoSuchFieldError', `${names.get(clazz)}.${name}:${sig}`);
  });
  const readStaticField = (clazz, field, object) => {
    const record = staticFields.get(field);
    if (!record || record.clazz !== clazz || (object ? !/^[L[]/.test(record.sig) : record.sig !== 'I'))
      throw new Error('invalid static Java field');
    return typeof record.value === 'function' ? record.value() : record.value;
  };
  bind(env, envTable, 145, (clazz, field) => readStaticField(clazz, field, true));
  bind(env, envTable, 150, (clazz, field) => readStaticField(clazz, field, false));
  bind(env, envTable, 167, text => newObject('java/lang/String', cstring(text)));
  const byteArrayName = '[B';
  if (!classes.has(byteArrayName)) {
    const ref = handle;
    handle += 8n;
    classes.set(byteArrayName, ref);
    names.set(ref, byteArrayName);
  }
  const byteArray = ref => {
    const entry = objects.get(ref);
    if (entry?.clazz !== classes.get(byteArrayName)) throw new Error('invalid Java byte array');
    return entry.value;
  };
  bind(env, envTable, 176, length => {
    const n = Number(BigInt.asIntN(32, length));
    if (n < 0) throw new Error('negative Java byte array length');
    return newObject(byteArrayName, new Uint8Array(n));
  });
  const byteRegion = (ref, offset, length, ptr, write) => {
    const bytes = byteArray(ref);
    const n = Number(BigInt.asIntN(32, length)), start = Number(BigInt.asIntN(32, offset));
    if (n < 0 || start < 0 || start + n > bytes.length) throw new Error('Java byte array region out of bounds');
    if (n) {
      const region = bytes.subarray(start, start + n), guest = bytesAt(ptr, BigInt(n));
      if (write) region.set(guest);
      else guest.set(region);
    }
    return 0n;
  };
  bind(env, envTable, 200, (ref, start, size, dst) => byteRegion(ref, start, size, dst, false));
  bind(env, envTable, 208, (ref, start, size, src) => byteRegion(ref, start, size, src, true));
  // JNI jvalue regions are little-endian regardless of the host.
  for (const [kind, ArrayType, suffix, slot] of [
    ['J', BigInt64Array, 'BigInt64', 180], ['F', Float32Array, 'Float32', 181], ['D', Float64Array, 'Float64', 182],
  ]) {
    const name = `[${kind}`, width = ArrayType.BYTES_PER_ELEMENT;
    if (!classes.has(name)) {
      const ref = handle;
      handle += 8n;
      classes.set(name, ref);
      names.set(ref, name);
    }
    const array = ref => {
      const entry = objects.get(ref);
      if (entry?.clazz !== classes.get(name)) throw new Error(`invalid Java ${name} array`);
      return entry.value;
    };
    bind(env, envTable, slot, length => {
      const n = Number(BigInt.asIntN(32, length));
      if (n < 0) throw new Error(`negative Java ${name} length`);
      return newObject(name, new ArrayType(n));
    });
    const region = (ref, offset, length, ptr, write) => {
      const data = array(ref);
      const n = Number(BigInt.asIntN(32, length)), start = Number(BigInt.asIntN(32, offset));
      if (n < 0 || start < 0 || start + n > data.length) throw new Error(`Java ${name} region out of bounds`);
      if (n) {
        const v = view(ptr, n * width);
        for (let i = 0; i < n; ++i) {
          if (write) data[start + i] = v[`get${suffix}`](i * width, true);
          else v[`set${suffix}`](i * width, data[start + i], true);
        }
      }
      return 0n;
    };
    bind(env, envTable, slot + 24, (ref, start, size, dst) => region(ref, start, size, dst, false));
    bind(env, envTable, slot + 32, (ref, start, size, src) => region(ref, start, size, src, true));
    const copies = new Map();
    bind(env, envTable, slot + 8, (ref, isCopy) => {
      const n = BigInt(array(ref).length), ptr = reserve(n * BigInt(width) || 1n);
      if (!ptr) return 0n;
      region(ref, 0n, n, ptr, false);
      if (isCopy) view(isCopy, 1).setUint8(0, 1);
      copies.set(ptr, ref);
      return ptr;
    });
    bind(env, envTable, slot + 16, (ref, ptr, mode) => {
      if (copies.get(ptr) !== ref || mode < 0n || mode > 2n) throw new Error(`invalid Java ${name} release`);
      if (mode !== 2n) region(ref, 0n, BigInt(array(ref).length), ptr, true);
      if (mode !== 1n) { copies.delete(ptr); release(ptr); }
      return 0n;
    });
  }
  const byteCopies = new Map();
  const intCopies = new Map();
  bind(env, envTable, 187, (ref, isCopy) => {
    const obj = objects.get(ref);
    if (obj?.clazz !== classes.get('[I')) throw new Error('invalid Java int array');
    const ptr = reserve(BigInt(obj.value.length * 4));
    if (!ptr) return 0n;
    for (let i = 0; i < obj.value.length; ++i) view(ptr + BigInt(i * 4), 4).setInt32(0, obj.value[i], true);
    if (isCopy) view(isCopy, 1).setUint8(0, 1);
    intCopies.set(ptr, ref);
    return ptr;
  });
  bind(env, envTable, 195, (ref, ptr, mode) => {
    if (intCopies.get(ptr) !== ref || mode < 0n || mode > 2n) throw new Error('invalid Java int array release');
    const data = objects.get(ref).value;
    if (mode !== 2n)
      for (let i = 0; i < data.length; ++i) data[i] = view(ptr + BigInt(i * 4), 4).getInt32(0, true);
    if (mode !== 1n) { intCopies.delete(ptr); release(ptr); }
    return 0n;
  });
  bind(env, envTable, 184, (ref, isCopy) => {
    const bytes = byteArray(ref);
    const size = BigInt(bytes.length), ptr = reserve(size);
    if (!ptr) return 0n;
    if (size) bytesAt(ptr, size).set(bytes);
    if (isCopy) view(isCopy, 1).setUint8(0, 1);
    byteCopies.set(ptr, ref);
    return ptr;
  });
  bind(env, envTable, 192, (ref, ptr, mode) => {
    if (byteCopies.get(ptr) !== ref || mode < 0n || mode > 2n)
      throw new Error('invalid Java byte array element release');
    const bytes = byteArray(ref);
    if (mode !== 2n && bytes.length) bytes.set(bytesAt(ptr, BigInt(bytes.length)));
    if (mode !== 1n) { byteCopies.delete(ptr); release(ptr); }
    return 0n;
  });
  bind(env, envTable, 171, ref => {
    const object = objects.get(ref);
    if (!object || !names.get(object.clazz)?.startsWith('[')) throw new Error('invalid Java array');
    return BigInt(object.value.length);
  });
  bind(env, envTable, 172, (length, clazz, initial) => {
    const n = Number(BigInt.asIntN(32, length)), name = names.get(clazz);
    if (!name || n < 0 || n > 0xffffff || (initial && !objects.has(initial) && !names.has(initial)))
      throw new Error('invalid Java object array allocation');
    const type = name.startsWith('[') ? `[${name}` : `[L${name};`;
    if (!classes.has(type)) {
      const handle = allocateHandle();
      classes.set(type, handle);
      names.set(handle, type);
    }
    return newObject(type, Array(n).fill(initial));
  });
  const arrayElement = (ref, index) => {
    const entry = objects.get(ref);
    const i = Number(BigInt.asIntN(32, index));
    if (!entry || !Array.isArray(entry.value) || i < 0 || i >= entry.value.length)
      throw new Error('invalid Java object array element');
    return [entry.value, i];
  };
  bind(env, envTable, 173, (ref, index) => {
    const [array, i] = arrayElement(ref, index);
    return array[i];
  });
  bind(env, envTable, 174, (ref, index, value) => {
    const [array, i] = arrayElement(ref, index);
    if (value && !objects.has(value) && !names.has(value)) throw new Error('invalid Java object');
    array[i] = value;
    return 0n;
  });
  const javaString = ref => {
    const entry = objects.get(ref);
    if (entry?.clazz !== classes.get('java/lang/String') || typeof entry.value !== 'string')
      throw new Error('invalid jstring');
    return entry.value;
  };
  const utf16Copies = new Map();
  bind(env, envTable, 163, (ptr, rawLength) => {
    const length = Number(BigInt.asIntN(32, rawLength));
    if (length < 0 || (length > 0 && !ptr)) throw new Error('invalid JNI NewString input');
    let text = '';
    for (let i = 0; i < length; i += 4096) {
      const count = Math.min(4096, length - i);
      const chars = view(ptr + BigInt(i * 2), count * 2);
      const codes = new Array(count);
      for (let j = 0; j < count; ++j) codes[j] = chars.getUint16(j * 2, true);
      text += String.fromCharCode(...codes);
    }
    return newObject('java/lang/String', text);
  });
  bind(env, envTable, 164, ref => BigInt(javaString(ref).length));
  bind(env, envTable, 165, (ref, isCopy) => {
    const text = javaString(ref);
    const ptr = reserve(BigInt(text.length * 2 + 2));
    if (!ptr) return 0n;
    const dest = view(ptr, text.length * 2 + 2);
    for (let i = 0; i < text.length; ++i) dest.setUint16(i * 2, text.charCodeAt(i), true);
    dest.setUint16(text.length * 2, 0, true);
    if (isCopy) view(isCopy, 1).setUint8(0, 1);
    utf16Copies.set(ptr, ref);
    return ptr;
  });
  bind(env, envTable, 166, (ref, ptr) => {
    if (utf16Copies.get(ptr) !== ref) throw new Error('invalid ReleaseStringChars pointer');
    utf16Copies.delete(ptr);
    return release(ptr);
  });
  const mutfSize = text => {
    let n = 0;
    for (let i = 0; i < text.length; ++i) {
      const c = text.charCodeAt(i);
      n += c > 0x7ff ? 3 : c === 0 || c > 0x7f ? 2 : 1;
    }
    return n;
  };
  bind(env, envTable, 168, ref => BigInt(mutfSize(javaString(ref))));
  bind(env, envTable, 169, (ref, isCopy) => {
    const text = javaString(ref);
    const size = BigInt(mutfSize(text)) + 1n;
    const ptr = reserve(size);
    if (!ptr) return 0n;
    const dst = bytesAt(ptr, size);
    let n = 0;
    for (let i = 0; i < text.length; ++i) {
      const c = text.charCodeAt(i);
      if (c > 0x7ff) dst[n++] = 0xe0 | c >> 12;
      if (c > 0x7ff) dst[n++] = 0x80 | (c >> 6 & 63);
      else if (!c || c > 0x7f) dst[n++] = 0xc0 | c >> 6;
      dst[n++] = c > 0 && c < 0x80 ? c : 0x80 | (c & 63);
    }
    dst[n] = 0;
    if (isCopy) view(isCopy, 1).setUint8(0, 1);
    utfCopies.set(ptr, ref);
    return ptr;
  });
  bind(env, envTable, 170, (ref, ptr) => {
    if (utfCopies.get(ptr) !== ref) throw new Error('invalid ReleaseStringUTFChars pointer');
    utfCopies.delete(ptr);
    return release(ptr);
  });
  let exception = null;
  bind(env, envTable, 7, ref => {
    const method = objects.get(ref);
    if (method?.clazz !== classes.get('java/lang/reflect/Method') &&
        method?.clazz !== classes.get('java/lang/reflect/Constructor')) return 0n;
    return method.value.id;
  });
  bind(env, envTable, 8, ref => {
    const field = objects.get(ref);
    return field?.clazz === classes.get('java/lang/reflect/Field') ? field.value.id : 0n;
  });
  bind(env, envTable, 6, namePtr => {
    const name = cstring(namePtr);
    const clazz = classes.get(name);
    if (clazz !== undefined) return clazz;
    return jniUnavailable('java/lang/NoClassDefFoundError', name);
  });
  bind(env, envTable, 13, ref => {
    const throwable = objects.get(ref);
    if (!throwable) return -1n;
    exception = throwable;
    return 0n;
  });
  // A pending throwable outlives the JNI frame in which it was raised.
  bind(env, envTable, 15, () => exception ? localObject(exception) : 0n);
  bind(env, envTable, 17, () => { exception = null; return 0n; });
  const releaseLocal = ref => {
    for (const frame of localFrames) {
      if (!frame.delete(ref)) continue;
      if (!globalRefs.has(ref)) dropObject(ref);
      return;
    }
  };
  bind(env, envTable, 19, raw => {
    const capacity = BigInt.asIntN(32, raw);
    if (capacity < 0n) return -1n;
    localFrames.push(new Set());
    return 0n;
  });
  bind(env, envTable, 20, result => {
    const frame = localFrames.pop();
    if (!frame) throw new Error('unbalanced JNI PopLocalFrame');
    for (const ref of frame) {
      if (ref === result) localFrames.at(-1)?.add(ref);
      else if (!globalRefs.has(ref)) dropObject(ref);
    }
    return result;
  });
  const weakRefs = javaHeap?.weakRefs ?? new Map();
  const promoteWeak = ref => {
    const weak = weakRefs.get(ref);
    if (!weak) return ref;
    if (names.has(weak.ref)) return weak.ref;
    const object = weak.object?.deref();
    if (!object) return 0n;
    if (objects.get(weak.ref) !== object) {
      weak.ref = newObject(names.get(object.clazz), object.value);
      weak.object = new WeakRef(objects.get(weak.ref));
    }
    return weak.ref;
  };
  bind(env, envTable, 21, object => {
    object = promoteWeak(object);
    if (objects.has(object)) globalRefs.set(object, (globalRefs.get(object) ?? 0) + 1);
    return object;
  });
  bind(env, envTable, 22, object => {
    const count = globalRefs.get(object);
    if (count === 1) globalRefs.delete(object);
    else if (count) globalRefs.set(object, count - 1);
    return 0n;
  });
  bind(env, envTable, 23, object => { releaseLocal(object); return 0n; });
  bind(env, envTable, 24, (left, right) => {
    const a = promoteWeak(left), b = promoteWeak(right);
    const object = objects.get(a);
    return BigInt(a === b || Boolean(object && object === objects.get(b)));
  });
  bind(env, envTable, 25, object => promoteWeak(object));
  bind(env, envTable, 226, ref => {
    ref = promoteWeak(ref);
    if (!ref) return 0n;
    const object = objects.get(ref);
    if (!object && !names.has(ref)) throw new Error('invalid weak JNI reference');
    const weak = allocateHandle();
    weakRefs.set(weak, {ref, object: object ? new WeakRef(object) : null});
    return weak;
  });
  bind(env, envTable, 227, weak => { weakRefs.delete(weak); return 0n; });
  bind(env, envTable, 228, () => {
    if (exception && options.verboseNativeLog) {
      const lr = new DataView(e.memory.buffer).getBigUint64(guestContext + 240, true);
      options.onNativeLog?.('warn', `[jni] pending at ${lr.toString(16)}: ${exception.value}`);
    }
    return BigInt(exception !== null);
  });
  bind(env, envTable, 18, msg => { throw new Error(`JNI FatalError: ${cstring(msg)}`); });
  bind(env, envTable, 215, (clazz, ptr, rawCount) => {
    const name = names.get(clazz);
    const count = Number(BigInt.asIntN(32, rawCount));
    if (!name || count < 0 || count > 4096 || (count && !ptr)) return -1n;
    const entries = [];
    for (let i = 0; i < count; ++i) {
      const p = ptr + BigInt(i * 24);
      const addr = get(p + 16n);
      if (!addr) return -1n;
      entries.push([`${cstring(get(p))}${cstring(get(p + 8n))}`, addr]);
    }
    if (!methods.has(name)) methods.set(name, new Map());
    for (const [key, value] of entries) methods.get(name).set(key, value);
    return 0n;
  });
  bind(env, envTable, 216, clazz => {
    const name = names.get(clazz);
    if (!name) return -1n;
    methods.delete(name);
    return 0n;
  });
  const directBuffer = ref => {
    const obj = objects.get(ref);
    return obj?.clazz === classes.get(directBufferClass) ? obj.value : null;
  };
  bind(env, envTable, 229, (address, size) =>
    address && size >= 0n && size <= 0x7fffffffn ? newObject(directBufferClass, {address, size}) : 0n);
  bind(env, envTable, 230, ref => directBuffer(ref)?.address ?? 0n);
  bind(env, envTable, 231, ref => directBuffer(ref)?.size ?? -1n);
  for (let slot = 4; slot <= 232; ++slot) {
    if (!callbacks.has(TOKEN_BASE + BigInt(slot + 1)))
      bind(env, envTable, slot, () => { throw new Error(`unimplemented JNIEnv slot ${slot}`); });
  }
  let looperContext;
  function runLooper(port, {target, swappyPeer, audio}) {
    if (audio) return new Promise(resolve => {
      const state = {};
      const finish = () => { stopAudio(state); resolve(); };
      port.onmessage = ({data}) => { if (data.type === 'quit') finish(); };
      const {onPcm = (pcm, rate, frames, channels) => self.postMessage({pcm, rate, frames, channels}, [pcm]),
        onError = error => self.postMessage({audioError: error.stack ?? String(error)})} = options.fmod ?? {};
      pumpAudio(newObject(fmodClass, state), state, audio.info, audio.mix, onPcm, error => {
        onError(error);
        finish();
      });
    });
    if (swappyPeer) return new Promise((resolve, reject) => {
      let timer;
      const schedule = () => {
        if (timer !== undefined) return;
        timer = setTimeout(() => {
          timer = undefined;
          try {
            e.invoke_jni_thread(target, thread.low, thread.top, thread.tls,
              env, swappyLoop.receiver, swappyPeer, monotonicNs(), 0n, 0n, 0n, 0n);
          } catch (error) { reject(error); }
        }, 1000 / 60);
      };
      port.onmessage = ({data}) => {
        if (data.type === 'quit') {
          clearTimeout(timer);
          resolve();
        } else if (data.type === 'frame') {
          swappyLoop = {receiver: data.receiver, schedule};
          schedule();
        }
      };
    });
    return new Promise((resolve, reject) => {
      const context = makeJavaLooper(target, reject);
      port.onmessage = ({data}) => {
        if (data.type === 'quit') { context.close(); resolve(); return; }
        for (const [ref, peer] of data.proxies) context.proxies.set(ref, peer);
        if (data.delay) setTimeout(() => context.deliver(data.type, data.peer, data.value), data.delay);
        else context.deliver(data.type, data.peer, data.value);
      };
    });
  }
  function makeJavaLooper(target, fail) {
    let frameCount = 0, closed = false;
    let pending;
    const context = {frames: new Map(), proxies: new Map(), close() {
      closed = true;
      for (const timer of context.frames.values()) clearTimeout(timer);
      context.frames.clear();
    }, deliver(type, peer, value) {
      if (!continuation) return deliver(type, peer, value);
      pending = (pending ?? Promise.resolve()).then(() => deliver(type, peer, value));
    }};
    function deliver(type, peer, value) {
      if (closed) return;
      const previous = looperContext;
      looperContext = context;
      const frame = new Set();
      localFrames.push(frame);
      try {
        const owner = {handleMessage: 'android/os/Handler$Callback', run: 'java/lang/Runnable',
          doFrame: 'android/view/Choreographer$FrameCallback'}[type];
        if (!owner) throw new Error(`unknown Java looper event ${type}`);
        const ref = newObject(proxyClass, {peer});
        const sig = {handleMessage: '(Landroid/os/Message;)Z', run: '()V', doFrame: '(J)V'}[type];
        const method = newObject('java/lang/reflect/Method', {name: type, id: methodId(owner, type, sig, false)});
        const arg = type === 'handleMessage' ? newObject('android/os/Message', {what: value})
          : type === 'doFrame' ? newObject('java/lang/Long', value) : 0n;
        const args = [env, ref, peer, classes.get(owner), method, arg ? newObject('[Ljava/lang/Object;', [arg]) : 0n, 0n, 0n];
        const result = thread ? invokeGuest(e.invoke_jni_thread, target, thread.low, thread.top, thread.tls, ...args)
          : invokeGuest(e.invoke_native, target, ...args);
        if (result instanceof Promise) return result.then(log, failed).finally(cleanup);
        log();
      } catch (error) { failed(error); }
      cleanup();
      function log() {
        if (type === 'doFrame' && options.verboseNativeLog && ++frameCount % 60 === 0)
          options.onNativeLog?.('warn', `[looper] frame ${frameCount}: ${value}`);
      }
      function failed(error) { context.close(); fail(error); }
      function cleanup() {
        localFrames.pop();
        for (const ref of frame) if (!globalRefs.has(ref) && ref !== context.choreographer) dropObject(ref);
        looperContext = previous;
      }
    }
    return context;
  }
  return {
    ...(continuation ? {deliverParkedSignals} : {}),
    ...(signals && continuation ? {pumpSignals} : {}),
    ...(thread ? {runLooper} : {}),
    ...(options.diagnostics ? {diagnostics: view} : {}),
    ...(thread ? {runThread() {
      const invoke = (target, arg) => invokeGuest(e.invoke_thread, target, arg, thread.low, thread.top, thread.tls);
      function destructors(pass, result) {
        if (pass === 4 || !specific.size) return result;
        const values = [...specific];
        specific.clear();
        let pending;
        for (const [key, value] of values) {
          const destructor = keyDefinition(key);
          if (destructor > 1n) pending = after(pending, () => invoke(destructor, value));
        }
        return after(pending, () => destructors(pass + 1, result));
      }
      return after(invoke(thread.entry, thread.arg), result => destructors(0, result));
    }} : {}),
    onLoad: () => after(invokeGuest(e.run, vm, 0n, 0n, 0n, 0n, 0n, 0n, 0n), value => Number(BigInt.asIntN(32, value))),
    pollActivityEvents: () => nativeLooper.ALooper_pollOnce(0n, 0n, 0n, 0n, 0n, 0n, 0n, 0n, 0n),
    methods,
    deliverReflectionCallback,
    initializeLinkedJni(library) {
      const target = linkedLibraries.get(library)?.symbols.get('JNI_OnLoad');
      if (target === undefined) return;
      return after(invokeGuest(e.invoke_native, target, vm, 0n, 0n, 0n, 0n, 0n, 0n, 0n), value => {
        const version = Number(BigInt.asIntN(32, value));
        if (![0x00010002, 0x00010004, 0x00010006, 0x00010008].includes(version))
          throw new Error(`${library}: unexpected JNI version ${version}`);
      });
    },
    invokeNative(clazz, receiver, method, ...args) {
      const target = methods.get(clazz)?.get(method);
      if (!target) throw new Error(`unregistered JNI method: ${clazz}.${method}`);
      if (args.length > 6) throw new Error('stack-passed JNI arguments are not supported');
      if (receiver && !names.has(receiver) && !objects.has(receiver)) throw new Error('invalid JNI receiver');
      const regs = Array(8).fill(0n);
      regs[0] = env;
      regs[1] = receiver || classes.get(clazz);
      for (let i = 0; i < args.length; ++i) regs[i + 2] = BigInt(args[i]);
      return invokeGuest(e.invoke_native, target, ...regs);
    },
    classRef: name => classes.get(name) ?? 0n,
    setCurrentActivity(ref, player) {
      const activity = objects.get(ref);
      if (activity?.clazz !== classes.get('com/unity3d/player/UnityPlayerActivity'))
        throw new Error('invalid Unity activity');
      currentActivity = ref;
      if (player) {
        if (!isUnityPlayer(names.get(objects.get(player)?.clazz)))
          throw new Error('invalid Unity player');
        activity.value = {player};
      }
    },
    newObject,
    injectTouch(player, pos, down) {
      const event = newObject(motionClass, {...pos, time: monotonicNs() / 1000000n, down});
      const drop = () => { if (!globalRefs.has(event)) dropObject(event); };
      try {
        const clazz = 'com/unity3d/player/UnityPlayer';
        const modern = 'nativeInjectEvent(Landroid/view/InputEvent;I)Z';
        const result = methods.get(clazz)?.has(modern) ? this.invokeNative(clazz, player, modern, event, 0n)
          : this.invokeNative(clazz, player, 'nativeInjectEvent(Landroid/view/InputEvent;)Z', event);
        if (result instanceof Promise) return result.finally(drop);
        drop();
        return result;
      } catch (error) { drop(); throw error; }
    },
    uptimeMillis: () => monotonicNs() / 1000000n,
  };
}
