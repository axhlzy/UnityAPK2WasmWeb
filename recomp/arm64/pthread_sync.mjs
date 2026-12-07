const OK = 0n, EPERM = 1n, EAGAIN = 11n, EBUSY = 16n, EINVAL = 22n;
const EDEADLK = 35n, EOVERFLOW = 75n, ENOTSUP = 95n, ETIMEDOUT = 110n;
const REALTIME = 0, MONOTONIC = 1;
const MUTEX_TYPE = 0xf, MUTEX_SHARED = 0x10, MUTEX_PROTOCOL = 0x20;
const MUTEX_ATTRS = MUTEX_TYPE | MUTEX_SHARED | MUTEX_PROTOCOL;
const COND_SHARED = 1, COND_CLOCK = 2, COND_FLAGS = COND_SHARED | COND_CLOCK;
const RECURSIVE = 1, ERRORCHECK = 2;
const CONTENDED = -0x80000000, OWNER_MASK = 0x7fffffff;
const SEM_MAX = 0x3fffffff;
const intArg = arg => Number(BigInt.asIntN(32, arg));
const valid = ptr => ptr > 0n && (ptr & 3n) === 0n;
const validClock = clock => clock === REALTIME || clock === MONOTONIC;
const after = (value, next) => value instanceof Promise ? value.then(next) : next(value);

// Bind once per guest worker. Every word view must address the same shared guest memory.
export function makePthreadSync({word, threadId, setErrno, checkAbort, monotonicNs, onBlocked, canBlock = true,
  waitAsync, notify = Atomics.notify}) {
  if (!Number.isInteger(threadId) || threadId < 1 || threadId > OWNER_MASK)
    throw new RangeError('invalid guest pthread id');

  function timespec(ptr) {
    if (!valid(ptr)) return undefined;
    const ns = Atomics.load(word(ptr + 8n), 0) >>> 0;
    if (ns >= 1e9 || Atomics.load(word(ptr + 12n), 0) !== 0) return undefined;
    const seconds = (BigInt(Atomics.load(word(ptr + 4n), 0)) << 32n) |
      BigInt(Atomics.load(word(ptr), 0) >>> 0);
    return seconds * 1000000000n + BigInt(ns);
  }

  // Return false only on deadline expiration; an expected-value mismatch is a wakeup.
  function wait(cell, expected, deadline, clock) {
    // Atomics.wait uses a relative clock. Resample realtime after each slice.
    const limit = checkAbort ? 250 : clock === REALTIME ? 1000 : 0x7fffffff;
    const begin = onBlocked ? performance.now() : 0;
    let reported = false;
    function step() {
      for (;;) {
        checkAbort?.();
        if (onBlocked && !reported && performance.now() - begin > 1000) {
          onBlocked(expected);
          reported = true;
        }
        let ms = checkAbort ? limit : Infinity, expired = false;
        if (deadline !== undefined) {
          const now = clock === REALTIME ? BigInt(Date.now()) * 1000000n : monotonicNs();
          const remaining = deadline - now;
          expired = remaining <= 0n;
          ms = expired ? 0 : Math.min(Number(remaining) / 1e6, limit);
        }
        if (!canBlock) {
          if (Atomics.load(cell, 0) !== expected) return true;
          if (expired) return false;
          throw new Error('guest synchronization requires a worker that can run concurrently');
        }
        const result = (waitAsync ?? Atomics.wait)(cell, 0, expected, ms);
        if (result instanceof Promise) return result.then(status => status !== 'timed-out' || (!expired && step()));
        if (result !== 'timed-out') return true;
        if (expired) return false;
      }
    }
    return step();
  }

  function attrInit(ptr, low, high = 0) {
    if (!valid(ptr)) return EINVAL;
    Atomics.store(word(ptr + 4n), 0, high); // Both LP64 attribute types are long.
    Atomics.store(word(ptr), 0, low);
    return OK;
  }

  function attrGet(ptr, out, allowed, mask, shift) {
    if (!valid(ptr) || !valid(out)) return EINVAL;
    const state = Atomics.load(word(ptr), 0);
    if (state & ~allowed) return EINVAL;
    Atomics.store(word(out), 0, (state & mask) >> shift);
    return OK;
  }

  function attrSet(ptr, allowed, mask, bits) {
    if (!valid(ptr)) return EINVAL;
    const attr = word(ptr), state = Atomics.load(attr, 0);
    if (state & ~allowed) return EINVAL;
    Atomics.store(attr, 0, (state & ~mask) | bits);
    return OK;
  }

  function mutexType(ptr) {
    if (!valid(ptr)) return EINVAL;
    const header = Atomics.load(word(ptr), 0) & 0xffff;
    if (header & 0x1fff) return EINVAL; // Destroyed or live native mutex, not an initializer.
    return header >>> 14 === 3 ? ENOTSUP : header >>> 14;
  }

  // Keep Bionic's kind/shared bits intact. At +4 a single CAS both claims the
  // mutex and publishes its owner; the sign bit indicates possible sleepers.
  // The owning thread alone accesses the extra recursive count at +8.
  function mutexLock(ptr, tryOnly = false, clock = REALTIME, abstime = 0n) {
    const type = mutexType(ptr);
    if (typeof type === 'bigint') return type;
    const owner = word(ptr + 4n);
    let deadline;
    function step() {
      for (;;) {
        const current = Atomics.load(owner, 0);
        if (current === CONTENDED) return EINVAL; // Destroyed, no owner.
        if (current === 0) {
          if (Atomics.compareExchange(owner, 0, 0, threadId) === 0) return OK;
          continue;
        }
        if ((current & OWNER_MASK) === threadId) {
          if (type === RECURSIVE) {
            const extra = word(ptr + 8n);
            if (Atomics.load(extra, 0) === 0x7ff) return EAGAIN;
            Atomics.add(extra, 0, 1);
            return OK;
          }
          if (tryOnly) return EBUSY;
          if (type === ERRORCHECK || !abstime) return EDEADLK;
        }
        if (tryOnly) return EBUSY;
        if (abstime && deadline === undefined) {
          deadline = timespec(abstime);
          if (deadline === undefined) return EINVAL;
          if (deadline < 0n) return ETIMEDOUT;
        }
        const expected = current | CONTENDED;
        if (expected !== current && Atomics.compareExchange(owner, 0, current, expected) !== current)
          continue;
        const ready = wait(owner, expected, deadline, clock);
        if (ready instanceof Promise) return ready.then(ok => ok ? step() : ETIMEDOUT);
        if (!ready) return ETIMEDOUT;
      }
    }
    return step();
  }

  function mutexUnlock(ptr) {
    const type = mutexType(ptr);
    if (typeof type === 'bigint') return type;
    const owner = word(ptr + 4n), current = Atomics.load(owner, 0);
    if (current === CONTENDED) return EINVAL;
    if ((current & OWNER_MASK) !== threadId) return EPERM;
    if (type === RECURSIVE) {
      const extra = word(ptr + 8n);
      if (Atomics.load(extra, 0) !== 0) {
        Atomics.sub(extra, 0, 1);
        return OK;
      }
    }
    // Wake all on contention: a timed waiter cannot strand other sleepers.
    if (Atomics.exchange(owner, 0, 0) < 0) notify(owner, 0);
    return OK;
  }

  function condWait(ptr, mutex, abstime = 0n, clock) {
    if (!valid(ptr)) return EINVAL;
    let deadline;
    if (abstime) {
      deadline = timespec(abstime);
      if (deadline === undefined) return EINVAL;
      if (deadline < 0n) return ETIMEDOUT;
    }
    const seq = word(ptr), waiters = word(ptr + 4n);
    for (;;) {
      const count = Atomics.load(waiters, 0);
      if (count < 0) return EINVAL;
      if (count === 0x7fffffff) return EAGAIN;
      if (Atomics.compareExchange(waiters, 0, count, count + 1) === count) break;
    }
    const expected = Atomics.load(seq, 0);
    const status = mutexUnlock(mutex);
    if (status !== OK) {
      Atomics.sub(waiters, 0, 1);
      return status;
    }
    const finish = awakened => {
      Atomics.sub(waiters, 0, 1);
      return after(mutexLock(mutex), locked => locked !== OK ? locked : awakened ? OK : ETIMEDOUT);
    };
    const fail = error => after(finish(false), () => { throw error; });
    let ready;
    try { ready = wait(seq, expected, deadline, clock ?? ((expected & COND_CLOCK) >> 1)); }
    catch (error) { return fail(error); }
    return ready instanceof Promise ? ready.then(finish, fail) : finish(ready);
  }

  function condPulse(ptr, count) {
    if (!valid(ptr)) return EINVAL;
    const waiters = Atomics.load(word(ptr + 4n), 0);
    if (waiters < 0) return EINVAL;
    if (waiters !== 0) {
      const seq = word(ptr);
      Atomics.add(seq, 0, 4); // Low bits are the shared and clock flags.
      notify(seq, 0, count);
    }
    return OK;
  }

  function semError(error) {
    setErrno?.(Number(error));
    return -1n;
  }

  // Bionic encodes value in signed bits 31:1 and pshared in bit 0. Value
  // -1 indicates possible sleepers; we reserve -2 for a destroyed semaphore.
  function semWait(ptr, tryOnly = false, clock = REALTIME, abstime) {
    if (!valid(ptr)) return semError(EINVAL);
    const cell = word(ptr);
    let deadline;
    function step() {
      for (;;) {
        const state = Atomics.load(cell, 0), count = state >> 1;
        if (count < -1) return semError(EINVAL);
        if (count > 0) {
          if (Atomics.compareExchange(cell, 0, state, state - 2) === state) return OK;
          continue;
        }
        if (tryOnly) return semError(EAGAIN);
        if (abstime !== undefined && deadline === undefined) {
          deadline = timespec(abstime);
          if (deadline === undefined) return semError(EINVAL);
          if (deadline < 0n) return semError(ETIMEDOUT);
        }
        const expected = -2 | (state & 1);
        if (state !== expected && Atomics.compareExchange(cell, 0, state, expected) !== state)
          continue;
        const ready = wait(cell, expected, deadline, clock);
        if (ready instanceof Promise) return ready.then(ok => ok ? step() : semError(ETIMEDOUT));
        if (!ready) return semError(ETIMEDOUT);
      }
    }
    return step();
  }

  return {
    pthread_mutexattr_init: ptr => attrInit(ptr, 0),
    pthread_mutexattr_destroy: ptr => attrInit(ptr, -1, -1),
    pthread_mutexattr_gettype: (ptr, out) => attrGet(ptr, out, MUTEX_ATTRS, MUTEX_TYPE, 0),
    pthread_mutexattr_settype(ptr, raw) {
      const type = intArg(raw);
      return type < 0 || type > ERRORCHECK ? EINVAL : attrSet(ptr, MUTEX_ATTRS, MUTEX_TYPE, type);
    },
    pthread_mutexattr_getpshared: (ptr, out) => attrGet(ptr, out, MUTEX_ATTRS, MUTEX_SHARED, 4),
    pthread_mutexattr_setpshared(ptr, raw) {
      const shared = intArg(raw);
      return shared !== 0 && shared !== 1 ? EINVAL : attrSet(ptr, MUTEX_ATTRS, MUTEX_SHARED, shared << 4);
    },
    pthread_mutexattr_getprotocol: (ptr, out) => attrGet(ptr, out, MUTEX_ATTRS, MUTEX_PROTOCOL, 5),
    pthread_mutexattr_setprotocol(ptr, raw) {
      if (!valid(ptr)) return EINVAL;
      const protocol = intArg(raw);
      if (protocol === 1) return ENOTSUP; // Workers cannot provide priority inheritance.
      return protocol !== 0 ? EINVAL : attrSet(ptr, MUTEX_ATTRS, MUTEX_PROTOCOL, 0);
    },
    pthread_mutex_init(ptr, attr) {
      if (!valid(ptr) || (attr && !valid(attr))) return EINVAL;
      const flags = attr ? Atomics.load(word(attr), 0) : 0;
      const type = flags & MUTEX_TYPE;
      if ((flags & ~MUTEX_ATTRS) || type > ERRORCHECK) return EINVAL;
      if (flags & MUTEX_PROTOCOL) return ENOTSUP;
      for (let offset = 4n; offset < 40n; offset += 4n) Atomics.store(word(ptr + offset), 0, 0);
      Atomics.store(word(ptr), 0, (type << 14) | ((flags & MUTEX_SHARED) << 9));
      return OK;
    },
    pthread_mutex_destroy(ptr) {
      const type = mutexType(ptr);
      if (typeof type === 'bigint') return type;
      const old = Atomics.compareExchange(word(ptr + 4n), 0, 0, CONTENDED);
      if (old !== 0) return old === CONTENDED ? EINVAL : EBUSY;
      Atomics.store(word(ptr), 0, 0xffff);
      return OK;
    },
    pthread_mutex_lock: ptr => mutexLock(ptr),
    pthread_mutex_trylock: ptr => mutexLock(ptr, true),
    pthread_mutex_unlock: mutexUnlock,
    pthread_mutex_timedlock: (ptr, abs) => mutexLock(ptr, false, REALTIME, abs),
    pthread_mutex_timedlock_monotonic_np: (ptr, abs) => mutexLock(ptr, false, MONOTONIC, abs),
    pthread_mutex_clocklock(ptr, raw, abs) {
      const clock = intArg(raw);
      return validClock(clock) ? mutexLock(ptr, false, clock, abs) : EINVAL;
    },

    pthread_condattr_init: ptr => attrInit(ptr, 0),
    pthread_condattr_destroy: ptr => attrInit(ptr, 0xdeada11d),
    pthread_condattr_getclock: (ptr, out) => attrGet(ptr, out, COND_FLAGS, COND_CLOCK, 1),
    pthread_condattr_setclock(ptr, raw) {
      const clock = intArg(raw);
      return validClock(clock) ? attrSet(ptr, COND_FLAGS, COND_CLOCK, clock << 1) : EINVAL;
    },
    pthread_condattr_getpshared: (ptr, out) => attrGet(ptr, out, COND_FLAGS, COND_SHARED, 0),
    pthread_condattr_setpshared(ptr, raw) {
      const shared = intArg(raw);
      return shared !== 0 && shared !== 1 ? EINVAL : attrSet(ptr, COND_FLAGS, COND_SHARED, shared);
    },
    pthread_cond_init(ptr, attr) {
      if (!valid(ptr) || (attr && !valid(attr))) return EINVAL;
      const flags = attr ? Atomics.load(word(attr), 0) : 0;
      if (flags & ~COND_FLAGS) return EINVAL;
      Atomics.store(word(ptr), 0, flags);
      Atomics.store(word(ptr + 4n), 0, 0);
      return OK;
    },
    pthread_cond_destroy(ptr) {
      if (!valid(ptr)) return EINVAL;
      const old = Atomics.compareExchange(word(ptr + 4n), 0, 0, -1);
      if (old !== 0) return old < 0 ? EINVAL : EBUSY;
      Atomics.store(word(ptr), 0, 0xdeadc04d);
      return OK;
    },
    pthread_cond_signal: ptr => condPulse(ptr, 1),
    pthread_cond_broadcast: ptr => condPulse(ptr, Infinity),
    pthread_cond_wait: (ptr, mutex) => condWait(ptr, mutex),
    pthread_cond_timedwait: (ptr, mutex, abs) => condWait(ptr, mutex, abs),
    pthread_cond_timedwait_monotonic_np: (ptr, mutex, abs) => condWait(ptr, mutex, abs, MONOTONIC),
    pthread_cond_clockwait(ptr, mutex, raw, abs) {
      const clock = intArg(raw);
      return validClock(clock) ? condWait(ptr, mutex, abs, clock) : EINVAL;
    },

    sem_init(ptr, rawShared, rawValue) {
      const value = intArg(rawValue);
      if (!valid(ptr) || value < 0 || value > SEM_MAX) return semError(EINVAL);
      Atomics.store(word(ptr), 0, (value << 1) | Number(intArg(rawShared) !== 0));
      return OK;
    },
    sem_destroy(ptr) {
      if (!valid(ptr)) return semError(EINVAL);
      const cell = word(ptr), old = Atomics.exchange(cell, 0, -4);
      if (old >> 1 < -1) return semError(EINVAL);
      if (old < 0) notify(cell, 0);
      return OK;
    },
    sem_post(ptr) {
      if (!valid(ptr)) return semError(EINVAL);
      const cell = word(ptr);
      for (;;) {
        const state = Atomics.load(cell, 0), count = state >> 1;
        if (count < -1) return semError(EINVAL);
        if (count === SEM_MAX) return semError(EOVERFLOW);
        const next = count < 0 ? 2 | (state & 1) : state + 2;
        if (Atomics.compareExchange(cell, 0, state, next) !== state) continue;
        if (count < 0) notify(cell, 0);
        return OK;
      }
    },
    sem_getvalue(ptr, out) {
      if (!valid(ptr) || !valid(out)) return semError(EINVAL);
      const count = Atomics.load(word(ptr), 0) >> 1;
      if (count < -1) return semError(EINVAL);
      Atomics.store(word(out), 0, Math.max(0, count));
      return OK;
    },
    sem_wait: ptr => semWait(ptr),
    sem_trywait: ptr => semWait(ptr, true),
    sem_timedwait: (ptr, abs) => semWait(ptr, false, REALTIME, abs),
    sem_timedwait_monotonic_np: (ptr, abs) => semWait(ptr, false, MONOTONIC, abs),
    sem_clockwait(ptr, raw, abs) {
      const clock = intArg(raw);
      return validClock(clock) ? semWait(ptr, false, clock, abs) : semError(EINVAL);
    },
  };
}
