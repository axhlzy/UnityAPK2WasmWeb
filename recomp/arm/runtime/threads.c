// bionic pthreads (ARM guest) on top of Emscripten pthreads + futexes.
// Guest pthread_mutex_t / pthread_cond_t / pthread_once_t are 4-byte words in guest memory; they are
// implemented directly on those words so static initialisers in the game's data just work.
#include "rt.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <sys/time.h>
#include <stdatomic.h>
#include <errno.h>
#include <unistd.h>
#include <sched.h>

int rt_guest_poll_signals(void);
#ifdef __EMSCRIPTEN__
#include <emscripten/threading.h>
#include <emscripten/emscripten.h>
static int fwait_r(uint32_t a, uint32_t v, double ms) {
  // Wasm waits cannot be interrupted by POSIX signals. Probe at bounded intervals
  // while preserving the caller's own timeout and normal wakeups.
  const double deadline = isfinite(ms) ? emscripten_get_now() + ms : INFINITY;
  for (;;) {
    if (rt_guest_poll_signals()) return -EINTR;
    const double left = isfinite(deadline) ? deadline - emscripten_get_now() : INFINITY;
    const int r = emscripten_futex_wait(P(a), v, left > 50 ? 50 : left > 0 ? left : 0);
    if (r != -ETIMEDOUT || left <= 50) return r;
  }
}
static void fwait(uint32_t a, uint32_t v, double ms) { fwait_r(a, v, ms); }
static int fwake(uint32_t a, int n) { return emscripten_futex_wake(P(a), n); }
#else
static void fwait(uint32_t a, uint32_t v, double ms) { (void)a; (void)v; (void)ms; sched_yield(); }
static int fwake(uint32_t a, int n) { (void)a; (void)n; return 0; }
static int fwait_r(uint32_t a, uint32_t v, double ms) { (void)a; (void)v; (void)ms; sched_yield(); return 0; }
#endif

#define LOGI(...) fprintf(stderr, __VA_ARGS__)
static _Thread_local uint32_t self_id = 1;
static uint32_t next_tid = 2;
void rt_set_tls_tid(uint32_t tid);

static inline _Atomic uint32_t *W(uint32_t a) { return (_Atomic uint32_t *)P(a); }

// ---------------------------------------------------------------- mutex
// bionic (32-bit) encodes the type in bits 14-15 (0x4000 recursive, 0x8000 errorcheck) and the state
// in bits 0-1: 0 unlocked, 1 locked, 2 locked with waiters. Recursive owners live in a side table.
#define MTYPE(v) ((v) & 0xC000u)
#define MAX_REC 2048
static struct { uint32_t addr, owner, count; } rec[MAX_REC];
static pthread_mutex_t rec_lock = PTHREAD_MUTEX_INITIALIZER;
static int rec_find(uint32_t a, int create) {
  for (int i = 0; i < MAX_REC; i++) if (rec[i].addr == a) return i;
  if (!create) return -1;
  for (int i = 0; i < MAX_REC; i++) if (!rec[i].addr) { rec[i].addr = a; return i; }
  LOGI("out of recursive mutex slots\n"); abort();
}
static void raw_lock(uint32_t a) {
  _Atomic uint32_t *w = W(a);
  uint32_t t = MTYPE(atomic_load(w)), expect = t;
  if (atomic_compare_exchange_strong(w, &expect, t | 1)) return;
  for (;;) {
    uint32_t old = atomic_exchange(w, t | 2);
    if ((old & 3) == 0) return;
    fwait(a, t | 2, 50);
  }
}
static void raw_unlock(uint32_t a) {
  _Atomic uint32_t *w = W(a);
  uint32_t t = MTYPE(atomic_load(w));
  if ((atomic_exchange(w, t) & 3) == 2) fwake(a, 1);
}
static int mutex_lock(uint32_t a, int try_only) {
  uint32_t v = atomic_load(W(a));
  if (MTYPE(v) == 0x4000) {
    pthread_mutex_lock(&rec_lock); int i = rec_find(a, 1);
    if (rec[i].owner == self_id) { rec[i].count++; pthread_mutex_unlock(&rec_lock); return 0; }
    pthread_mutex_unlock(&rec_lock);
    if (try_only) { uint32_t e = MTYPE(v); if (!atomic_compare_exchange_strong(W(a), &e, e | 1)) return 16; }
    else raw_lock(a);
    pthread_mutex_lock(&rec_lock); rec[i].owner = self_id; rec[i].count = 1; pthread_mutex_unlock(&rec_lock);
    return 0;
  }
  if (try_only) { uint32_t e = MTYPE(v); return atomic_compare_exchange_strong(W(a), &e, e | 1) ? 0 : 16; }
  raw_lock(a); return 0;
}
static void mutex_unlock(uint32_t a) {
  if (MTYPE(atomic_load(W(a))) == 0x4000) {
    pthread_mutex_lock(&rec_lock); int i = rec_find(a, 0);
    if (i >= 0 && rec[i].owner == self_id && --rec[i].count > 0) { pthread_mutex_unlock(&rec_lock); return; }
    if (i >= 0) rec[i].owner = 0;
    pthread_mutex_unlock(&rec_lock);
  }
  raw_unlock(a);
}
void imp_pthread_mutex_init(void) {
  uint32_t type = ARG(1) ? M32(ARG(1)) : 0;   // our mutexattr is just the type number
  W32(ARG(0), type == 1 ? 0x4000u : type == 2 ? 0x8000u : 0); RET(0);
}
void imp_pthread_mutex_lock(void) { RET(mutex_lock(ARG(0), 0)); }
void imp_pthread_mutex_trylock(void) { RET(mutex_lock(ARG(0), 1)); }
void imp_pthread_mutex_unlock(void) { mutex_unlock(ARG(0)); RET(0); }
void imp_pthread_mutex_destroy(void) { RET(0); }
void imp_pthread_mutexattr_init(void) { W32(ARG(0), 0); RET(0); }
void imp_pthread_mutexattr_destroy(void) { RET(0); }
void imp_pthread_mutexattr_settype(void) { W32(ARG(0), ARG(1)); RET(0); }

// ARM bionic reserves ten 32-bit words for a private pthread_rwlock_t.
_Static_assert(sizeof(pthread_rwlock_t) <= 40 && _Alignof(pthread_rwlock_t) <= 4,
               "host rwlock must fit the ARM bionic storage");
static pthread_rwlock_t *rwlock(void) { return ARGP(0); }
static int rwlock_error(int code) {
  switch (code) {
    case 0: return 0;
    case EAGAIN: return 11;
    case EBUSY: return 16;
    case EDEADLK: return 35;
    default: return 22;  // EINVAL
  }
}
void imp_pthread_rwlock_init(void) {
  if (ARG(1) && M32(ARG(1))) { RET(22); return; }  // only process-private locks
  RET(rwlock_error(pthread_rwlock_init(rwlock(), NULL)));
}
void imp_pthread_rwlock_destroy(void) { RET(rwlock_error(pthread_rwlock_destroy(rwlock()))); }
void imp_pthread_rwlock_rdlock(void) { RET(rwlock_error(pthread_rwlock_rdlock(rwlock()))); }
void imp_pthread_rwlock_wrlock(void) { RET(rwlock_error(pthread_rwlock_wrlock(rwlock()))); }
void imp_pthread_rwlock_tryrdlock(void) { RET(rwlock_error(pthread_rwlock_tryrdlock(rwlock()))); }
void imp_pthread_rwlock_trywrlock(void) { RET(rwlock_error(pthread_rwlock_trywrlock(rwlock()))); }
void imp_pthread_rwlock_unlock(void) { RET(rwlock_error(pthread_rwlock_unlock(rwlock()))); }

// ---------------------------------------------------------------- condition variables (sequence counter)
static int cond_wait(uint32_t c, uint32_t m, double ms) {
  uint32_t seq = atomic_load(W(c));
  mutex_unlock(m);
  int r = fwait_r(c, seq, ms);
  mutex_lock(m, 0);
  return r == -ETIMEDOUT ? 110 : 0;   // bionic ETIMEDOUT
}
// Bionic clock IDs: realtime 0, monotonic 1. Keep the selected clock in bit 1 of the sequence word.
void imp_pthread_condattr_init(void) { W32(ARG(0), 0); RET(0); }
void imp_pthread_condattr_setclock(void) {
  if (ARG(1) > 1) { RET(22); return; }
  W32(ARG(0), ARG(1));
  RET(0);
}
void imp_pthread_condattr_getclock(void) { W32(ARG(1), M32(ARG(0))); RET(0); }
void imp_pthread_condattr_destroy(void) { RET(0); }
void imp_pthread_cond_init(void) { W32(ARG(0), ARG(1) ? M32(ARG(1)) << 1 : 0); RET(0); }
void imp_pthread_cond_wait(void) { RET(cond_wait(ARG(0), ARG(1), INFINITY)); }
void imp_pthread_cond_timedwait(void) {
  uint32_t ts = ARG(2);
  struct timespec now;
  clock_gettime(atomic_load(W(ARG(0))) & 2 ? CLOCK_MONOTONIC : CLOCK_REALTIME, &now);
  double ms = ((double)(int32_t)M32(ts) - now.tv_sec) * 1000.0 + ((double)(int32_t)M32(ts + 4) - now.tv_nsec) / 1e6;
  RET(cond_wait(ARG(0), ARG(1), ms > 0 ? ms : 0));
}
void imp_pthread_cond_signal(void) { atomic_fetch_add(W(ARG(0)), 4); fwake(ARG(0), 1); RET(0); }
void imp_pthread_cond_broadcast(void) { atomic_fetch_add(W(ARG(0)), 4); fwake(ARG(0), 0x7FFFFFFF); RET(0); }
void imp_pthread_cond_destroy(void) { RET(0); }

// ---------------------------------------------------------------- once / keys
void imp_pthread_once(void) {
  uint32_t a = ARG(0), fn = ARG(1), e = 0;   // 0 new, 1 running, 2 done
  if (atomic_compare_exchange_strong(W(a), &e, 1)) {
    rt_call(fn, 0);
    atomic_store(W(a), 2); fwake(a, 0x7FFFFFFF);
  } else while (atomic_load(W(a)) != 2) fwait(a, 1, 10);
  RET(0);
}
#define MAX_KEYS 256
static _Atomic uint32_t key_next = 1;
static _Thread_local uint32_t key_val[MAX_KEYS];
void imp_pthread_key_create(void) { W32(ARG(0), atomic_fetch_add(&key_next, 1)); RET(0); }
void imp_pthread_key_delete(void) { RET(0); }
void imp_pthread_getspecific(void) { RET(ARG(0) < MAX_KEYS ? key_val[ARG(0)] : 0); }
void imp_pthread_setspecific(void) { if (ARG(0) < MAX_KEYS) key_val[ARG(0)] = ARG(1); RET(0); }

// ---------------------------------------------------------------- threads
#define MAX_THREADS 64
#define GUEST_STACK (1u << 20)
static struct {
  uint32_t id, stack_base, stack_size, ret;
  pthread_t host;
  _Atomic uint32_t pending;
} threads[MAX_THREADS];
static _Thread_local uint32_t guest_stack_base, guest_stack_size;
static _Atomic uint32_t main_stack_base, main_stack_size;
static _Atomic uint32_t main_pending;
static _Thread_local _Atomic uint32_t *pending = &main_pending;
static _Thread_local uint32_t blocked;
typedef struct { uint32_t entry, arg, id, stack_size, blocked; int slot; } start_t;
uint32_t rt_new_guest_stack(uint32_t size) {
  uint32_t stack = (uint32_t)(uintptr_t)malloc(size);
  guest_stack_base = stack;
  guest_stack_size = size;
  if (self_id == 1 && !atomic_load(&main_stack_base)) {
    atomic_store(&main_stack_size, size);
    atomic_store(&main_stack_base, stack);
  }
  return (stack + size - 64) & ~15u;
}

uint32_t rt_attach_guest_thread(uint32_t size) {
  uint32_t id = __atomic_fetch_add(&next_tid, 1, __ATOMIC_SEQ_CST);
  for (unsigned i = 0; i < MAX_THREADS; ++i) {
    uint32_t empty = 0;
    if (!__atomic_compare_exchange_n(&threads[i].id, &empty, id, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
      continue;
    self_id = id;
    threads[i].host = pthread_self();
    threads[i].stack_size = size;
    pending = &threads[i].pending;
    atomic_store(pending, 0);
    uint32_t sp = rt_new_guest_stack(size);
    __atomic_store_n(&threads[i].stack_base, guest_stack_base, __ATOMIC_RELEASE);
    rt_set_tls_tid(id);
    return sp;
  }
  fputs("No guest thread slot for host callbacks\n", stderr);
  abort();
}
static void *trampoline(void *p) {
  start_t s = *(start_t *)p; free(p);
  self_id = s.id;
  pending = &threads[s.slot].pending;
  blocked = s.blocked;
  g_r[13] = rt_new_guest_stack(s.stack_size);
  __atomic_store_n(&threads[s.slot].stack_base, guest_stack_base, __ATOMIC_RELEASE);
  rt_set_tls_tid(s.id);
  if (getenv("THREAD_TRACE")) LOGI("thread #%u running entry=%x sp=%x\n", s.id, s.entry - B, g_r[13]);
  uint32_t r = rt_call(s.entry, 1, s.arg);
  if (getenv("THREAD_TRACE")) LOGI("thread #%u exited -> %x\n", s.id, r);
  threads[s.slot].ret = r;
  return NULL;
}
void imp_pthread_create(void) {
  start_t *s = malloc(sizeof *s);
  if (!s) { RET(11); return; }
  s->entry = ARG(2); s->arg = ARG(3); s->id = __atomic_fetch_add(&next_tid, 1, __ATOMIC_SEQ_CST);
  s->stack_size = GUEST_STACK;
  int slot = -1;
  for (int i = 0; i < MAX_THREADS; i++) { uint32_t z = 0; if (__atomic_compare_exchange_n(&threads[i].id, &z, s->id, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) { slot = i; break; } }
  if (slot < 0) { free(s); LOGI("too many guest threads\n"); RET(11); return; }
  threads[slot].stack_size = s->stack_size;
  __atomic_store_n(&threads[slot].stack_base, 0, __ATOMIC_RELAXED);
  s->slot = slot;
  s->blocked = blocked;
  atomic_store(&threads[slot].pending, 0);
  W32(ARG(0), s->id);
  if (getenv("THREAD_TRACE")) LOGI("pthread_create #%u entry=%x\n", s->id, s->entry - B);
  pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setstacksize(&at, 512 << 10);
  if (ARG(1) && (M32(ARG(1)) & 1)) pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
  int result = pthread_create(&threads[slot].host, &at, trampoline, s);
  pthread_attr_destroy(&at);
  if (result) {
    free(s);
    __atomic_store_n(&threads[slot].id, 0, __ATOMIC_RELEASE);
  }
  RET(result);
}
void imp_pthread_join(void) {
  for (int i = 0; i < MAX_THREADS; i++) if (threads[i].id == ARG(0)) {
    pthread_join(threads[i].host, NULL);
    if (ARG(1)) W32(ARG(1), threads[i].ret);
    threads[i].id = 0; RET(0); return;
  }
  RET(3);   // ESRCH
}
void imp_pthread_detach(void) {
  for (int i = 0; i < MAX_THREADS; i++) if (threads[i].id == ARG(0)) pthread_detach(threads[i].host);
  RET(0);
}
void imp_pthread_self(void) { RET(self_id); }
void imp_pthread_equal(void) { RET(ARG(0) == ARG(1)); }
// The guest ABI uses the 32-bit Android sigaction and the ARM Linux signal frame.
static struct { _Atomic uint32_t handler, mask, flags; } actions[32];
static const uint32_t unmaskable = (1u << 8) | (1u << 18);

static void fail_errno(int err) {
  extern void imp___errno(void);
  imp___errno();
  W32(g_r[0], err);
  RET(-1);
}

void imp_sigaction(void) {
  uint32_t sig = ARG(0), set = ARG(1), old = ARG(2);
  if (!sig || sig > 32 || (set && (unmaskable & (1u << (sig - 1))))) {
    fail_errno(22);
    return;
  }
  const unsigned i = sig - 1;
  uint32_t new_handler = set ? M32(set) : 0;
  uint32_t new_mask = set ? M32(set + 4) : 0;
  uint32_t new_flags = set ? M32(set + 8) : 0;
  if (old) {
    W32(old, atomic_load(&actions[i].handler));
    W32(old + 4, atomic_load(&actions[i].mask));
    W32(old + 8, atomic_load(&actions[i].flags));
    W32(old + 12, 0);
  }
  if (set) {
    atomic_store(&actions[i].mask, new_mask & ~unmaskable);
    atomic_store(&actions[i].flags, new_flags);
    atomic_store(&actions[i].handler, new_handler);
  }
  RET(0);
}

int rt_guest_poll_signals(void) {
  uint32_t ready = atomic_load(pending) & ~blocked;
  while (ready) {
    unsigned i = __builtin_ctz(ready);
    uint32_t bit = 1u << i;
    atomic_fetch_and(pending, ~bit);
    uint32_t fn = atomic_load(&actions[i].handler);
    if (fn > 1) {
      uint32_t flags = atomic_load(&actions[i].flags);
      uint32_t saved_mask = blocked, sp = g_r[13];
      uint32_t nzcv = g_nzcv, lr0 = g_lr0, unwind = g_unwind;
      vreg_t vector = V;
      blocked |= atomic_load(&actions[i].mask);
      if (!(flags & 0x40000000u)) blocked |= bit; // SA_NODEFER
      if (flags & 0x80000000u) atomic_store(&actions[i].handler, 0); // SA_RESETHAND
      // Materialize the interrupted registers on the guest stack for Boehm's
      // conservative scan. rt_call runs the handler below this signal frame.
      uint32_t uc = (sp - 128u) & ~7u, info = uc - 128u;
      memset(P(info), 0, 256);
      for (unsigned r = 0; r < 15; ++r) W32(uc + 32 + 4 * r, g_r[r]);
      W32(uc + 92, g_r[14] & ~1u);
      W32(uc + 96, (nzcv << 28) | ((g_r[14] & 1u) << 5) | 16u);
      W32(uc + 104, saved_mask);
      W32(info, i + 1);
      W32(info + 8, -6); // SI_TKILL
      g_r[13] = info;
      rt_call(fn, 3, i + 1, info, uc);
      g_r[13] = sp;
      g_nzcv = nzcv;
      g_lr0 = lr0;
      g_unwind = unwind;
      V = vector;
      blocked = saved_mask;
      return 1;
    }
    ready = atomic_load(pending) & ~blocked;
  }
  return 0;
}

void imp_pthread_sigmask(void) {
  uint32_t op = ARG(0), set = ARG(1), old = ARG(2);
  if (set && op > 2) { RET(22); return; }
  uint32_t next = set ? M32(set) : 0;
  if (old) W32(old, blocked);
  if (set) {
    blocked = (op == 0 ? blocked | next : op == 1 ? blocked & ~next : next) & ~unmaskable;
    rt_guest_poll_signals();
  }
  RET(0);
}

void imp_sigsuspend(void) {
  uint32_t saved = blocked;
  blocked = M32(ARG(0)) & ~unmaskable;
  uint32_t addr = (uint32_t)(uintptr_t)pending;
  for (;;) {
    uint32_t expect = atomic_load(pending);
    if (rt_guest_poll_signals()) break;
    if (fwait_r(addr, expect, INFINITY) == -EINTR) break;
  }
  blocked = saved;
  fail_errno(4);
}

void imp_pthread_kill(void) {
  uint32_t id = ARG(0), sig = ARG(1);
  if (sig > 32) { RET(22); return; }
  _Atomic uint32_t *target = id == 1 ? &main_pending : NULL;
  if (!target && id) {
    for (unsigned i = 0; i < MAX_THREADS; ++i)
      if (__atomic_load_n(&threads[i].id, __ATOMIC_ACQUIRE) == id) { target = &threads[i].pending; break; }
  }
  if (!target) { RET(3); return; }
  if (sig && atomic_load(&actions[sig - 1].handler) > 1) {
    atomic_fetch_or(target, 1u << (sig - 1));
    fwake((uint32_t)(uintptr_t)target, 1);
    if (id == self_id) rt_guest_poll_signals();
  }
  RET(0);
}

// ARM Linux private futexes used by Unity's statically linked pthread helpers.
int rt_linux_futex(void) {
  uint32_t addr = ARG(1), op = ARG(2), val = ARG(3);
  if (!addr || (addr & 3)) return -22;
  unsigned command = op & 127;
  if (command == 1 || (command == 10 && ARGW(6) == UINT32_MAX))
    return val <= INT32_MAX ? fwake(addr, val) : -22;
  if (command != 0 && (command != 9 || ARGW(6) != UINT32_MAX)) return -38;
  double ms = INFINITY;
  uint32_t ts = ARGW(4);
  if (ts) {
    int32_t sec = M32(ts), ns = M32(ts + 4);
    if (sec < 0 || ns < 0 || ns >= 1000000000) return -22;
    ms = sec * 1000.0 + ns / 1e6;
    if (command == 9) {
      struct timespec now;
      clock_gettime(op & 256 ? CLOCK_REALTIME : CLOCK_MONOTONIC, &now);
      ms -= now.tv_sec * 1000.0 + now.tv_nsec / 1e6;
    }
  }
  int r = fwait_r(addr, val, ms);
  return r == -ETIMEDOUT ? -110 : r == -EWOULDBLOCK ? -11 : r == -EINTR ? -4 : r;
}
void imp_pthread_setname_np(void) { RET(0); }
void imp_pthread_attr_init(void) { memset(ARGP(0), 0, 24); W32(ARG(0) + 8, GUEST_STACK); RET(0); }
void imp_pthread_attr_destroy(void) { RET(0); }
void imp_pthread_attr_setstacksize(void) { W32(ARG(0) + 8, ARG(1)); RET(0); }
void imp_pthread_attr_setdetachstate(void) {
  if (ARG(1) > 1) { RET(22); return; }
  W32(ARG(0), (M32(ARG(0)) & ~1u) | ARG(1));
  RET(0);
}
void imp_pthread_attr_getstack(void) {
  W32(ARG(1), M32(ARG(0) + 4));
  W32(ARG(2), M32(ARG(0) + 8));
  RET(0);
}
void imp_pthread_getattr_np(void) {
  uint32_t id = ARG(0), base = 0, size = 0;
  if (id == self_id) {
    base = guest_stack_base;
    size = guest_stack_size;
  } else if (id == 1) {
    base = atomic_load(&main_stack_base);
    size = atomic_load(&main_stack_size);
  } else if (id) {
    for (unsigned i = 0; i < MAX_THREADS; ++i) {
      if (__atomic_load_n(&threads[i].id, __ATOMIC_ACQUIRE) != id) continue;
      base = __atomic_load_n(&threads[i].stack_base, __ATOMIC_ACQUIRE);
      size = threads[i].stack_size;
      break;
    }
  }
  if (!base) { RET(3); return; }
  memset(ARGP(1), 0, 24);
  W32(ARG(1) + 4, base);
  W32(ARG(1) + 8, size);
  RET(0);
}
void imp_sched_yield(void) { sched_yield(); RET(0); }
void imp_gettid(void) { RET(self_id); }

static int priority_error(void) {
  if (ARG(0) != 0) return 22;  // only PRIO_PROCESS on this browser host
  uint32_t id = ARG(1);
  if (id <= 1 || id == self_id) return 0;
  for (int i = 0; i < MAX_THREADS; i++)
    if (__atomic_load_n(&threads[i].id, __ATOMIC_RELAXED) == id) return 0;
  return 3;
}

static void priority_result(int err) {
  if (!err) { RET(0); return; }
  extern void imp___errno(void);
  imp___errno();
  W32(g_r[0], err);
  RET(-1);
}

void imp_getpriority(void) { priority_result(priority_error()); }
void imp_setpriority(void) {
  int err = priority_error();
  // Browsers schedule workers at normal priority and do not let guests change it.
  priority_result(!err && ARG(2) ? 1 : err);
}

static void semaphore_error(int err) {
  extern void imp___errno(void);
  imp___errno();
  W32(g_r[0], err);
  RET(-1);
}
void imp_sem_init(void) {
  if (ARG(1)) { semaphore_error(38); return; } // no interprocess browser semaphores
  if (ARG(2) > INT32_MAX) { semaphore_error(22); return; }
  atomic_store(W(ARG(0)), ARG(2));
  RET(0);
}
void imp_sem_destroy(void) { RET(0); }
void imp_sem_getvalue(void) { W32(ARG(1), atomic_load(W(ARG(0)))); RET(0); }
void imp_sem_post(void) {
  uint32_t a = ARG(0), count = atomic_load(W(a));
  do {
    if (count == INT32_MAX) { semaphore_error(75); return; }
  } while (!atomic_compare_exchange_weak(W(a), &count, count + 1));
  fwake(a, 1);
  RET(0);
}
static void sem_wait_guest(int try_only, uint32_t deadline) {
  uint32_t a = ARG(0);
  for (;;) {
    uint32_t count = atomic_load(W(a));
    if (count) {
      if (!atomic_compare_exchange_weak(W(a), &count, count - 1)) continue;
      RET(0);
      return;
    }
    if (try_only) { semaphore_error(11); return; }
    double ms = INFINITY;
    if (deadline) {
      int32_t nanos = (int32_t)M32(deadline + 4);
      if (nanos < 0 || nanos >= 1000000000) { semaphore_error(22); return; }
      struct timespec now;
      clock_gettime(CLOCK_REALTIME, &now);
      ms = ((double)(int32_t)M32(deadline) - now.tv_sec) * 1000 +
           ((double)nanos - now.tv_nsec) / 1e6;
      if (ms <= 0) { semaphore_error(110); return; }
    }
    fwait(a, 0, ms);
  }
}
void imp_sem_wait(void) { sem_wait_guest(0, 0); }
void imp_sem_trywait(void) { sem_wait_guest(1, 0); }
void imp_sem_timedwait(void) { sem_wait_guest(0, ARG(1)); }
