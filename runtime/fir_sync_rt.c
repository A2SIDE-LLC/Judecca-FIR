/* Judecca FIR Concurrency Runtime (Atomics, Mutexes, Bounded MPMC Channels, OS Threads)
 * Included by runtime/fir_stdlib_rt.c for --with-stdlib builds.
 * Uses POSIX pthreads and C11 <stdatomic.h>.
 *
 * Handle semantics:
 *   All handles (atomic, mutex, channel, thread) are 1-based positive integers.
 *   Handle 0 indicates allocation failure or invalid handle.
 *
 * Atomic semantics:
 *   - fir_sync_atomic_add(h, delta) performs atomic fetch-add and returns the NEW value (prev + delta).
 *   - fir_sync_atomic_cas(h, expected, desired) returns 1 on successful swap, 0 otherwise.
 */

#ifndef FIR_SYNC_RT_C_INCLUDED
#define FIR_SYNC_RT_C_INCLUDED

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <pthread.h>

#define FIR_SYNC_MAX_ATOMICS 4096
#define FIR_SYNC_MAX_MUTEXES 1024
#define FIR_SYNC_MAX_CHANS   1024
#define FIR_SYNC_MAX_THREADS 1024

typedef struct {
    _Atomic uint64_t val;
    _Atomic int in_use;
} FirSyncAtomic;

typedef struct {
    pthread_mutex_t mu;
    _Atomic int in_use;
} FirSyncMutex;

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t not_full;
    pthread_cond_t not_empty;
    uint64_t *buf;
    uint64_t cap;
    uint64_t head;
    uint64_t tail;
    uint64_t count;
    int closed;
    _Atomic int in_use;
} FirSyncChan;

typedef uint64_t (*fir_sync_thread_fn_t)(uint64_t);

typedef struct {
    pthread_t tid;
    fir_sync_thread_fn_t fn;
    uint64_t arg;
    uint64_t ret;
    _Atomic int in_use;
    _Atomic int joined;
} FirSyncThread;

static pthread_mutex_t fir_sync_reg_mu = PTHREAD_MUTEX_INITIALIZER;
static FirSyncAtomic fir_sync_atomics[FIR_SYNC_MAX_ATOMICS];
static uint32_t fir_sync_atomic_count = 0;

static FirSyncMutex fir_sync_mutexes[FIR_SYNC_MAX_MUTEXES];
static uint32_t fir_sync_mutex_count = 0;

static FirSyncChan fir_sync_chans[FIR_SYNC_MAX_CHANS];
static uint32_t fir_sync_chan_count = 0;

static FirSyncThread fir_sync_threads[FIR_SYNC_MAX_THREADS];
static uint32_t fir_sync_thread_count = 0;

/* --- Atomics --- */

static uint64_t fir_sync_atomic_new(uint64_t init_val) {
    pthread_mutex_lock(&fir_sync_reg_mu);
    if (fir_sync_atomic_count >= FIR_SYNC_MAX_ATOMICS) {
        pthread_mutex_unlock(&fir_sync_reg_mu);
        return 0ULL;
    }
    uint32_t idx = fir_sync_atomic_count++;
    atomic_init(&fir_sync_atomics[idx].val, init_val);
    atomic_store_explicit(&fir_sync_atomics[idx].in_use, 1, memory_order_release);
    pthread_mutex_unlock(&fir_sync_reg_mu);
    return (uint64_t)(idx + 1U);
}

static uint64_t fir_sync_atomic_load(uint64_t h) {
    if (h == 0ULL || h > (uint64_t)FIR_SYNC_MAX_ATOMICS) return 0ULL;
    uint32_t idx = (uint32_t)(h - 1ULL);
    if (!atomic_load_explicit(&fir_sync_atomics[idx].in_use, memory_order_acquire)) return 0ULL;
    return atomic_load_explicit(&fir_sync_atomics[idx].val, memory_order_seq_cst);
}

static uint64_t fir_sync_atomic_store(uint64_t h, uint64_t val) {
    if (h == 0ULL || h > (uint64_t)FIR_SYNC_MAX_ATOMICS) return 0ULL;
    uint32_t idx = (uint32_t)(h - 1ULL);
    if (!atomic_load_explicit(&fir_sync_atomics[idx].in_use, memory_order_acquire)) return 0ULL;
    atomic_store_explicit(&fir_sync_atomics[idx].val, val, memory_order_seq_cst);
    return val;
}

static uint64_t fir_sync_atomic_add(uint64_t h, uint64_t delta) {
    if (h == 0ULL || h > (uint64_t)FIR_SYNC_MAX_ATOMICS) return 0ULL;
    uint32_t idx = (uint32_t)(h - 1ULL);
    if (!atomic_load_explicit(&fir_sync_atomics[idx].in_use, memory_order_acquire)) return 0ULL;
    uint64_t prev = atomic_fetch_add_explicit(&fir_sync_atomics[idx].val, delta, memory_order_seq_cst);
    return prev + delta;
}

static uint64_t fir_sync_atomic_cas(uint64_t h, uint64_t expected, uint64_t desired) {
    if (h == 0ULL || h > (uint64_t)FIR_SYNC_MAX_ATOMICS) return 0ULL;
    uint32_t idx = (uint32_t)(h - 1ULL);
    if (!atomic_load_explicit(&fir_sync_atomics[idx].in_use, memory_order_acquire)) return 0ULL;
    uint64_t exp = expected;
    return atomic_compare_exchange_strong_explicit(
        &fir_sync_atomics[idx].val, &exp, desired,
        memory_order_seq_cst, memory_order_seq_cst
    ) ? 1ULL : 0ULL;
}

/* --- Mutexes --- */

static uint64_t fir_sync_mutex_new(void) {
    pthread_mutex_lock(&fir_sync_reg_mu);
    if (fir_sync_mutex_count >= FIR_SYNC_MAX_MUTEXES) {
        pthread_mutex_unlock(&fir_sync_reg_mu);
        return 0ULL;
    }
    uint32_t idx = fir_sync_mutex_count++;
    if (pthread_mutex_init(&fir_sync_mutexes[idx].mu, NULL) != 0) {
        fir_sync_mutex_count--;
        pthread_mutex_unlock(&fir_sync_reg_mu);
        return 0ULL;
    }
    atomic_store_explicit(&fir_sync_mutexes[idx].in_use, 1, memory_order_release);
    pthread_mutex_unlock(&fir_sync_reg_mu);
    return (uint64_t)(idx + 1U);
}

static uint64_t fir_sync_mutex_lock(uint64_t m) {
    if (m == 0ULL || m > (uint64_t)FIR_SYNC_MAX_MUTEXES) return 0ULL;
    uint32_t idx = (uint32_t)(m - 1ULL);
    if (!atomic_load_explicit(&fir_sync_mutexes[idx].in_use, memory_order_acquire)) return 0ULL;
    return pthread_mutex_lock(&fir_sync_mutexes[idx].mu) == 0 ? 1ULL : 0ULL;
}

static uint64_t fir_sync_mutex_unlock(uint64_t m) {
    if (m == 0ULL || m > (uint64_t)FIR_SYNC_MAX_MUTEXES) return 0ULL;
    uint32_t idx = (uint32_t)(m - 1ULL);
    if (!atomic_load_explicit(&fir_sync_mutexes[idx].in_use, memory_order_acquire)) return 0ULL;
    return pthread_mutex_unlock(&fir_sync_mutexes[idx].mu) == 0 ? 1ULL : 0ULL;
}

/* --- Bounded MPMC Channels --- */

static uint64_t fir_sync_chan_new(uint64_t capacity) {
    if (capacity == 0ULL) capacity = 1ULL;
    if (capacity > (1ULL << 20)) return 0ULL;
    uint64_t *buf = (uint64_t *)calloc((size_t)capacity, sizeof(uint64_t));
    if (!buf) return 0ULL;

    pthread_mutex_lock(&fir_sync_reg_mu);
    if (fir_sync_chan_count >= FIR_SYNC_MAX_CHANS) {
        pthread_mutex_unlock(&fir_sync_reg_mu);
        free(buf);
        return 0ULL;
    }
    uint32_t idx = fir_sync_chan_count++;
    FirSyncChan *c = &fir_sync_chans[idx];
    if (pthread_mutex_init(&c->mu, NULL) != 0) {
        fir_sync_chan_count--;
        pthread_mutex_unlock(&fir_sync_reg_mu);
        free(buf);
        return 0ULL;
    }
    if (pthread_cond_init(&c->not_full, NULL) != 0) {
        pthread_mutex_destroy(&c->mu);
        fir_sync_chan_count--;
        pthread_mutex_unlock(&fir_sync_reg_mu);
        free(buf);
        return 0ULL;
    }
    if (pthread_cond_init(&c->not_empty, NULL) != 0) {
        pthread_cond_destroy(&c->not_full);
        pthread_mutex_destroy(&c->mu);
        fir_sync_chan_count--;
        pthread_mutex_unlock(&fir_sync_reg_mu);
        free(buf);
        return 0ULL;
    }
    c->buf = buf;
    c->cap = capacity;
    c->head = 0ULL;
    c->tail = 0ULL;
    c->count = 0ULL;
    c->closed = 0;
    atomic_store_explicit(&c->in_use, 1, memory_order_release);
    pthread_mutex_unlock(&fir_sync_reg_mu);
    return (uint64_t)(idx + 1U);
}

static uint64_t fir_sync_chan_send(uint64_t ch, uint64_t val) {
    if (ch == 0ULL || ch > (uint64_t)FIR_SYNC_MAX_CHANS) return 0ULL;
    FirSyncChan *c = &fir_sync_chans[(uint32_t)(ch - 1ULL)];
    if (!atomic_load_explicit(&c->in_use, memory_order_acquire)) return 0ULL;

    pthread_mutex_lock(&c->mu);
    while (!c->closed && c->count >= c->cap) {
        pthread_cond_wait(&c->not_full, &c->mu);
    }
    if (c->closed) {
        pthread_mutex_unlock(&c->mu);
        return 0ULL;
    }
    c->buf[c->tail] = val;
    c->tail = (c->tail + 1ULL) % c->cap;
    c->count++;
    pthread_cond_signal(&c->not_empty);
    pthread_mutex_unlock(&c->mu);
    return 1ULL;
}

static uint64_t fir_sync_chan_recv(uint64_t ch) {
    if (ch == 0ULL || ch > (uint64_t)FIR_SYNC_MAX_CHANS) return 0ULL;
    FirSyncChan *c = &fir_sync_chans[(uint32_t)(ch - 1ULL)];
    if (!atomic_load_explicit(&c->in_use, memory_order_acquire)) return 0ULL;

    pthread_mutex_lock(&c->mu);
    while (!c->closed && c->count == 0ULL) {
        pthread_cond_wait(&c->not_empty, &c->mu);
    }
    if (c->count == 0ULL) {
        pthread_mutex_unlock(&c->mu);
        return 0ULL;
    }
    uint64_t val = c->buf[c->head];
    c->head = (c->head + 1ULL) % c->cap;
    c->count--;
    pthread_cond_signal(&c->not_full);
    pthread_mutex_unlock(&c->mu);
    return val;
}

static uint64_t fir_sync_chan_close(uint64_t ch) {
    if (ch == 0ULL || ch > (uint64_t)FIR_SYNC_MAX_CHANS) return 0ULL;
    FirSyncChan *c = &fir_sync_chans[(uint32_t)(ch - 1ULL)];
    if (!atomic_load_explicit(&c->in_use, memory_order_acquire)) return 0ULL;

    pthread_mutex_lock(&c->mu);
    c->closed = 1;
    pthread_cond_broadcast(&c->not_empty);
    pthread_cond_broadcast(&c->not_full);
    pthread_mutex_unlock(&c->mu);
    return 1ULL;
}

/* --- OS Threads --- */

static void *fir_sync_thread_trampoline(void *p) {
    FirSyncThread *t = (FirSyncThread *)p;
    if (t && t->fn) {
        t->ret = t->fn(t->arg);
    }
    return NULL;
}

static uint64_t fir_sync_thread_spawn(uint64_t fn_ptr, uint64_t arg) {
    if (fn_ptr == 0ULL) return 0ULL;
    pthread_mutex_lock(&fir_sync_reg_mu);
    if (fir_sync_thread_count >= FIR_SYNC_MAX_THREADS) {
        pthread_mutex_unlock(&fir_sync_reg_mu);
        return 0ULL;
    }
    uint32_t idx = fir_sync_thread_count++;
    FirSyncThread *t = &fir_sync_threads[idx];
    t->fn = (fir_sync_thread_fn_t)(uintptr_t)fn_ptr;
    t->arg = arg;
    t->ret = 0ULL;
    atomic_store_explicit(&t->joined, 0, memory_order_relaxed);
    if (pthread_create(&t->tid, NULL, fir_sync_thread_trampoline, (void *)t) != 0) {
        fir_sync_thread_count--;
        pthread_mutex_unlock(&fir_sync_reg_mu);
        return 0ULL;
    }
    atomic_store_explicit(&t->in_use, 1, memory_order_release);
    pthread_mutex_unlock(&fir_sync_reg_mu);
    return (uint64_t)(idx + 1U);
}

static uint64_t fir_sync_thread_join(uint64_t tid_handle) {
    if (tid_handle == 0ULL || tid_handle > (uint64_t)FIR_SYNC_MAX_THREADS) return 0ULL;
    FirSyncThread *t = &fir_sync_threads[(uint32_t)(tid_handle - 1ULL)];
    if (!atomic_load_explicit(&t->in_use, memory_order_acquire)) return 0ULL;
    if (atomic_exchange_explicit(&t->joined, 1, memory_order_acq_rel) != 0) return 0ULL;
    if (pthread_join(t->tid, NULL) != 0) return 0ULL;
    return t->ret;
}

#endif /* FIR_SYNC_RT_C_INCLUDED */
