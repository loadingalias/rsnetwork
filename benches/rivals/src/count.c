/* The heap bytes that a codec holds. In a build with the `count` feature, build.rs points each
 * allocation call of the shim and of the C rivals here (`-Dmalloc=rv_malloc`, and the others), and
 * the Rust global allocator calls `rv_note`. Between `rv_count_start` and `rv_count_stop`, the
 * count adds the size of each block that the window allocates, and subtracts it when the block is
 * freed. The size of a block is `fit` of its request: the usable size that the system allocator
 * gives that request in a clean heap. So each implementation is counted in the same unit, and the
 * count does not change with the free blocks that the heap has (glibc can give a request a larger
 * free block). A table keeps the counted size of each live block of the window. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#if defined(__APPLE__)
#include <malloc/malloc.h>
#define USABLE malloc_size
static size_t fit(size_t n) { return malloc_good_size(n); }
#elif defined(__GLIBC__)
#include <malloc.h>
#define USABLE malloc_usable_size
/* The smallest chunk of the main heap of 64-bit glibc: an 8-byte header, 16-byte alignment, and
 * 32 bytes at least. Its usable size is the chunk less the header. */
static size_t fit(size_t n) {
  size_t chunk = (n + 8 + 15) & ~(size_t)15;
  return (chunk < 32 ? 32 : chunk) - 8;
}
#else
#error "the count build needs macOS or glibc"
#endif

int rv_counting;
static long long live;

#define SLOTS (1 << 16) /* a power of two; a window may fill half of it */
static void *keys[SLOTS];
static size_t counted[SLOTS];
static size_t filled;
static char gone; /* the key of a slot whose block was freed */

static size_t home(void *p) { return (size_t)(((uint64_t)(uintptr_t)p >> 4) * 0x9E3779B97F4A7C15u >> 48); }

/* The slot of the live block p, or SLOTS when the window did not allocate it. */
static size_t find(void *p) {
  for (size_t i = home(p);; i = (i + 1) & (SLOTS - 1)) {
    if (!keys[i]) return SLOTS;
    if (keys[i] == p) return i;
  }
}

static void add(void *p, size_t n) {
  if (!rv_counting || !p) return;
  size_t i = home(p);
  while (keys[i] && keys[i] != &gone) i = (i + 1) & (SLOTS - 1);
  if (!keys[i] && ++filled > SLOTS / 2) abort(); /* more live blocks than the table bounds */
  keys[i] = p, counted[i] = fit(n), live += (long long)counted[i];
}

/* The counted size of the live block p, which leaves the table, or its usable size when the
 * window did not allocate it. */
static size_t take(void *p) {
  size_t i = find(p);
  if (i == SLOTS) return USABLE(p);
  keys[i] = &gone;
  return counted[i];
}

void rv_count_start(void) {
  memset(keys, 0, sizeof keys);
  live = 0, filled = 0, rv_counting = 1;
}
size_t rv_count_stop(void) {
  rv_counting = 0;
  if (live < 0) abort(); /* a block that the window did not allocate was freed in it */
  return (size_t)live;
}
/* The block p of n bytes is allocated (sign 1) or freed (sign -1). */
void rv_note(void *p, size_t n, int sign) {
  if (!rv_counting || !p) return;
  if (sign > 0) {
    add(p, n);
  } else {
    size_t i = find(p);
    live -= (long long)(i == SLOTS ? fit(n) : counted[i]);
    if (i != SLOTS) keys[i] = &gone;
  }
}

void *rv_malloc(size_t n) {
  void *p = malloc(n);
  add(p, n);
  return p;
}
void *rv_calloc(size_t k, size_t n) {
  void *p = calloc(k, n);
  add(p, k * n); /* calloc returns NULL when k * n overflows */
  return p;
}
void *rv_realloc(void *p, size_t n) {
  size_t i = rv_counting && p ? find(p) : SLOTS;
  long long old = rv_counting && p ? (long long)(i == SLOTS ? USABLE(p) : counted[i]) : 0;
  void *q = realloc(p, n);
  if (q || !n) { /* realloc(p, 0) can free p and return NULL */
    live -= old;
    if (i != SLOTS) keys[i] = &gone;
  }
  add(q, n);
  return q;
}
void rv_free(void *p) {
  if (rv_counting && p) live -= (long long)take(p);
  free(p);
}
int rv_posix_memalign(void **p, size_t alignment, size_t n) {
  int r = posix_memalign(p, alignment, n);
  if (!r) add(*p, n);
  return r;
}
