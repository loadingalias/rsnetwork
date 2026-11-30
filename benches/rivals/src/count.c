/* The heap bytes that a codec holds. In a build with the `count` feature, build.rs points each
 * allocation call of the shim and of the C rivals here (`-Dmalloc=rv_malloc`, and the others), and
 * the Rust global allocator calls `rv_note`. Between `rv_count_start` and `rv_count_stop`, the
 * count adds the usable size of each block that is allocated, and subtracts it when the block is
 * freed, so each implementation is counted in the same unit. */
#include <stdlib.h>
#if defined(__APPLE__)
#include <malloc/malloc.h>
#define USABLE malloc_size
#else
#include <malloc.h>
#define USABLE malloc_usable_size
#endif

int rv_counting;
static long long live;

void rv_count_start(void) { live = 0, rv_counting = 1; }
size_t rv_count_stop(void) {
  rv_counting = 0;
  if (live < 0) abort(); /* a block that the window did not allocate was freed in it */
  return (size_t)live;
}
/* The block p is allocated (sign 1) or freed (sign -1). */
void rv_note(void *p, int sign) {
  if (rv_counting && p) live += sign * (long long)USABLE(p);
}

void *rv_malloc(size_t n) {
  void *p = malloc(n);
  rv_note(p, 1);
  return p;
}
void *rv_calloc(size_t k, size_t n) {
  void *p = calloc(k, n);
  rv_note(p, 1);
  return p;
}
void *rv_realloc(void *p, size_t n) {
  long long old = rv_counting && p ? (long long)USABLE(p) : 0;
  void *q = realloc(p, n);
  if (q || !n) live -= old; /* realloc(p, 0) can free p and return NULL */
  rv_note(q, 1);
  return q;
}
void rv_free(void *p) {
  rv_note(p, -1);
  free(p);
}
int rv_posix_memalign(void **p, size_t alignment, size_t n) {
  int r = posix_memalign(p, alignment, n);
  if (!r) rv_note(*p, 1);
  return r;
}
