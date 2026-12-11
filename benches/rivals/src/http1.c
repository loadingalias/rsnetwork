/* cursed-http `fbparse.h`, the header-only HTTP/1.1 rival (N816), behind the call of picohttpparser.
 * `fbparse.h` chooses its vector form when it compiles, so `build.rs` compiles this file one time
 * for each form on the CPU of this host, with `RV_FBPARSE` as the name of the call. */
#include "fbparse.h"
#include "lightning/lightning.h"
#include "picohttpparser.h"

/* The harness reads the headers of each HTTP/1.1 rival as one type. */
_Static_assert(sizeof(struct fb_header) == sizeof(struct phr_header) &&
                 offsetof(struct fb_header, value_len) == offsetof(struct phr_header, value_len) &&
                 sizeof(lht_header_t) == sizeof(struct phr_header) &&
                 offsetof(lht_header_t, value_len) == offsetof(struct phr_header, value_len),
               "fb_header and lht_header_t are a phr_header");

int RV_FBPARSE(const char *buf, size_t len, const char **method, size_t *method_len, const char **path,
               size_t *path_len, int *minor, struct fb_header *headers, size_t *count, size_t last_len) {
  return fb_parse_request(buf, len, method, method_len, path, path_len, minor, headers, count, last_len);
}
