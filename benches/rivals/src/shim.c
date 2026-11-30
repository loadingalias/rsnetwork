/* The C rivals of rsnetwork's Huffman, HPACK, and QPACK codecs, behind one call shape. Each call
 * of a block or section codec is one pass of a new codec over a list of requests, as a new
 * connection is. With a callback, a call reports each decoded field or each encoded block, so the
 * harness checks the output before it times it. With `held`, in a build with the `count` feature,
 * a call gives the bytes that its codec holds after the pass: the heap bytes that `count.c` counts,
 * and the state that is not on the heap. Output buffers do not count. Each decoder is driven as
 * cursed-http `bench/bench_h2h3.c` drives it. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

#include "qpack.h" /* cursed-http: with hpack.h and hfield.h */
#include "lshpack.h"
#include "lsqpack.h"
#include <nghttp2/nghttp2.h>
#include "nghttp2_hd.h" /* the Huffman codec of nghttp2 is internal */
#include <nghttp3/nghttp3.h>
#include "nghttp3_buf.h"
#include "h2o.h"
#include "h2o/hpack.h"
#include "h2o/qpack.h"

/* ls-hpack exports its Huffman codec with no declaration in lshpack.h. Its decoder reads two bytes
 * at a time from 65,536 entries of 4 bytes (256 KiB) in its default build. */
int lshpack_dec_huff_decode(const unsigned char *src, int src_len, unsigned char *dst, int dst_len);
int lshpack_enc_huff_encode(const unsigned char *src, const unsigned char *src_end, unsigned char *dst, int dst_len);

typedef struct {
  const uint8_t *p;
  size_t n;
} rv_blob;
/* A field, with the layout of nghttp2_nv and nghttp3_nv. Its value follows its name in memory, as
 * ls-hpack and ls-qpack need. */
typedef struct {
  const uint8_t *name, *value;
  size_t nl, vl;
  uint8_t flags;
} rv_field;
_Static_assert(sizeof(rv_field) == sizeof(nghttp2_nv) && offsetof(rv_field, vl) == offsetof(nghttp2_nv, valuelen) &&
                 offsetof(rv_field, flags) == offsetof(nghttp2_nv, flags) && sizeof(rv_field) == sizeof(nghttp3_nv) &&
                 offsetof(rv_field, vl) == offsetof(nghttp3_nv, valuelen),
               "rv_field is an nghttp2_nv and an nghttp3_nv");
typedef struct {
  const rv_field *f;
  size_t n;
} rv_request;
typedef void (*rv_field_cb)(void *ctx, size_t request, const uint8_t *name, size_t nl, const uint8_t *value,
                            size_t vl);
typedef void (*rv_block_cb)(void *ctx, size_t request, const uint8_t *p, size_t n);
/* The encoder-stream bytes, the prefix, and the lines of one field section. It returns the length
 * of the decoder-stream bytes for the encoder, and points *fb at them. */
typedef size_t (*rv_section_cb)(void *ctx, size_t request, const uint8_t *ins, size_t insn, const uint8_t *pre,
                                size_t pn, const uint8_t *lines, size_t ln, const uint8_t **fb);
enum { RV_CURSED, RV_LS, RV_NGHTTP, RV_H2O };

static uint8_t ARENA[1 << 17];
static hp_field FIELDS[256];
static char XBUF[1 << 16];
/* The output of an encoder for one request. */
static uint8_t INS[1 << 16], PRE[64], LINES[1 << 16];

void rv_count_start(void);
size_t rv_count_stop(void);
#define COUNT()                                                                                                     \
  if (held) rv_count_start()
#define HELD(state)                                                                                                 \
  if (held) *held = rv_count_stop() + (state)

/* The thread of h2o keeps the chunks of its memory pools for reuse: one chunk is in use before the
 * count starts, so the count holds only the codec. */
static void h2o_pool(h2o_mem_pool_t *pool) {
  h2o_mem_init_pool(pool);
  h2o_mem_alloc_pool(pool, char, 1);
  h2o_mem_clear_pool(pool);
}

/* The decoded length, or -1 for a malformed string. dst holds 8 * n / 5 + 8 bytes. */
long rv_huffman_decode(int rival, const uint8_t *src, size_t n, uint8_t *dst, size_t cap) {
  if (rival == RV_CURSED) return (long)hh_decode(dst, src, n);
  if (rival == RV_LS) return lshpack_dec_huff_decode(src, (int)n, dst, (int)cap);
  if (rival == RV_H2O) {
    unsigned soft = 0;
    const char *err = NULL;
    size_t r = h2o_hpack_decode_huffman((char *)dst, &soft, src, n, 0, &err);
    return r == SIZE_MAX ? -1 : (long)r;
  }
  nghttp2_hd_huff_decode_context ctx;
  nghttp2_buf buf;
  nghttp2_hd_huff_decode_context_init(&ctx);
  nghttp2_buf_wrap_init(&buf, dst, cap);
  return nghttp2_hd_huff_decode(&ctx, &buf, src, n, 1) < 0 ? -1 : (long)nghttp2_buf_len(&buf);
}

/* The encoded length, or -1 when the rival gives no Huffman string. dst holds 4 * n + 8 bytes. */
long rv_huffman_encode(int rival, const uint8_t *src, size_t n, uint8_t *dst, size_t cap) {
  if (rival == RV_CURSED) return (long)hh_encode(dst, src, n);
  if (rival == RV_LS) return lshpack_enc_huff_encode(src, src + n, dst, (int)cap);
  if (rival == RV_H2O) { /* SIZE_MAX: the string is not shorter than its octets */
    size_t r = h2o_hpack_encode_huffman(dst, src, n);
    return r == SIZE_MAX ? -1 : (long)r;
  }
  /* nghttp2 encodes into the buffers of its deflater, which stay from call to call. */
  static nghttp2_bufs bufs;
  static uint8_t *wrapped;
  static size_t wrapped_cap;
  if (wrapped != dst || wrapped_cap != cap) {
    if (wrapped) nghttp2_bufs_wrap_free(&bufs);
    wrapped = NULL;
    if (nghttp2_bufs_wrap_init(&bufs, dst, cap, nghttp2_mem_default()) != 0) return -1;
    wrapped = dst, wrapped_cap = cap;
  }
  nghttp2_bufs_reset(&bufs);
  return nghttp2_hd_huff_encode(&bufs, src, n) != 0 ? -1 : (long)nghttp2_bufs_len(&bufs);
}

/* A sum of value lengths, so that the compiler keeps the work, or -1 for a refused block. The table
 * has 4,096 bytes. */
long rv_hpack_decode(int rival, const rv_blob *blocks, size_t count, rv_field_cb field, void *ctx, size_t *held) {
  long sink = 0;
  COUNT();
  if (rival == RV_CURSED) {
    static hp_dec d;
    hp_dec_init(&d, 4096);
    for (size_t i = 0; i < count; i++) {
      int fl, n = hp_decode_block(&d, blocks[i].p, blocks[i].n, FIELDS, 256, ARENA, sizeof ARENA, 1 << 20, &fl);
      if (n <= 0) return -1;
      sink += FIELDS[n - 1].vlen;
      for (int k = 0; field && k < n; k++)
        field(ctx, i, FIELDS[k].name, FIELDS[k].nlen, FIELDS[k].value, FIELDS[k].vlen);
    }
    HELD(sizeof d);
    return sink;
  }
  if (rival == RV_LS) {
    struct lshpack_dec d;
    lshpack_dec_init(&d);
    for (size_t i = 0; i < count; i++) {
      const unsigned char *in = blocks[i].p, *end = in + blocks[i].n;
      while (in < end) {
        lsxpack_header_t x;
        lsxpack_header_prepare_decode(&x, XBUF, 0, sizeof XBUF);
        if (lshpack_dec_decode(&d, &in, end, &x) != LSHPACK_OK) {
          lshpack_dec_cleanup(&d);
          return -1;
        }
        sink += x.val_len;
        if (field)
          field(ctx, i, (const uint8_t *)XBUF + x.name_offset, x.name_len, (const uint8_t *)XBUF + x.val_offset,
                x.val_len);
      }
    }
    HELD(sizeof d);
    lshpack_dec_cleanup(&d);
    return sink;
  }
  if (rival == RV_H2O) { /* the per-field decoder of its request parser, which checks the bytes */
    h2o_mem_pool_t pool;
    h2o_pool(&pool);
    COUNT();
    h2o_hpack_header_table_t t;
    memset(&t, 0, sizeof t);
    t.hpack_capacity = t.hpack_max_capacity = 4096;
    for (size_t i = 0; i < count && sink >= 0; i++) {
      const uint8_t *in = blocks[i].p, *end = in + blocks[i].n;
      while (in < end) {
        h2o_iovec_t *name, value;
        const char *err = NULL;
        int r = h2o_hpack_decode_header(&pool, &t, &name, &value, &in, end, &err);
        if (r != 0 && r != H2O_HTTP2_ERROR_INVALID_HEADER_CHAR) {
          sink = -1;
          break;
        }
        sink += (long)value.len;
        if (field) field(ctx, i, (const uint8_t *)name->base, name->len, (const uint8_t *)value.base, value.len);
      }
      h2o_mem_clear_pool(&pool);
    }
    HELD(sizeof t);
    h2o_hpack_dispose_header_table(&t);
    return sink;
  }
  nghttp2_hd_inflater *inf;
  if (nghttp2_hd_inflate_new(&inf) != 0) return -1;
  for (size_t i = 0; i < count; i++) {
    const uint8_t *in = blocks[i].p;
    size_t n = blocks[i].n;
    for (;;) {
      nghttp2_nv nv;
      int fl = 0;
      nghttp2_ssize r = nghttp2_hd_inflate_hd3(inf, &nv, &fl, in, n, 1);
      if (r < 0) {
        nghttp2_hd_inflate_del(inf);
        return -1;
      }
      in += r, n -= (size_t)r;
      if (fl & NGHTTP2_HD_INFLATE_EMIT) {
        sink += (long)nv.valuelen;
        if (field) field(ctx, i, nv.name, nv.namelen, nv.value, nv.valuelen);
      }
      if (fl & NGHTTP2_HD_INFLATE_FINAL) {
        nghttp2_hd_inflate_end_headers(inf);
        break;
      }
      if (!n && !(fl & NGHTTP2_HD_INFLATE_EMIT)) break;
    }
  }
  HELD(0);
  nghttp2_hd_inflate_del(inf);
  return sink;
}

/* The bytes of all blocks, or -1. Each encoder has a 4,096-byte table. h2o has no encoder of a field
 * list: its encoders write a request in its own order of pseudo-header fields. */
long rv_hpack_encode(int rival, const rv_request *requests, size_t count, rv_block_cb block, void *ctx,
                     size_t *held) {
  long total = 0;
  COUNT();
  if (rival == RV_CURSED) {
    static hp_enc e;
    hp_enc_init(&e, 4096);
    for (size_t i = 0; i < count; i++) {
      uint8_t *p = LINES + hp_enc_begin(&e, LINES);
      for (size_t k = 0; k < requests[i].n; k++) {
        const rv_field *f = &requests[i].f[k];
        p += hp_enc_ifield(&e, p, f->name, f->nl, f->value, f->vl, 0);
      }
      total += p - LINES;
      if (block) block(ctx, i, LINES, (size_t)(p - LINES));
    }
    HELD(sizeof e);
    return total;
  }
  if (rival == RV_LS) {
    struct lshpack_enc e;
    if (lshpack_enc_init(&e) != 0) return -1;
    for (size_t i = 0; i < count && total >= 0; i++) {
      unsigned char *p = LINES, *end = LINES + sizeof LINES;
      for (size_t k = 0; k < requests[i].n; k++) {
        const rv_field *f = &requests[i].f[k];
        lsxpack_header_t x;
        lsxpack_header_set_offset2(&x, (const char *)f->name, 0, f->nl, f->nl, f->vl);
        unsigned char *q = lshpack_enc_encode(&e, p, end, &x);
        if (q == p) {
          total = -1;
          break;
        }
        p = q;
      }
      total += p - LINES;
      if (block) block(ctx, i, LINES, (size_t)(p - LINES));
    }
    HELD(sizeof e);
    lshpack_enc_cleanup(&e);
    return total;
  }
  if (rival != RV_NGHTTP) return -1;
  nghttp2_hd_deflater *d;
  if (nghttp2_hd_deflate_new(&d, 4096) != 0) return -1;
  for (size_t i = 0; i < count; i++) {
    nghttp2_ssize n = nghttp2_hd_deflate_hd2(d, LINES, sizeof LINES, (const nghttp2_nv *)requests[i].f, requests[i].n);
    if (n < 0) {
      total = -1;
      break;
    }
    total += n;
    if (block) block(ctx, i, LINES, (size_t)n);
  }
  HELD(0);
  nghttp2_hd_deflate_del(d);
  return total;
}

typedef struct {
  rv_field_cb field;
  void *ctx;
  size_t request;
  long sink;
  lsxpack_header_t x;
} lsq_ctx;
static struct lsxpack_header *lsq_prepare(void *u, struct lsxpack_header *x, size_t space) {
  lsq_ctx *c = u;
  (void)space;
  if (!x) x = &c->x, lsxpack_header_prepare_decode(x, XBUF, 0, sizeof XBUF);
  else x->val_len = (lsxpack_strlen_t)(sizeof XBUF - x->val_offset);
  return x;
}
static int lsq_process(void *u, struct lsxpack_header *x) {
  lsq_ctx *c = u;
  c->sink += x->val_len;
  if (c->field)
    c->field(c->ctx, c->request, (const uint8_t *)x->buf + x->name_offset, x->name_len,
             (const uint8_t *)x->buf + x->val_offset, x->val_len);
  return 0;
}
static void lsq_unblocked(void *u) { (void)u; }
static const struct lsqpack_dec_hset_if LSQ_IF = { lsq_unblocked, lsq_prepare, lsq_process };

/* A sum of value lengths, or -1. Before section i, the decoder reads encoder[i]. Each decoder
 * advertises a 4,096-byte table and no blocked stream. h2o's only section decoder is its request
 * parser: it also checks the request, and it gives the pseudo-header fields apart, in this order. */
long rv_qpack_decode(int rival, const rv_blob *encoder, const rv_blob *sections, size_t count, rv_field_cb field,
                     void *ctx, size_t *held) {
  long sink = 0;
  COUNT();
  if (rival == RV_CURSED) {
    static qp_dec d;
    uint8_t feedback[512];
    qp_dec_init(&d, 4096);
    for (size_t i = 0; i < count; i++) {
      if (encoder[i].n && qp_dec_encoder(&d, encoder[i].p, encoder[i].n) < 0) return -1;
      int fl, n = qp_decode_section(&d, 4 * i, sections[i].p, sections[i].n, FIELDS, 256, ARENA, sizeof ARENA,
                                    1 << 20, &fl);
      if (n <= 0) return -1;
      while (qp_dec_feedback(&d, feedback, sizeof feedback)) {}
      sink += FIELDS[n - 1].vlen;
      for (int k = 0; field && k < n; k++)
        field(ctx, i, FIELDS[k].name, FIELDS[k].nlen, FIELDS[k].value, FIELDS[k].vlen);
    }
    HELD(sizeof d);
    return sink;
  }
  if (rival == RV_LS) {
    struct lsqpack_dec d;
    lsqpack_dec_init(&d, NULL, 4096, 0, &LSQ_IF, 0);
    for (size_t i = 0; i < count && sink >= 0; i++) {
      if (encoder[i].n && lsqpack_dec_enc_in(&d, encoder[i].p, encoder[i].n) != 0) {
        sink = -1;
        break;
      }
      lsq_ctx c = { field, ctx, i, 0, { 0 } };
      const unsigned char *in = sections[i].p;
      unsigned char ack[64];
      size_t acklen = sizeof ack;
      if (lsqpack_dec_header_in(&d, &c, 4 * i, sections[i].n, &in, sections[i].n, ack, &acklen) != LQRHS_DONE)
        sink = -1;
      else
        sink += c.sink;
    }
    HELD(sizeof d);
    lsqpack_dec_cleanup(&d);
    return sink;
  }
  if (rival == RV_H2O) {
    h2o_mem_pool_t pool;
    h2o_pool(&pool);
    COUNT();
    h2o_qpack_decoder_t *q = h2o_qpack_create_decoder(4096, 0);
    for (size_t i = 0; i < count && sink >= 0; i++) {
      const char *err = NULL;
      if (encoder[i].n) {
        const uint8_t *e = encoder[i].p;
        uint64_t inserted;
        if (h2o_qpack_decoder_handle_input(q, &inserted, &e, e + encoder[i].n, &err) != 0) {
          sink = -1;
          break;
        }
      }
      h2o_iovec_t method = { 0 }, authority = { 0 }, path = { 0 }, protocol = { 0 }, expect = { 0 }, dfid = { 0 };
      const h2o_url_scheme_t *scheme = NULL;
      h2o_headers_t hs = { 0 };
      int exists = 0;
      size_t length;
      uint8_t ack[64];
      size_t acklen = sizeof ack;
      uint64_t blocked = 0;
      h2o_qpack_section_stats_t stats = { 0 };
      if (h2o_qpack_parse_request(&pool, q, (int64_t)(4 * i), &method, &scheme, &authority, &path, &protocol, &hs,
                                  &exists, &length, &expect, &dfid, 0, &blocked, &stats, ack, &acklen, sections[i].p,
                                  sections[i].n, &err) != 0) {
        sink = -1;
        break;
      }
      sink += (long)path.len + (long)hs.size;
      if (field) {
        field(ctx, i, (const uint8_t *)":method", 7, (const uint8_t *)method.base, method.len);
        if (scheme) field(ctx, i, (const uint8_t *)":scheme", 7, (const uint8_t *)scheme->name.base, scheme->name.len);
        field(ctx, i, (const uint8_t *)":authority", 10, (const uint8_t *)authority.base, authority.len);
        field(ctx, i, (const uint8_t *)":path", 5, (const uint8_t *)path.base, path.len);
        if (protocol.base) field(ctx, i, (const uint8_t *)":protocol", 9, (const uint8_t *)protocol.base, protocol.len);
        for (size_t k = 0; k < hs.size; k++)
          field(ctx, i, (const uint8_t *)hs.entries[k].name->base, hs.entries[k].name->len,
                (const uint8_t *)hs.entries[k].value.base, hs.entries[k].value.len);
      }
      h2o_mem_clear_pool(&pool);
    }
    HELD(0);
    h2o_qpack_destroy_decoder(q);
    return sink;
  }
  const nghttp3_mem *mem = nghttp3_mem_default();
  nghttp3_qpack_decoder *d;
  if (nghttp3_qpack_decoder_new(&d, 4096, 0, mem) != 0) return -1;
  for (size_t i = 0; i < count && sink >= 0; i++) {
    if (encoder[i].n && nghttp3_qpack_decoder_read_encoder(d, encoder[i].p, encoder[i].n) < 0) {
      sink = -1;
      break;
    }
    nghttp3_qpack_stream_context *sc;
    nghttp3_qpack_stream_context_new(&sc, (int64_t)(4 * i), mem);
    const uint8_t *in = sections[i].p;
    size_t n = sections[i].n;
    for (;;) {
      nghttp3_qpack_nv nv;
      uint8_t fl = 0;
      nghttp3_ssize r = nghttp3_qpack_decoder_read_request(d, sc, &nv, &fl, in, n, 1);
      if (r < 0) {
        sink = -1;
        break;
      }
      in += r, n -= (size_t)r;
      if (fl & NGHTTP3_QPACK_DECODE_FLAG_EMIT) {
        nghttp3_vec a = nghttp3_rcbuf_get_buf(nv.name), b = nghttp3_rcbuf_get_buf(nv.value);
        sink += (long)b.len;
        if (field) field(ctx, i, a.base, a.len, b.base, b.len);
        nghttp3_rcbuf_decref(nv.name), nghttp3_rcbuf_decref(nv.value);
      }
      if (fl & NGHTTP3_QPACK_DECODE_FLAG_FINAL) break;
      if (!n && !(fl & NGHTTP3_QPACK_DECODE_FLAG_EMIT)) break;
    }
    nghttp3_qpack_stream_context_del(sc);
  }
  HELD(0);
  nghttp3_qpack_decoder_del(d);
  return sink;
}

/* The bytes of all encoder-stream bytes and sections, or -1. Each encoder may use a table of
 * `table` bytes and block no stream. After request i, the encoder reads the decoder-stream bytes
 * that `section` gives, or feedback[i]. */
long rv_qpack_encode(int rival, size_t table, const rv_request *requests, size_t count, const rv_blob *feedback,
                     rv_section_cb section, void *ctx, size_t *held) {
  long total = 0;
  COUNT();
  const uint8_t *fb = NULL;
  size_t fbn = 0;
#define FEEDBACK(i, insn, pre, pn, lines, ln)                                                                       \
  total += (long)((insn) + (pn) + (ln));                                                                            \
  fbn = section ? section(ctx, i, INS, insn, pre, pn, lines, ln, &fb) : feedback[i].n;                              \
  if (!section) fb = feedback[i].p
  if (rival == RV_CURSED) {
    static qp_enc e;
    qp_enc_init(&e);
    qp_enc_settings(&e, table, 0);
    for (size_t i = 0; i < count && total >= 0; i++) {
      qp_esec s;
      qp_enc_begin(&e, &s, 4 * i);
      uint8_t *p = LINES + 32; /* qp_enc_end writes the prefix below the lines */
      for (size_t k = 0; k < requests[i].n; k++) {
        const rv_field *f = &requests[i].f[k];
        p += qp_enc_ifield(&e, &s, p, f->name, f->nl, f->value, f->vl, 0);
      }
      size_t n = qp_enc_end(&e, &s, LINES + 32, p, LINES), insn = qp_enc_take(&e, INS, sizeof INS);
      FEEDBACK(i, insn, PRE, 0, LINES, n);
      if (fbn && qp_enc_feedback(&e, fb, fbn) < 0) total = -1;
    }
    HELD(sizeof e);
    return total;
  }
  if (rival == RV_LS) {
    struct lsqpack_enc e;
    unsigned char tsu[16];
    size_t tsun = sizeof tsu;
    lsqpack_enc_preinit(&e, NULL);
    if (lsqpack_enc_init(&e, NULL, (unsigned)table, (unsigned)table, 0, 0, table ? tsu : NULL, table ? &tsun : NULL))
      return -1;
    if (!table) tsun = 0;
    for (size_t i = 0; i < count && total >= 0; i++) {
      unsigned char *ep = INS + tsun, *hp = LINES;
      if (lsqpack_enc_start_header(&e, 4 * i, 0) != 0) total = -1;
      for (size_t k = 0; k < requests[i].n && total >= 0; k++) {
        const rv_field *f = &requests[i].f[k];
        lsxpack_header_t x;
        lsxpack_header_set_offset2(&x, (const char *)f->name, 0, f->nl, f->nl, f->vl);
        size_t es = (size_t)(INS + sizeof INS - ep), hs = (size_t)(LINES + sizeof LINES - hp);
        if (lsqpack_enc_encode(&e, ep, &es, hp, &hs, &x, 0) != LQES_OK) total = -1;
        ep += es, hp += hs;
      }
      ssize_t pn = lsqpack_enc_end_header(&e, PRE, sizeof PRE, NULL);
      if (pn < 0 || total < 0) {
        total = -1;
        break;
      }
      if (tsun) memcpy(INS, tsu, tsun); /* the first encoder-stream bytes set the capacity */
      FEEDBACK(i, (size_t)(ep - INS), PRE, (size_t)pn, LINES, (size_t)(hp - LINES));
      tsun = 0;
      if (fbn && lsqpack_enc_decoder_in(&e, fb, fbn) != 0) total = -1;
    }
    HELD(sizeof e);
    lsqpack_enc_cleanup(&e);
    return total;
  }
  if (rival != RV_NGHTTP) return -1;
  const nghttp3_mem *mem = nghttp3_mem_default();
  nghttp3_qpack_encoder *e;
  if (nghttp3_qpack_encoder_new(&e, table, mem) != 0) return -1;
  if (table) nghttp3_qpack_encoder_set_max_dtable_capacity(e, table), nghttp3_qpack_encoder_set_max_blocked_streams(e, 0);
  nghttp3_buf pb, rb, eb; /* room for any request, so the encoder never grows them */
  for (size_t i = 0; i < count && total >= 0; i++) {
    nghttp3_buf_wrap_init(&pb, PRE, sizeof PRE), nghttp3_buf_wrap_init(&rb, LINES, sizeof LINES);
    nghttp3_buf_wrap_init(&eb, INS, sizeof INS);
    if (nghttp3_qpack_encoder_encode(e, &pb, &rb, &eb, (int64_t)(4 * i), (const nghttp3_nv *)requests[i].f,
                                     requests[i].n) != 0) {
      total = -1;
      break;
    }
    FEEDBACK(i, nghttp3_buf_len(&eb), pb.pos, nghttp3_buf_len(&pb), rb.pos, nghttp3_buf_len(&rb));
    if (fbn && nghttp3_qpack_encoder_read_decoder(e, fb, fbn) < 0) total = -1;
  }
  HELD(0);
  nghttp3_qpack_encoder_del(e);
  return total;
#undef FEEDBACK
}

/* The nghttp3 decoder that checks a QPACK encoder: it advertises `table` bytes and no blocked
 * stream. For each request, it reads the encoder-stream bytes and the section, reports each field,
 * and gives the decoder-stream bytes for the encoder. */
typedef struct {
  nghttp3_qpack_decoder *d;
  uint8_t fb[4096];
} rv_check;
rv_check *rv_check_new(size_t table) {
  static rv_check c;
  if (c.d) nghttp3_qpack_decoder_del(c.d), c.d = NULL;
  return nghttp3_qpack_decoder_new(&c.d, table, 0, nghttp3_mem_default()) == 0 ? &c : NULL;
}
/* The length of the decoder-stream bytes at *fb, or -1 for a refused section. */
long rv_check_section(rv_check *c, size_t request, const uint8_t *ins, size_t insn, const uint8_t *sec, size_t secn,
                      rv_field_cb field, void *ctx, const uint8_t **fb) {
  const nghttp3_mem *mem = nghttp3_mem_default();
  if (insn && nghttp3_qpack_decoder_read_encoder(c->d, ins, insn) != (nghttp3_ssize)insn) return -1;
  nghttp3_qpack_stream_context *sc;
  if (nghttp3_qpack_stream_context_new(&sc, (int64_t)(4 * request), mem) != 0) return -1;
  long r = 0;
  for (;;) {
    nghttp3_qpack_nv nv;
    uint8_t fl = 0;
    nghttp3_ssize n = nghttp3_qpack_decoder_read_request(c->d, sc, &nv, &fl, sec, secn, 1);
    if (n < 0 || fl & NGHTTP3_QPACK_DECODE_FLAG_BLOCKED) {
      r = -1;
      break;
    }
    sec += n, secn -= (size_t)n;
    if (fl & NGHTTP3_QPACK_DECODE_FLAG_EMIT) {
      nghttp3_vec a = nghttp3_rcbuf_get_buf(nv.name), b = nghttp3_rcbuf_get_buf(nv.value);
      field(ctx, request, a.base, a.len, b.base, b.len);
      nghttp3_rcbuf_decref(nv.name), nghttp3_rcbuf_decref(nv.value);
    }
    if (fl & NGHTTP3_QPACK_DECODE_FLAG_FINAL) break;
    if (!secn && !(fl & NGHTTP3_QPACK_DECODE_FLAG_EMIT)) {
      r = -1;
      break;
    }
  }
  nghttp3_qpack_stream_context_del(sc);
  if (r < 0 || nghttp3_qpack_decoder_get_decoder_streamlen2(c->d) > sizeof c->fb) return -1;
  nghttp3_buf buf;
  nghttp3_buf_wrap_init(&buf, c->fb, sizeof c->fb);
  nghttp3_qpack_decoder_write_decoder(c->d, &buf);
  *fb = c->fb;
  return (long)nghttp3_buf_len(&buf);
}
