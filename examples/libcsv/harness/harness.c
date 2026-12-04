/*
 * libcsv fuzzing harness.  Reads argv[1] (at most 65536 bytes are used) and interprets it as an opcode stream.
 * All multi-byte integers are little-endian, exactly sizeof(type) bytes.  Reading past the end of the input yields
 * zero bytes; the run stops when an opcode would start at or past the end of input, or after 256 operations.
 *
 * State: a pool of 2 parser slots (struct csv_parser), each live (csv_init'ed) or not.  Operations naming a slot
 * that is not live are skipped (their operand bytes are still consumed).  At exit every live slot is csv_free'd.
 *
 * Common operand encodings:
 *   SLOT  1 byte, slot = b % 2
 *   SEL   1 byte, choice = b % 2 among two real harness functions (or two context objects)
 *   U8    1 byte  (unsigned char argument, passed unchanged)
 *   I32   4 bytes (int argument)
 *   SZ    8 bytes (size_t argument)
 *   DATA  a byte string whose length is the preceding SZ clamped to the bytes remaining in the input; it is copied
 *         into an exact-size heap buffer before the call.
 *
 * Each operation: 1 opcode byte, op = b % 22, then:
 *   0  csv_init            SLOT, options:U8, then sizeof(struct csv_parser) "prefill" bytes (see below).
 *                          If the slot is live, csv_free is called on it first.
 *   1  csv_free            SLOT                       (slot becomes not live)
 *   2  csv_fini            SLOT, cb1:SEL, cb2:SEL, data:SEL
 *   3  csv_parse           SLOT, cb1:SEL, cb2:SEL, data:SEL, len:SZ, s:DATA(len)
 *   4  csv_error           SLOT
 *   5  csv_strerror        error:I32
 *   6  csv_write           dest_size:SZ, src_size:SZ, src:DATA(src_size)
 *                          dest is a fresh heap buffer of exactly min(dest_size, 65536) bytes; that clamped value
 *                          is what is passed.
 *   7  csv_fwrite          cap:U8, src_size:SZ, src:DATA(src_size)
 *                          fp is an unbuffered fmemopen("w") stream over a (cap+1)-byte buffer.
 *   8  csv_write2          dest_size:SZ, quote:U8, src_size:SZ, src:DATA(src_size)
 *   9  csv_fwrite2         cap:U8, quote:U8, src_size:SZ, src:DATA(src_size)
 *  10  csv_get_opts        SLOT
 *  11  csv_set_opts        SLOT, options:U8
 *  12  csv_set_delim       SLOT, c:U8
 *  13  csv_set_quote       SLOT, c:U8
 *  14  csv_get_delim       SLOT
 *  15  csv_get_quote       SLOT
 *  16  csv_set_space_func  SLOT, f:SEL
 *  17  csv_set_term_func   SLOT, f:SEL
 *  18  csv_set_realloc_func SLOT, f:SEL
 *  19  csv_set_free_func   SLOT, f:SEL
 *  20  csv_set_blk_size    SLOT, size:SZ
 *  21  csv_get_buffer_size SLOT
 *
 * csv_init prefill: before csv_init the struct is filled field by field from input, in declaration order:
 *   pstate:I32, quoted:I32, spaces:SZ, entry_buf:SEL (NULL or a harness static buffer), entry_pos:SZ,
 *   entry_size:SZ, status:I32, options:U8, quote_char:U8, delim_char:U8, is_space:SEL, is_term:SEL,
 *   blk_size:SZ, malloc_func:SEL, realloc_func:SEL, free_func:SEL      (SEL for a function pointer: one of two
 *   harness functions of that type; for entry_buf: b%2==0 -> NULL)
 * csv_init overwrites all of these.
 *
 * Callbacks:
 *   cb1 (field) reads every byte of the field it is given, counts into the context; cb2 (row) counts.
 *   is_space / is_term each read I32 from the input stream at the current position, at each call, and return it
 *   (0 once the input is exhausted).
 *   realloc / free wrappers forward to realloc / free (never fail on their own).
 *   data is &ctx[SEL]; the library only hands it back to the callbacks.
 *
 * Address-valued parameters (p, s, dest, src, fp, data) are fixed by the harness; their contents come from input.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "csv.h"

#define MAX_IN 65536
#define MAX_OPS 256
#define DEST_CAP 65536

const char *__asan_default_options(void) { return "allocator_may_return_null=1:detect_leaks=1"; }

static unsigned char in[MAX_IN];
static size_t in_len, pos;

static void rd(void *dst, size_t n) {
  unsigned char *d = dst;
  for (size_t i = 0; i < n; i++) d[i] = pos < in_len ? in[pos++] : 0;
}
static unsigned char u8(void) { unsigned char b; rd(&b, 1); return b; }
static int i32(void) { int v; rd(&v, sizeof v); return v; }
static size_t sz(void) { size_t v; rd(&v, sizeof v); return v; }
static unsigned char *data_buf(size_t want, size_t *out_len) {
  size_t rem = in_len - pos;
  size_t n = want < rem ? want : rem;
  unsigned char *b = malloc(n ? n : 1);
  memcpy(b, in + pos, n);
  pos += n;
  *out_len = n;
  return b;
}

struct ctx { size_t fields, rows; unsigned sum; };
static struct ctx ctxs[2];

static void cb1_a(void *f, size_t n, void *d) {
  struct ctx *c = d; const unsigned char *s = f;
  for (size_t i = 0; i < n; i++) c->sum += s[i];
  c->fields++;
}
static void cb1_b(void *f, size_t n, void *d) {
  struct ctx *c = d; const unsigned char *s = f;
  for (size_t i = 0; i < n; i++) c->sum ^= s[i];
  c->fields += 2;
}
static void cb2_a(int ch, void *d) { struct ctx *c = d; c->rows++; c->sum += (unsigned)ch; }
static void cb2_b(int ch, void *d) { struct ctx *c = d; c->rows += 2; c->sum ^= (unsigned)ch; }

static int space_a(unsigned char ch) { (void)ch; return i32(); }
static int space_b(unsigned char ch) { (void)ch; return i32(); }
static int term_a(unsigned char ch) { (void)ch; return i32(); }
static int term_b(unsigned char ch) { (void)ch; return i32(); }
static void *realloc_a(void *p, size_t n) { return realloc(p, n); }
static void *realloc_b(void *p, size_t n) { return realloc(p, n); }
static void free_a(void *p) { free(p); }
static void free_b(void *p) { free(p); }
static void *malloc_a(size_t n) { return malloc(n); }
static void *malloc_b(size_t n) { return malloc(n); }

typedef void (*cb1_t)(void *, size_t, void *);
typedef void (*cb2_t)(int, void *);
typedef int (*chf_t)(unsigned char);
static const cb1_t CB1[2] = {cb1_a, cb1_b};
static const cb2_t CB2[2] = {cb2_a, cb2_b};
static const chf_t SPACE[2] = {space_a, space_b};
static const chf_t TERM[2] = {term_a, term_b};
static void *(*const REALLOC[2])(void *, size_t) = {realloc_a, realloc_b};
static void (*const FREE[2])(void *) = {free_a, free_b};
static void *(*const MALLOC[2])(size_t) = {malloc_a, malloc_b};

static struct csv_parser parsers[2];
static int live[2];
static unsigned char dummy_entry[16];

static void prefill(struct csv_parser *p) {
  p->pstate = i32();
  p->quoted = i32();
  p->spaces = sz();
  p->entry_buf = (u8() & 1) ? dummy_entry : NULL;
  p->entry_pos = sz();
  p->entry_size = sz();
  p->status = i32();
  p->options = u8();
  p->quote_char = u8();
  p->delim_char = u8();
  p->is_space = SPACE[u8() & 1];
  p->is_term = TERM[u8() & 1];
  p->blk_size = sz();
  p->malloc_func = MALLOC[u8() & 1];
  p->realloc_func = REALLOC[u8() & 1];
  p->free_func = FREE[u8() & 1];
}

static FILE *open_mem(unsigned char cap, unsigned char **buf) {
  *buf = calloc((size_t)cap + 1, 1);
  FILE *fp = fmemopen(*buf, (size_t)cap + 1, "w");
  if (fp) setvbuf(fp, NULL, _IONBF, 0);
  return fp;
}

int main(int argc, char **argv) {
  if (argc < 2) return 0;
  FILE *f = fopen(argv[1], "rb");
  if (!f) return 0;
  in_len = fread(in, 1, MAX_IN, f);
  fclose(f);

  volatile size_t sink = 0;
  for (int ops = 0; ops < MAX_OPS && pos < in_len; ops++) {
    unsigned op = u8() % 22;
    switch (op) {
    case 0: {
      int s = u8() & 1; unsigned char opt = u8();
      struct csv_parser *p = &parsers[s];
      if (live[s]) csv_free(p);
      prefill(p);
      sink += (size_t)csv_init(p, opt);
      live[s] = 1;
      break;
    }
    case 1: { int s = u8() & 1; if (live[s]) { csv_free(&parsers[s]); live[s] = 0; } break; }
    case 2: {
      int s = u8() & 1; cb1_t a = CB1[u8() & 1]; cb2_t b = CB2[u8() & 1]; struct ctx *d = &ctxs[u8() & 1];
      if (live[s]) sink += (size_t)csv_fini(&parsers[s], a, b, d);
      break;
    }
    case 3: {
      int s = u8() & 1; cb1_t a = CB1[u8() & 1]; cb2_t b = CB2[u8() & 1]; struct ctx *d = &ctxs[u8() & 1];
      size_t n, want = sz();
      unsigned char *buf = data_buf(want, &n);
      if (live[s]) sink += csv_parse(&parsers[s], buf, n, a, b, d);
      free(buf);
      break;
    }
    case 4: { int s = u8() & 1; if (live[s]) sink += (size_t)csv_error(&parsers[s]); break; }
    case 5: { const char *m = csv_strerror(i32()); sink += strlen(m); break; }
    case 6:
    case 8: {
      size_t ds = sz(); if (ds > DEST_CAP) ds = DEST_CAP;
      unsigned char q = op == 8 ? u8() : 0;
      size_t n, want = sz();
      unsigned char *src = data_buf(want, &n);
      unsigned char *dest = calloc(ds ? ds : 1, 1);
      sink += op == 6 ? csv_write(dest, ds, src, n) : csv_write2(dest, ds, src, n, q);
      free(dest); free(src);
      break;
    }
    case 7:
    case 9: {
      unsigned char cap = u8();
      unsigned char q = op == 9 ? u8() : 0;
      size_t n, want = sz();
      unsigned char *src = data_buf(want, &n);
      unsigned char *mb;
      FILE *fp = open_mem(cap, &mb);
      if (fp) {
        sink += (size_t)(op == 7 ? csv_fwrite(fp, src, n) : csv_fwrite2(fp, src, n, q));
        fclose(fp);
      }
      free(mb); free(src);
      break;
    }
    case 10: { int s = u8() & 1; if (live[s]) sink += (size_t)csv_get_opts(&parsers[s]); break; }
    case 11: { int s = u8() & 1; unsigned char v = u8(); if (live[s]) sink += (size_t)csv_set_opts(&parsers[s], v); break; }
    case 12: { int s = u8() & 1; unsigned char v = u8(); if (live[s]) csv_set_delim(&parsers[s], v); break; }
    case 13: { int s = u8() & 1; unsigned char v = u8(); if (live[s]) csv_set_quote(&parsers[s], v); break; }
    case 14: { int s = u8() & 1; if (live[s]) sink += csv_get_delim(&parsers[s]); break; }
    case 15: { int s = u8() & 1; if (live[s]) sink += csv_get_quote(&parsers[s]); break; }
    case 16: { int s = u8() & 1; chf_t fn = SPACE[u8() & 1]; if (live[s]) csv_set_space_func(&parsers[s], fn); break; }
    case 17: { int s = u8() & 1; chf_t fn = TERM[u8() & 1]; if (live[s]) csv_set_term_func(&parsers[s], fn); break; }
    case 18: { int s = u8() & 1; int k = u8() & 1; if (live[s]) csv_set_realloc_func(&parsers[s], REALLOC[k]); break; }
    case 19: { int s = u8() & 1; int k = u8() & 1; if (live[s]) csv_set_free_func(&parsers[s], FREE[k]); break; }
    case 20: { int s = u8() & 1; size_t v = sz(); if (live[s]) csv_set_blk_size(&parsers[s], v); break; }
    case 21: { int s = u8() & 1; if (live[s]) sink += csv_get_buffer_size(&parsers[s]); break; }
    }
  }
  for (int s = 0; s < 2; s++) if (live[s]) csv_free(&parsers[s]);
  (void)sink;
  return 0;
}
