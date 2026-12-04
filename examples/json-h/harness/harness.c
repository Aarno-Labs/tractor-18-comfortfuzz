/*
 * Fuzzing harness for json.h (public API: json_parse, json_parse_ex, json_extract_value(_ex),
 * json_write_minified, json_write_pretty, json_value_as_*, json_value_is_*).
 *
 * Input layout. The file (argv[1]) is read as a byte stream; reads past its end yield zero bytes and the run stops
 * at the first opcode that starts at or past the end, so a short or empty file is a valid, small run.
 * Integers are little-endian host order, size_t = 8 bytes, read with memcpy and passed unchanged.
 *
 * The stream is a sequence of at most MAX_OPS (64) operations:
 *   op      1 byte, op % 14 selects:
 *   0  PARSE        src_size(8)  src[min(src_size, bytes left)]
 *                   -> json_parse(src, clamped src_size); a non-NULL result joins the pool.
 *   1  PARSE_EX     src_size(8)  src[min(src_size, bytes left)]  flags_bitset(8)  sel(1)
 *                   sel bit0: alloc_func_ptr = fz_alloc (else NULL); bit1: user_data = &fz_ud (else NULL);
 *                   bit2: result non-NULL, then result->error, error_offset, error_line_no, error_row_no (8 each)
 *                   -> json_parse_ex(...); a non-NULL result joins the pool.
 *   2  BUILD        node (below) -> a json_value_s tree built by the harness joins the pool.
 *   3  EXTRACT      idx(1) -> json_extract_value(pool[idx % n]); result joins the pool.
 *   4  EXTRACT_EX   idx(1) sel(1): bit0 alloc_func_ptr = fz_alloc, bit1 user_data = &fz_ud
 *                   -> json_extract_value_ex(...); result joins the pool.
 *   5  WRITE_MIN    idx(1) sel(1): bit0 out_size non-NULL, then *out_size initial value (8)
 *                   -> json_write_minified(...); the output is freed.
 *   6  WRITE_PRETTY idx(1) sel(1): bit0 indent non-NULL, bit1 newline non-NULL, bit2 out_size non-NULL;
 *                   then, if present: indent = len(1) bytes[min(len, bytes left)] (NUL appended),
 *                   newline = same, *out_size initial value (8)
 *                   -> json_write_pretty(...); the output is freed.
 *   7  AS_STRING    idx(1) -> json_value_as_string
 *   8  AS_NUMBER    idx(1) -> json_value_as_number
 *   9  AS_OBJECT    idx(1) k(1) -> json_value_as_object; if the object has elements, the value of element
 *                   k % length joins the pool (borrowed).
 *  10  AS_ARRAY     idx(1) k(1) -> json_value_as_array; same for the array's element k % length.
 *  11  IS_TRUE      idx(1)   12 IS_FALSE idx(1)   13 IS_NULL idx(1)
 * Operations 3-13 are skipped (their bytes still consumed) when the pool is empty. The pool holds 16 values;
 * results that do not fit are freed.
 *
 * node (json_value_s, built with a budget of 64 nodes per BUILD):
 *   type(8) -> json_value_s.type
 *   type 0 string: string_size(8) bytes[min(string_size, bytes left)]; a NUL is appended (size+1 is read by
 *                  json_extract_value).
 *   type 1 number: number_size(8) bytes[min(number_size, bytes left)]; a NUL is appended.
 *   type 2 object: length(8), clamped to the remaining node budget; then `length` elements, each
 *                  name = string_size(8) bytes[...] as above, value = node.
 *   type 3 array:  length(8), clamped likewise; then `length` value nodes.
 *   other:         flag(1): bit0 payload non-NULL, then 16 payload bytes (not read by the library).
 *   Element `next` pointers form a NULL-terminated list of exactly `length` elements.
 *
 * Fixed: the numeric values of pointers (address); user_data is only handed back to fz_alloc (pass-through);
 * fz_alloc always succeeds (fault).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "json.h"

#define MAX_OPS 64
#define POOL_MAX 16
#define NODE_BUDGET 64

/* ---- input reader ---- */
static const unsigned char *in_buf;
static size_t in_len, in_pos;

static size_t left(void) { return in_len - in_pos; }

static void rd(void *dst, size_t k) {
  size_t a = left() < k ? left() : k;
  if (a) memcpy(dst, in_buf + in_pos, a);
  if (a < k) memset((char *)dst + a, 0, k - a);
  in_pos += a;
}
static unsigned char rd8(void) { unsigned char b; rd(&b, 1); return b; }
static size_t rdsz(void) { size_t v; rd(&v, sizeof v); return v; }

/* bytes[min(n, left)] + NUL, *n clamped */
static char *rdbytes(size_t *n) {
  char *p;
  if (*n > left()) *n = left();
  p = (char *)malloc(*n + 1);
  rd(p, *n);
  p[*n] = '\0';
  return p;
}

/* ---- allocator callback (fault: always succeeds) ---- */
static int fz_ud;
static void *fz_alloc(void *ud, size_t n) { (void)ud; return malloc(n); }

/* ---- harness-built trees ---- */
static void free_tree(struct json_value_s *v);

static struct json_string_s *build_string(void) {
  struct json_string_s *s = (struct json_string_s *)malloc(sizeof *s);
  size_t n = rdsz();
  s->string = rdbytes(&n);
  s->string_size = n;
  return s;
}

static struct json_value_s *build_node(int *budget) {
  struct json_value_s *v = (struct json_value_s *)malloc(sizeof *v);
  size_t i;
  (*budget)--;
  v->type = rdsz();
  v->payload = NULL;
  switch (v->type) {
  case json_type_string:
    v->payload = build_string();
    break;
  case json_type_number: {
    struct json_number_s *num = (struct json_number_s *)malloc(sizeof *num);
    size_t n = rdsz();
    num->number = rdbytes(&n);
    num->number_size = n;
    v->payload = num;
    break;
  }
  case json_type_object: {
    struct json_object_s *o = (struct json_object_s *)malloc(sizeof *o);
    struct json_object_element_s **link = &o->start;
    o->length = rdsz();
    if (o->length > (size_t)*budget) o->length = (size_t)*budget;
    for (i = 0; i < o->length; i++) {
      struct json_object_element_s *e = (struct json_object_element_s *)malloc(sizeof *e);
      e->name = build_string();
      e->value = build_node(budget);
      *link = e;
      link = &e->next;
    }
    *link = NULL;
    v->payload = o;
    break;
  }
  case json_type_array: {
    struct json_array_s *a = (struct json_array_s *)malloc(sizeof *a);
    struct json_array_element_s **link = &a->start;
    a->length = rdsz();
    if (a->length > (size_t)*budget) a->length = (size_t)*budget;
    for (i = 0; i < a->length; i++) {
      struct json_array_element_s *e = (struct json_array_element_s *)malloc(sizeof *e);
      e->value = build_node(budget);
      *link = e;
      link = &e->next;
    }
    *link = NULL;
    v->payload = a;
    break;
  }
  default:
    if (rd8() & 1) {
      v->payload = malloc(16);
      rd(v->payload, 16);
    }
    break;
  }
  return v;
}

static void free_tree(struct json_value_s *v) {
  switch (v->type) {
  case json_type_string: {
    struct json_string_s *s = (struct json_string_s *)v->payload;
    free((void *)s->string);
    free(s);
    break;
  }
  case json_type_number: {
    struct json_number_s *n = (struct json_number_s *)v->payload;
    free((void *)n->number);
    free(n);
    break;
  }
  case json_type_object: {
    struct json_object_s *o = (struct json_object_s *)v->payload;
    struct json_object_element_s *e = o->start, *nx;
    for (; e; e = nx) {
      nx = e->next;
      free((void *)e->name->string);
      free(e->name);
      free_tree(e->value);
      free(e);
    }
    free(o);
    break;
  }
  case json_type_array: {
    struct json_array_s *a = (struct json_array_s *)v->payload;
    struct json_array_element_s *e = a->start, *nx;
    for (; e; e = nx) {
      nx = e->next;
      free_tree(e->value);
      free(e);
    }
    free(a);
    break;
  }
  default:
    free(v->payload);
    break;
  }
  free(v);
}

/* ---- pool of live values ---- */
enum { OWN_FLAT, OWN_TREE, BORROWED };
static struct json_value_s *pool[POOL_MAX];
static int pool_own[POOL_MAX];
static int npool;

static void release(struct json_value_s *v, int own) {
  if (own == OWN_FLAT) free(v);
  else if (own == OWN_TREE) free_tree(v);
}

static void push(struct json_value_s *v, int own) {
  if (!v) return;
  if (npool < POOL_MAX) {
    pool[npool] = v;
    pool_own[npool] = own;
    npool++;
  } else {
    release(v, own);
  }
}

static struct json_value_s *pick(unsigned char idx) {
  return npool ? pool[idx % npool] : NULL;
}

static char *rd_cstr(void) {
  size_t n = rd8();
  return rdbytes(&n);
}

int main(int argc, char **argv) {
  FILE *f;
  long sz;
  unsigned char *buf;
  int ops, i;

  if (argc < 2) return 0;
  f = fopen(argv[1], "rb");
  if (!f) return 0;
  fseek(f, 0, SEEK_END);
  sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (sz < 0) sz = 0;
  buf = (unsigned char *)malloc((size_t)sz + 1);
  sz = (long)fread(buf, 1, (size_t)sz, f);
  fclose(f);
  in_buf = buf;
  in_len = (size_t)sz;
  in_pos = 0;

  for (ops = 0; ops < MAX_OPS && left() > 0; ops++) {
    unsigned char op = rd8() % 14;
    switch (op) {
    case 0: {
      size_t n = rdsz();
      char *src = rdbytes(&n);
      push(json_parse(src, n), OWN_FLAT);
      free(src);
      break;
    }
    case 1: {
      size_t n = rdsz(), flags;
      char *src = rdbytes(&n);
      unsigned char sel;
      struct json_parse_result_s res;
      flags = rdsz();
      sel = rd8();
      if (sel & 4) {
        res.error = rdsz();
        res.error_offset = rdsz();
        res.error_line_no = rdsz();
        res.error_row_no = rdsz();
      }
      push(json_parse_ex(src, n, flags, (sel & 1) ? fz_alloc : NULL, (sel & 2) ? (void *)&fz_ud : NULL,
                         (sel & 4) ? &res : NULL),
           OWN_FLAT);
      free(src);
      break;
    }
    case 2: {
      int budget = NODE_BUDGET;
      push(build_node(&budget), OWN_TREE);
      break;
    }
    case 3: {
      struct json_value_s *v = pick(rd8());
      if (v) push(json_extract_value(v), OWN_FLAT);
      break;
    }
    case 4: {
      struct json_value_s *v = pick(rd8());
      unsigned char sel = rd8();
      if (v)
        push(json_extract_value_ex(v, (sel & 1) ? fz_alloc : NULL, (sel & 2) ? (void *)&fz_ud : NULL),
             OWN_FLAT);
      break;
    }
    case 5: {
      struct json_value_s *v = pick(rd8());
      unsigned char sel = rd8();
      size_t out = 0;
      if (sel & 1) out = rdsz();
      if (v) free(json_write_minified(v, (sel & 1) ? &out : NULL));
      break;
    }
    case 6: {
      struct json_value_s *v = pick(rd8());
      unsigned char sel = rd8();
      char *indent = (sel & 1) ? rd_cstr() : NULL;
      char *newline = (sel & 2) ? rd_cstr() : NULL;
      size_t out = 0;
      if (sel & 4) out = rdsz();
      if (v) free(json_write_pretty(v, indent, newline, (sel & 4) ? &out : NULL));
      free(indent);
      free(newline);
      break;
    }
    case 7: {
      struct json_value_s *v = pick(rd8());
      if (v) (void)json_value_as_string(v);
      break;
    }
    case 8: {
      struct json_value_s *v = pick(rd8());
      if (v) (void)json_value_as_number(v);
      break;
    }
    case 9: {
      struct json_value_s *v = pick(rd8());
      unsigned char k = rd8();
      struct json_object_s *o;
      if (v && (o = json_value_as_object(v)) && o->length) {
        struct json_object_element_s *e = o->start;
        size_t j = k % o->length;
        while (j-- && e) e = e->next;
        if (e) push(e->value, BORROWED);
      }
      break;
    }
    case 10: {
      struct json_value_s *v = pick(rd8());
      unsigned char k = rd8();
      struct json_array_s *a;
      if (v && (a = json_value_as_array(v)) && a->length) {
        struct json_array_element_s *e = a->start;
        size_t j = k % a->length;
        while (j-- && e) e = e->next;
        if (e) push(e->value, BORROWED);
      }
      break;
    }
    case 11: {
      struct json_value_s *v = pick(rd8());
      if (v) (void)json_value_is_true(v);
      break;
    }
    case 12: {
      struct json_value_s *v = pick(rd8());
      if (v) (void)json_value_is_false(v);
      break;
    }
    case 13: {
      struct json_value_s *v = pick(rd8());
      if (v) (void)json_value_is_null(v);
      break;
    }
    }
  }

  /* borrowed values point into owners, so release in reverse order is not required; owners are independent. */
  for (i = 0; i < npool; i++) release(pool[i], pool_own[i]);
  free(buf);
  return 0;
}
