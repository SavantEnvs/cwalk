// Shared input decoding for the cwalk harnesses.
// Layout: byte 0 selects the path style (bit 0), byte 1 the output buffer size, the rest is up to
// three NUL-separated path strings. Each string is copied to an exact-size heap block so ASan sees
// any read past its terminator.
#ifndef FUZZ_COMMON_H
#define FUZZ_COMMON_H
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "cwalk.h"

#define FUZZ_MAX_STRS 3

struct fuzz_input {
  char *s[FUZZ_MAX_STRS];
  size_t bufsize;
};

// Inputs shorter than the 2 header bytes carry no style or size, so they are rejected (-1).
static int fuzz_parse(const uint8_t *data, size_t size, struct fuzz_input *in) {
  size_t pos, i, len;
  const uint8_t *nul;
  if (size < 2)
    return -1;
  cwk_path_set_style((data[0] & 1) ? CWK_STYLE_WINDOWS : CWK_STYLE_UNIX);
  in->bufsize = data[1] % 96;
  pos = 2;
  for (i = 0; i < FUZZ_MAX_STRS; ++i) {
    len = 0;
    if (pos < size) {
      nul = (const uint8_t *)memchr(data + pos, 0, size - pos);
      len = nul ? (size_t)(nul - (data + pos)) : size - pos;
    }
    in->s[i] = (char *)malloc(len + 1);
    if (len)
      memcpy(in->s[i], data + pos, len);
    in->s[i][len] = '\0';
    pos += len + 1;
    if (pos > size) pos = size;
  }
  return 0;
}

static void fuzz_free(struct fuzz_input *in) {
  size_t i;
  for (i = 0; i < FUZZ_MAX_STRS; ++i)
    free(in->s[i]);
}
#endif
