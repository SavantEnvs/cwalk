// cwk_path_change_root / change_basename / change_extension / change_segment into an exact-size buffer.
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct fuzz_input in;
  struct cwk_segment seg;
  char *buf;
  if (fuzz_parse(data, size, &in) != 0)
    return -1;
  buf = (char *)malloc(in.bufsize ? in.bufsize : 1);

  cwk_path_change_root(in.s[0], in.s[1], buf, in.bufsize);
  cwk_path_change_basename(in.s[0], in.s[1], buf, in.bufsize);
  cwk_path_change_extension(in.s[0], in.s[1], buf, in.bufsize);
  if (cwk_path_get_first_segment(in.s[0], &seg))
    cwk_path_change_segment(&seg, in.s[1], buf, in.bufsize);
  if (cwk_path_get_last_segment(in.s[0], &seg))
    cwk_path_change_segment(&seg, in.s[1], buf, in.bufsize);
  // The segment source and the output buffer may be the same memory (documented).
  {
    size_t len = strlen(in.s[0]);
    char *copy = (char *)malloc(len + 1 + in.bufsize);
    memcpy(copy, in.s[0], len + 1);
    if (cwk_path_get_last_segment(copy, &seg))
      cwk_path_change_segment(&seg, in.s[1], copy, len + 1 + in.bufsize);
    free(copy);
  }

  free(buf);
  fuzz_free(&in);
  return 0;
}
