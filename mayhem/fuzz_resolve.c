// cwk_path_get_absolute / get_relative / join_multiple on an exact-size output buffer, both styles.
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct fuzz_input in;
  const char *paths[FUZZ_MAX_STRS + 1];
  char *buf;
  if (fuzz_parse(data, size, &in) != 0)
    return -1;
  buf = (char *)malloc(in.bufsize ? in.bufsize : 1);

  cwk_path_get_absolute(in.s[0], in.s[1], buf, in.bufsize);
  cwk_path_get_relative(in.s[0], in.s[1], buf, in.bufsize);
  paths[0] = in.s[0]; paths[1] = in.s[1]; paths[2] = in.s[2]; paths[3] = NULL;
  cwk_path_join_multiple(paths, buf, in.bufsize);
  // Size-query form: a zero-sized buffer only returns the length.
  cwk_path_get_absolute(in.s[0], in.s[1], NULL, 0);
  cwk_path_get_relative(in.s[0], in.s[1], NULL, 0);

  free(buf);
  fuzz_free(&in);
  return 0;
}
