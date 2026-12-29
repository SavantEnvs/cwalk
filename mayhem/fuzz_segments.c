// Forward/backward segment iteration, segment types, extension parsing and normalize, both styles.
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct fuzz_input in;
  struct cwk_segment seg;
  const char *ext;
  size_t len;
  char *buf;
  if (fuzz_parse(data, size, &in) != 0)
    return -1;

  if (cwk_path_get_first_segment(in.s[0], &seg)) {
    do {
      (void)cwk_path_get_segment_type(&seg);
    } while (cwk_path_get_next_segment(&seg));
  }
  if (cwk_path_get_last_segment(in.s[0], &seg)) {
    do {
      (void)cwk_path_get_segment_type(&seg);
    } while (cwk_path_get_previous_segment(&seg));
  }
  cwk_path_get_extension(in.s[0], &ext, &len);
  cwk_path_has_extension(in.s[0]);
  cwk_path_get_intersection(in.s[0], in.s[1]);
  cwk_path_guess_style(in.s[0]);

  // normalize: truncated buffer, then an exact-fit buffer sized from the returned length.
  buf = (char *)malloc(in.bufsize ? in.bufsize : 1);
  len = cwk_path_normalize(in.s[0], buf, in.bufsize);
  free(buf);
  buf = (char *)malloc(len + 1);
  cwk_path_normalize(in.s[0], buf, len + 1);
  free(buf);

  fuzz_free(&in);
  return 0;
}
