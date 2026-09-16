// Narrow filesystem capability for the disabled single-file lane. No crypto.
#include <node_api.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#define MAX_PATH 4096
static napi_value fail(napi_env e) {
  const int saved = errno;
  char msg[80]; snprintf(msg, sizeof(msg), "POSIX operation failed: %d", saved);
  napi_value message, error, code;
  napi_create_string_utf8(e, msg, NAPI_AUTO_LENGTH, &message);
  napi_create_error(e, NULL, message, &error);
  napi_create_int32(e, saved, &code);
  napi_set_named_property(e, error, "errno", code);
  napi_throw(e, error); return NULL;
}
static int integer(napi_env e, napi_value v) {
  int32_t n = -1;
  if (napi_get_value_int32(e, v, &n) != napi_ok || n < 0) {
    napi_throw_type_error(e, NULL, "nonnegative descriptor required"); return -1;
  }
  return n;
}
static int string(napi_env e, napi_value v, char *s, int name) {
  size_t len;
  if (napi_get_value_string_utf8(e, v, NULL, 0, &len) != napi_ok || !len || len >= MAX_PATH
    || napi_get_value_string_utf8(e, v, s, MAX_PATH, &len) != napi_ok
    || strlen(s) != len || (name && (strchr(s, '/') || !strcmp(s, ".") || !strcmp(s, "..")))) {
    napi_throw_type_error(e, NULL, "invalid path component"); return -1;
  }
  return 0;
}
static napi_value number(napi_env e, int n) { napi_value v; napi_create_int32(e, n, &v); return v; }
static napi_value ok(napi_env e) { napi_value v; napi_get_boolean(e, 1, &v); return v; }
static napi_value open_directory(napi_env e, napi_callback_info info) {
  size_t n = 1; napi_value a[1]; char p[MAX_PATH];
  napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 1 || string(e, a[0], p, 0)) return NULL;
  if (p[0] != '/') { errno = EINVAL; return fail(e); }
  int fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return fail(e);
  char *save, *part = strtok_r(p + 1, "/", &save);
  while (part) {
    if (!strcmp(part, ".") || !strcmp(part, "..")) { close(fd); errno = EINVAL; return fail(e); }
    int next = openat(fd, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int err = errno; close(fd); errno = err;
    if (next < 0) return fail(e);
    fd = next; part = strtok_r(NULL, "/", &save);
  }
  struct statfs volume;
  if (fstatfs(fd, &volume) || strcmp(volume.f_fstypename, "apfs") || !(volume.f_flags & MNT_LOCAL)) {
    close(fd); errno = ENOTSUP; return fail(e);
  }
  return number(e, fd);
}
static napi_value open_at(napi_env e, napi_callback_info info) {
  size_t n = 3; napi_value a[3]; char name[MAX_PATH];
  napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 3) { errno = EINVAL; return fail(e); }
  int fd = integer(e, a[0]), mode = integer(e, a[2]);
  if (fd < 0 || mode < 0 || string(e, a[1], name, 1)) return NULL;
  // 0 new private file, 1 existing regular read, 2 existing directory.
  int flags = O_NOFOLLOW | O_CLOEXEC;
  if (mode == 0) flags |= O_CREAT | O_EXCL | O_RDWR;
  else if (mode == 1) flags |= O_RDONLY;
  else if (mode == 2) flags |= O_RDONLY | O_DIRECTORY;
  else { errno = EINVAL; return fail(e); }
  int out = openat(fd, name, flags, 0600);
  if (out < 0) return fail(e);
  struct stat s;
  if (fstat(out, &s) || (mode != 2 && !S_ISREG(s.st_mode))) {
    close(out); errno = EINVAL; return fail(e);
  }
  return number(e, out);
}
static napi_value mkdir_at(napi_env e, napi_callback_info info) {
  size_t n = 2; napi_value a[2]; char name[MAX_PATH];
  napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 2) { errno = EINVAL; return fail(e); }
  int fd = integer(e, a[0]);
  if (fd < 0 || string(e, a[1], name, 1)) return NULL;
  if (mkdirat(fd, name, 0700)) return fail(e);
  return ok(e);
}
static napi_value link_at(napi_env e, napi_callback_info info) {
  size_t n = 4; napi_value a[4]; char from[MAX_PATH], to[MAX_PATH];
  napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 4) { errno = EINVAL; return fail(e); }
  int oldfd = integer(e, a[0]), newfd = integer(e, a[2]);
  if (oldfd < 0 || newfd < 0 || string(e, a[1], from, 1) || string(e, a[3], to, 1)) return NULL;
  if (linkat(oldfd, from, newfd, to, 0)) return fail(e);
  return ok(e);
}
static napi_value unlink_at(napi_env e, napi_callback_info info) {
  size_t n = 3; napi_value a[3]; char name[MAX_PATH];
  napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 3) { errno = EINVAL; return fail(e); }
  int fd = integer(e, a[0]), mode = integer(e, a[2]);
  if (fd < 0 || mode < 0 || mode > 1 || string(e, a[1], name, 1)) return NULL;
  if (unlinkat(fd, name, mode ? AT_REMOVEDIR : 0)) return fail(e);
  return ok(e);
}
static napi_value lock(napi_env e, napi_callback_info info) {
  size_t n = 1; napi_value a[1]; napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 1) { errno = EINVAL; return fail(e); }
  int fd = integer(e, a[0]); if (fd < 0) return NULL;
  if (flock(fd, LOCK_EX | LOCK_NB)) return fail(e);
  return ok(e);
}
static napi_value init(napi_env e, napi_value exports) {
#ifdef __APPLE__
  char build[32]; size_t build_length = sizeof(build);
  if (sysctlbyname("kern.osversion", build, &build_length, NULL, 0) || strcmp(build, "24G830")) {
    napi_throw_error(e, NULL, "unqualified macOS build"); return NULL;
  }
  struct { const char *name; napi_callback fn; } f[] = {
    {"openDirectory", open_directory}, {"openAt", open_at}, {"mkdirAt", mkdir_at},
    {"linkAt", link_at}, {"unlinkAt", unlink_at}, {"lock", lock}
  };
  for (size_t i = 0; i < sizeof(f)/sizeof(f[0]); i++) {
    napi_value v; napi_create_function(e, f[i].name, NAPI_AUTO_LENGTH, f[i].fn, NULL, &v);
    napi_set_named_property(e, exports, f[i].name, v);
  }
  return exports;
#else
  napi_throw_error(e, NULL, "unqualified filesystem platform"); return NULL;
#endif
}
NAPI_MODULE(NODE_GYP_MODULE_NAME, init)
