// Descriptor-bound filesystem and terminal operations for the offline launcher.
#include <node_api.h>
#include <sys/stat.h>
#include <sys/acl.h>
#include <sys/file.h>
#include <sys/clonefile.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <termios.h>
#include <fcntl.h>
#include <dirent.h>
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
static napi_value assert_secret_pipe(napi_env e, napi_callback_info info) {
  size_t n = 1; napi_value a[1]; napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 1) { errno = EINVAL; return fail(e); }
  int fd = integer(e, a[0]); if (fd < 0) return NULL;
  struct stat s;
  if (fstat(fd, &s)) return fail(e);
  if (S_ISFIFO(s.st_mode) && s.st_dev == 0 && s.st_nlink == 0) return ok(e);
  // Node's child_process "pipe" uses an unnamed local socketpair on Darwin.
  struct sockaddr_un local = {0}, peer = {0};
  socklen_t llen = sizeof(local), plen = sizeof(peer);
  if (S_ISSOCK(s.st_mode) && !getsockname(fd, (struct sockaddr *)&local, &llen)
    && !getpeername(fd, (struct sockaddr *)&peer, &plen)
    && local.sun_family == AF_UNIX && peer.sun_family == AF_UNIX
    && !local.sun_path[0] && !peer.sun_path[0]) return ok(e);
  errno = EINVAL; return fail(e);
}
static napi_value exchange_terminal_echo(napi_env e, napi_callback_info info) {
  size_t n = 2; napi_value a[2]; napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 2) { errno = EINVAL; return fail(e); }
  int fd = integer(e, a[0]), flags = integer(e, a[1]);
  if (fd < 0 || flags < 0) return NULL;
  const tcflag_t mask = ECHO | ECHONL;
  if (((tcflag_t)flags & ~mask) != 0) { errno = EINVAL; return fail(e); }
  struct termios settings;
  if (tcgetattr(fd, &settings)) return fail(e);
  int previous = (int)(settings.c_lflag & mask);
  settings.c_lflag = (settings.c_lflag & ~mask) | (tcflag_t)flags;
  if (tcsetattr(fd, TCSAFLUSH, &settings)) return fail(e);
  return number(e, previous);
}
// The OS-selected private scratch root is independent of TMPDIR. Resolve the
// system /var alias once; openDirectory checks each physical component, and
// the JS caller validates the held directory owner, mode and ACL.
static napi_value user_temporary_directory(napi_env e, napi_callback_info info) {
  (void)info;
  char path[MAX_PATH], physical[MAX_PATH];
  size_t size = confstr(_CS_DARWIN_USER_TEMP_DIR, path, sizeof(path));
  if (!size || size > sizeof(path) || !realpath(path, physical)) return fail(e);
  napi_value result;
  napi_create_string_utf8(e, physical, NAPI_AUTO_LENGTH, &result);
  return result;
}
static napi_value open_directory(napi_env e, napi_callback_info info) {
  size_t n = 1; napi_value a[1]; char p[MAX_PATH];
  napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 1 || string(e, a[0], p, 0)) return NULL;
  if (p[0] != '/') { errno = EINVAL; return fail(e); }
  char *save, *part = strtok_r(p + 1, "/", &save);
  // Ancestors need search permission only (O_SEARCH); the final directory keeps
  // its read open. No component may be a symbolic link or a dot segment.
  int fd = open("/", (part ? O_SEARCH : O_RDONLY | O_DIRECTORY) | O_CLOEXEC);
  if (fd < 0) return fail(e);
  while (part) {
    char *following = strtok_r(NULL, "/", &save);
    if (!strcmp(part, ".") || !strcmp(part, "..")) { close(fd); errno = EINVAL; return fail(e); }
    int next = openat(fd, part, (following ? O_SEARCH : O_RDONLY | O_DIRECTORY) | O_NOFOLLOW | O_CLOEXEC);
    int err = errno; close(fd); errno = err;
    if (next < 0) return fail(e);
    fd = next; part = following;
  }
  struct statfs volume;
  if (fstatfs(fd, &volume) || strcmp(volume.f_fstypename, "apfs") || !(volume.f_flags & MNT_LOCAL)) {
    close(fd); errno = ENOTSUP; return fail(e);
  }
  return number(e, fd);
}
static napi_value available_disk_bytes(napi_env e, napi_callback_info info) {
  size_t n = 1; napi_value a[1], result;
  napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 1) { errno = EINVAL; return fail(e); }
  int fd = integer(e, a[0]); if (fd < 0) return NULL;
  struct statfs volume;
  if (fstatfs(fd, &volume)) return fail(e);
  if (!volume.f_bsize || volume.f_bavail > UINT64_MAX / volume.f_bsize) {
    errno = EOVERFLOW; return fail(e);
  }
  if (napi_create_bigint_uint64(e, volume.f_bavail * (uint64_t)volume.f_bsize, &result) != napi_ok) {
    errno = EINVAL; return fail(e);
  }
  return result;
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
  else if (mode == 1) flags |= O_RDONLY | O_NONBLOCK;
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
static napi_value clone_unlinked_at(napi_env e, napi_callback_info info) {
  size_t n = 3; napi_value a[3]; char name[MAX_PATH];
  napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 3) { errno = EINVAL; return fail(e); }
  int src = integer(e, a[0]), dir = integer(e, a[1]);
  if (src < 0 || dir < 0 || string(e, a[2], name, 1)) return NULL;
  struct stat st;
  if (fstat(src, &st)) return fail(e);
  if (!S_ISREG(st.st_mode) || st.st_nlink != 0 || (st.st_mode & 0777) != 0600) {
    errno = EINVAL; return fail(e);
  }
  if (fclonefileat(src, dir, name, CLONE_NOOWNERCOPY)) return fail(e);
  return ok(e);
}
static napi_value rename_exclusive_at(napi_env e, napi_callback_info info) {
  size_t n = 4; napi_value a[4]; char from[MAX_PATH], to[MAX_PATH];
  napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 4) { errno = EINVAL; return fail(e); }
  int oldfd = integer(e, a[0]), newfd = integer(e, a[2]);
  if (oldfd < 0 || newfd < 0 || string(e, a[1], from, 1) || string(e, a[3], to, 1)) return NULL;
  if (renameatx_np(oldfd, from, newfd, to, RENAME_EXCL)) return fail(e);
  return ok(e);
}
// Reopen "." for an independent directory cursor. Reject over-budget listings.
static napi_value list_at(napi_env e, napi_callback_info info) {
  size_t n = 3; napi_value a[3], result, name;
  napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 2 && n != 3) { errno = EINVAL; return fail(e); }
  int fd = integer(e, a[0]), limit = integer(e, a[1]);
  int published_file = n == 3 && integer(e, a[2]) == 1 && limit == 1;
  if (n == 3 && !published_file) { errno = EINVAL; return fail(e); }
  if (fd < 0 || limit < 0) return NULL;
  if (limit > 640) { errno = EINVAL; return fail(e); }
  int copy = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (copy < 0) return fail(e);
  DIR *dir = fdopendir(copy);
  if (!dir) { int saved = errno; close(copy); errno = saved; return fail(e); }
  int count = 0, error = 0;
  if (napi_create_array(e, &result) != napi_ok) error = ENOMEM;
  while (!error) {
    errno = 0;
    struct dirent *entry = readdir(dir);
    if (!entry) { error = errno; break; }
    if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
    if (count == limit) { error = E2BIG; break; }
    struct stat st;
    if (fstatat(dirfd(dir), entry->d_name, &st, AT_SYMLINK_NOFOLLOW)) { error = errno; break; }
    if (!S_ISDIR(st.st_mode) && !(S_ISREG(st.st_mode) && (st.st_nlink == 1 ||
        (published_file && st.st_nlink == 2 && !strcmp(entry->d_name, "output"))))) { error = EINVAL; break; }
    if (napi_create_string_utf8(e, entry->d_name, NAPI_AUTO_LENGTH, &name) != napi_ok ||
      napi_set_element(e, result, (uint32_t)count++, name) != napi_ok) error = ENOMEM;
  }
  if (closedir(dir) && !error) error = errno;
  if (error) { errno = error; return fail(e); }
  return result;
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
static napi_value assert_private(napi_env e, napi_callback_info info) {
  size_t n = 2; napi_value a[2]; napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 2) { errno = EINVAL; return fail(e); }
  int fd = integer(e, a[0]), mode = integer(e, a[1]);
  if (fd < 0 || mode < 0) return NULL;
  // Query absence only after a successful fd-based security-stat operation;
  // acl_get_fd_np alone conflates an absent ACL with retrieval errors.
  struct stat s; int present = 0; acl_t acl = NULL;
  filesec_t security = filesec_init();
  if (!security) return fail(e);
  int error = fstatx_np(fd, &s, security);
  if (!error) error = filesec_query_property(security, FILESEC_ACL, &present);
  if (!error && present) error = filesec_get_property(security, FILESEC_ACL, &acl);
  int saved = errno;
  filesec_free(security);
  if (error) { errno = saved; return fail(e); }
  if ((mode != 0600 && mode != 0700) || s.st_uid != getuid()
    || (s.st_mode & 07777) != mode
    || (mode == 0600 ? !S_ISREG(s.st_mode) : !S_ISDIR(s.st_mode))) {
    if (acl) acl_free(acl);
    errno = EACCES; return fail(e);
  }
  // macOS inherited ACL grants can bypass 0700/0600. Reject every extended
  // entry instead of attempting to interpret or silently remove user policy.
  if (!present) return ok(e);
  if (!acl) { errno = EACCES; return fail(e); }
  acl_entry_t entry;
  int result = acl_get_entry(acl, ACL_FIRST_ENTRY, &entry); saved = errno;
  if (acl_free(acl)) return fail(e);
  // Darwin returns -1/EINVAL for an empty, successfully retrieved ACL.
  if (result != -1 || saved != EINVAL) { errno = EACCES; return fail(e); }
  return ok(e);
}
// Explicit full flush of one descriptor (a file or a directory): F_FULLFSYNC also asks the drive to flush its
// cache, which fsync does not on macOS. It fails closed and never falls back to fsync.
static napi_value full_sync(napi_env e, napi_callback_info info) {
  size_t n = 1; napi_value a[1]; napi_get_cb_info(e, info, &n, a, NULL, NULL);
  if (n != 1) { errno = EINVAL; return fail(e); }
  int fd = integer(e, a[0]);
  if (fd < 0) return NULL;
  if (fcntl(fd, F_FULLFSYNC) == -1) return fail(e);
  return ok(e);
}
// Policy lives in JavaScript: this reports the observed build and enforces nothing
// about it. Only the platform itself is checked here.
static napi_value init(napi_env e, napi_value exports) {
#ifdef __APPLE__
  char build[32]; size_t build_length = sizeof(build);
  if (sysctlbyname("kern.osversion", build, &build_length, NULL, 0) || build_length < 2 || build_length >= sizeof(build)) {
    napi_throw_error(e, NULL, "unobservable macOS build"); return NULL;
  }
  struct { const char *name; napi_callback fn; } f[] = {
    {"userTemporaryDirectory", user_temporary_directory}, {"openDirectory", open_directory}, {"openAt", open_at}, {"mkdirAt", mkdir_at},
    {"availableDiskBytes", available_disk_bytes}, {"cloneUnlinkedAt", clone_unlinked_at}, {"renameExclusiveAt", rename_exclusive_at}, {"listAt", list_at}, {"linkAt", link_at}, {"unlinkAt", unlink_at}, {"lock", lock}, {"assertPrivate", assert_private},
    {"fullSync", full_sync}, {"assertSecretPipe", assert_secret_pipe}, {"exchangeTerminalEcho", exchange_terminal_echo}
  };
  for (size_t i = 0; i < sizeof(f)/sizeof(f[0]); i++) {
    napi_value v; napi_create_function(e, f[i].name, NAPI_AUTO_LENGTH, f[i].fn, NULL, &v);
    napi_set_named_property(e, exports, f[i].name, v);
  }
  napi_value observed;
  napi_create_string_utf8(e, build, NAPI_AUTO_LENGTH, &observed);
  napi_set_named_property(e, exports, "osBuild", observed);
  return exports;
#else
  napi_throw_error(e, NULL, "unqualified filesystem platform"); return NULL;
#endif
}
NAPI_MODULE(NODE_GYP_MODULE_NAME, init)
