//
//  probe_c.h - JBProbe capability probe (C core)
//
//  Measures on a *real device* which container/sandbox-extension primitives are
//  alive on this build and what they actually grant. Read/stat/readdir by
//  default; the write test only runs when the operator enables it.
//
//  Status: statically written, UNVERIFIED ON DEVICE.
//
#ifndef PROBE_C_H
#define PROBE_C_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* log */
void        pq_log(const char *fmt, ...);
void        pq_log_reset(void);
const char *pq_log_get(void);
size_t      pq_log_len(void);

/* resolve private symbols and report presence into out[] */
int         pq_caps(char *out, size_t outlen);

/* Full container_query + symlink + sandbox-extension primitive.
 *  target     : absolute path to obtain a sandbox extension for
 *  group      : app-group identifier this app is entitled to
 *  cachesPath : .../Library/Caches inside *our own* app-group container
 *  cls/part/flags : container_query values (public PoCs: cls=7, part=3)
 * Returns the sandbox extension handle (>=0) or a negative error code. */
int64_t     pq_escape_via_caches(const char *target, const char *group, const char *cachesPath,
                                 uint64_t cls, uint64_t part, uint64_t flags);

void        pq_escape_release(int64_t handle);

/* Enumerate (cls x part x flags) and report which cells yield a token/handle. */
int         pq_escape_matrix(const char *group, const char *cachesPath, const char *probe_target,
                             const uint64_t *classes, int ncls,
                             const uint64_t *parts, int nparts,
                             const uint64_t *flags, int nflags,
                             char *out, size_t outlen);

/* fsgetpath inode -> path brute force (pathleak). Returns count found. */
int         pq_fsgetpath_scan(const char *fsroot, uint64_t max_inode, char *out, size_t outlen);

/* stat + readdir (+ optional write/remove marker) on a path. */
int         pq_access_test(const char *path, bool do_write, char *out, size_t outlen);

/* uname for the report */
int         pq_identity(char *out, size_t outlen);

#ifdef __cplusplus
}
#endif

#endif /* PROBE_C_H */
