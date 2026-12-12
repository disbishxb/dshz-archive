/*
 * dshz.h — C API for the DSHZ archive library (Rust crate `dshz`).
 *
 * All functions return 0 on success and -1 on error; the error message can
 * be read with dshz_last_error(). Panics never cross the FFI boundary.
 *
 * Build: cargo build --release (produces libdshz.so / libdshz.a / dshz.dll).
 */
#ifndef DSHZ_H
#define DSHZ_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* dshz version, e.g. 0x00010000 for 1.0.0 */
uint32_t dshz_version(void);

/* Copy the last error message into buf (NUL-terminated, at most cap bytes).
 * Returns bytes written including the NUL, 0 if there is no pending error. */
size_t dshz_last_error(char *buf, size_t cap);

/* Options for dshz_create. All-zero = defaults (zstd-12, 4 MiB blocks,
 * single volume, no recovery, no encryption). */
typedef struct dshz_options {
    uint8_t  method;          /* 0 = store, 1 = zstd */
    uint8_t  level;           /* zstd level 1..22 */
    uint8_t  block_exp;       /* block = 1 MiB << exp (0..6); 0xff = default */
    const char *password;     /* UTF-8; null = no encryption */
    uint8_t  encrypt_names;   /* 0/1 */
    uint64_t volume_size;     /* bytes; 0 = single volume */
    uint8_t  recovery_pct;    /* 1..100; 0 = none */
    uint8_t  recovery_vols;   /* 0..255 */
    uint8_t  stream;          /* 0/1 */
    uint8_t  _reserved[2];
} dshz_options;

/* Progress callback: (user, message). May be null. */
typedef void (*dshz_progress_cb)(void *user, const char *message);

/* Listing callback: one call per entry; flags bit0 = directory,
 * bit1 = symlink; sizes in bytes; mtime in Unix seconds. May be null. */
typedef void (*dshz_list_cb)(void *user, const char *path,
                             uint64_t raw_size, uint64_t stored_size,
                             uint32_t flags, uint8_t method, uint64_t mtime);

int32_t dshz_create(const char *archive,
                    const char *const *paths, size_t n_paths,
                    const dshz_options *opts, /* null = defaults */
                    dshz_progress_cb cb, void *user);

int32_t dshz_extract(const char *archive, const char *dest /* null = "." */,
                     const char *password /* null = none */,
                     int32_t restore_meta,
                     dshz_progress_cb cb, void *user);

int32_t dshz_list(const char *archive, const char *password,
                  dshz_list_cb cb, void *user);

int32_t dshz_test(const char *archive, const char *password,
                  dshz_progress_cb cb, void *user);

int32_t dshz_repair(const char *archive,
                    dshz_progress_cb cb, void *user);

#ifdef __cplusplus
}
#endif

#endif /* DSHZ_H */
