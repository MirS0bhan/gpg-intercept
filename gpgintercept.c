/*
  gpgintercept.c - LD_PRELOAD interposer for transparent OpenPGP decryption

  Fixes applied vs the previous reviewed version:

  1. stat()/lstat() NO LONGER DECRYPT. This was the severe bug: reporting
     accurate plaintext size by decrypting on every stat() meant `ls`,
     tab-completion, `find`, etc. could each trigger a GPGME decrypt and a
     pinentry password prompt just from listing a directory, and it
     silently double-decrypted files that got stat()'d then open()'d.
     stat()/lstat() now simply forward to the real libc call and report
     the on-disk (ciphertext) size. This is an accepted, documented
     limitation: programs that size-check before opening may see the
     wrong (encrypted) size. Decryption only ever happens inside open(),
     where intent to read is unambiguous.

  2. Packet-tag whitelist narrowed to only tags GPGME can actually decrypt
     as a top-level message: Public-Key Encrypted Session Key (1),
     Symmetric-Key Encrypted Session Key (3), Symmetrically Encrypted Data
     (9), Symmetrically Encrypted Integrity Protected Data (18). Removed
     Signature (2), Compressed Data (8), Literal Data (11), User ID (13)
     -- none of these represent an encrypted top-level message, so
     including them only produced wasted full-file-read-and-failed-decrypt
     attempts. Also fixed a dead-code bug: old-format packet tags are only
     4 bits (0-15), so a check for tag==18 in the old-format branch could
     never fire; tag 18 is now only checked in the new-format (6-bit) path
     where it's actually representable.

  3. The plaintext served back to the caller (the memfd's actual backing
     pages) is now what gets mlock()'d, not just the short-lived transfer
     buffer. We mmap the memfd ourselves after writing to it and mlock
     that mapping, keeping it alive for the fd's lifetime, then
     munlock+munmap it in close(). The previous version only mlock'd a
     buffer that was wiped and freed moments later -- the memory that
     actually mattered (what read() serves for as long as the fd is open)
     was never protected from swap.

  4. Everything from the prior fix pass is retained: read-only-only
     substitution (no silent write data loss), per-call gpgme_ctx_t
     (thread-safe), explicit_bzero of transient plaintext buffers, and
     real_close() used consistently everywhere (no self-recursion).

  Known accepted limitations (see design spec discussion):
    - Only affects dynamically-linked processes with LD_PRELOAD set.
      Static binaries, direct syscalls, setuid binaries are unaffected.
    - mmap() is forwarded unmodified; mmap-based readers may see
      ciphertext. Not addressed here -- flagged as out of scope.
    - No write-back / re-encryption path. Read-only by design.
    - stat()/lstat() report ciphertext size (see fix #1 above).

  Build: gcc -shared -fPIC -o gpgintercept.so gpgintercept.c \
           $(pkg-config --cflags --libs gpgme) -ldl -lpthread
  Use:   LD_PRELOAD=./gpgintercept.so cat ca.cert
  Debug: GPGINTERCEPT_DEBUG=1 LD_PRELOAD=./gpgintercept.so cat ca.cert
*/

#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <pthread.h>
#include <locale.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/memfd.h>
#include <gpgme.h>

static const size_t PEEK_BYTES = 512;
static pthread_mutex_t map_lock = PTHREAD_MUTEX_INITIALIZER;

/* Tracks fds we substituted with a memfd, plus the mmap'd+mlock'd region
   backing that memfd so we can release it correctly on close(). */
typedef struct fdinfo {
    int fd;
    void *mapped_addr;   /* NULL if mapping/mlock failed */
    size_t mapped_len;
    struct fdinfo *next;
} fdinfo_t;
static fdinfo_t *fd_map = NULL;

typedef int (*open_fn_t)(const char *, int, ...);
typedef int (*openat_fn_t)(int, const char *, int, ...);
typedef ssize_t (*read_fn_t)(int, void *, size_t);
typedef ssize_t (*pread_fn_t)(int, void *, size_t, off_t);
typedef ssize_t (*pread64_fn_t)(int, void *, size_t, off_t);
typedef int (*close_fn_t)(int);
typedef int (*fstat_fn_t)(int, struct stat *);
typedef int (*stat_fn_t)(const char *, struct stat *);
typedef int (*lstat_fn_t)(const char *, struct stat *);
typedef void *(*mmap_fn_t)(void *, size_t, int, int, int, off_t);

static open_fn_t real_open = NULL;
static open_fn_t real_open64 = NULL;
static openat_fn_t real_openat = NULL;
static openat_fn_t real_openat64 = NULL;
static read_fn_t real_read = NULL;
static pread_fn_t real_pread = NULL;
static pread64_fn_t real_pread64 = NULL;
static close_fn_t real_close = NULL;
static fstat_fn_t real_fstat = NULL;
static stat_fn_t real_stat = NULL;
static lstat_fn_t real_lstat = NULL;
static mmap_fn_t real_mmap = NULL;

static pthread_once_t init_once = PTHREAD_ONCE_INIT;

/* ---- debug logging ---- */

static int debug_enabled(void) {
    static int val = -1;
    if (val != -1) return val;
    const char *e = getenv("GPGINTERCEPT_DEBUG");
    val = (e && (strcmp(e, "1") == 0 || strcasecmp(e, "true") == 0)) ? 1 : 0;
    return val;
}

static void dbg(const char *fmt, ...) {
    if (!debug_enabled()) return;
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "gpgintercept: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
}

/* ---- fd tracking ---- */

static void register_fd(int fd, void *mapped_addr, size_t mapped_len) {
    fdinfo_t *info = malloc(sizeof(fdinfo_t));
    if (!info) return;
    info->fd = fd;
    info->mapped_addr = mapped_addr;
    info->mapped_len = mapped_len;
    pthread_mutex_lock(&map_lock);
    info->next = fd_map;
    fd_map = info;
    pthread_mutex_unlock(&map_lock);
}

/* Removes and returns the entry for fd, or NULL if not tracked.
   Caller owns the returned struct and must free() it. */
static fdinfo_t *unregister_fd(int fd) {
    pthread_mutex_lock(&map_lock);
    fdinfo_t **p = &fd_map;
    while (*p) {
        if ((*p)->fd == fd) {
            fdinfo_t *rem = *p;
            *p = rem->next;
            pthread_mutex_unlock(&map_lock);
            return rem;
        }
        p = &((*p)->next);
    }
    pthread_mutex_unlock(&map_lock);
    return NULL;
}

/* ---- init ---- */

static void init_real_funcs(void) {
    real_open = (open_fn_t)dlsym(RTLD_NEXT, "open");
    real_open64 = (open_fn_t)dlsym(RTLD_NEXT, "open64");
    real_openat = (openat_fn_t)dlsym(RTLD_NEXT, "openat");
    real_openat64 = (openat_fn_t)dlsym(RTLD_NEXT, "openat64");
    real_read = (read_fn_t)dlsym(RTLD_NEXT, "read");
    real_pread = (pread_fn_t)dlsym(RTLD_NEXT, "pread");
    real_pread64 = (pread64_fn_t)dlsym(RTLD_NEXT, "pread64");
    real_close = (close_fn_t)dlsym(RTLD_NEXT, "close");
    real_fstat = (fstat_fn_t)dlsym(RTLD_NEXT, "fstat");
    real_stat = (stat_fn_t)dlsym(RTLD_NEXT, "stat");
    real_lstat = (lstat_fn_t)dlsym(RTLD_NEXT, "lstat");
    real_mmap = (mmap_fn_t)dlsym(RTLD_NEXT, "mmap");
    setlocale(LC_CTYPE, "");

    /* REQUIRED: gpgme_check_version() must be called once, before any
       other gpgme_* function, or GPGME's internal engine tables never
       get initialized and every subsequent call fails with
       "Not operational" -- this was missing and is why decryption
       failed even with a valid key and a working `gpg -d` on the CLI. */
    gpgme_check_version(NULL);
}

/* ---- helpers ---- */

static void secure_zero(void *p, size_t n) {
#if defined(__GLIBC__)
    explicit_bzero(p, n);
#else
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) *vp++ = 0;
#endif
}

static int my_memfd_create(const char *name, unsigned int flags) {
#ifdef SYS_memfd_create
    return syscall(SYS_memfd_create, name, flags);
#else
    errno = ENOSYS;
    return -1;
#endif
}

static ssize_t real_read_all(int fd, void *buf, size_t len, off_t offset) {
    size_t total = 0;
    char *p = buf;
    while (total < len) {
        ssize_t r = real_pread(fd, p + total, len - total, offset + total);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) break;
        total += r;
    }
    return (ssize_t)total;
}

/* ---- OpenPGP detection ----
   Conservative: ASCII armor, or a packet header whose tag is one of the
   types that can actually appear as a decryptable top-level message.
   (See fix #2 in the header comment for why this whitelist is narrow.) */

static int looks_like_pgp(const unsigned char *buf, size_t n) {
    if (n >= 16 && memmem(buf, n, "-----BEGIN PGP", 14) != NULL) return 1;
    if (n < 1) return 0;

    unsigned char b0 = buf[0];
    if (!(b0 & 0x80)) return 0; /* RFC 4880: packet tag byte always has bit 7 set */

    if ((b0 & 0x40) == 0) {
        /* old format: bits 5-2 are the 4-bit tag (max value 15) */
        unsigned int tag = (b0 >> 2) & 0x0F;
        switch (tag) {
            case 1:  /* Public-Key Encrypted Session Key Packet */
            case 3:  /* Symmetric-Key Encrypted Session Key Packet */
            case 9:  /* Symmetrically Encrypted Data Packet */
                return 1;
            default:
                return 0;
                /* NOTE: tag 18 (Sym. Encrypted Integrity Protected Data)
                   cannot be represented in the 4-bit old-format tag field
                   (max 15) and is intentionally only checked below, in
                   the new-format branch, where it fits in 6 bits. */
        }
    } else {
        /* new format: bits 5-0 are the 6-bit tag */
        unsigned int tag = b0 & 0x3F;
        switch (tag) {
            case 1:
            case 3:
            case 9:
            case 18: /* Symmetrically Encrypted Integrity Protected Data */
                return 1;
            default:
                return 0;
        }
    }
}

/* ---- decryption ---- */

static int gpgme_decrypt_buffer_local(unsigned char *cbuf, size_t clen,
                                       unsigned char **out_buf, size_t *out_len) {
    gpgme_ctx_t ctx = NULL;
    gpgme_data_t in = NULL, out = NULL;
    gpgme_error_t err;

    err = gpgme_new(&ctx);
    if (err) { dbg("gpgme_new failed: %s", gpgme_strerror(err)); return -1; }

    gpgme_set_locale(ctx, LC_CTYPE, setlocale(LC_CTYPE, NULL));
    gpgme_set_armor(ctx, 0);

    err = gpgme_data_new_from_mem(&in, (const char *)cbuf, clen, 1);
    if (err) {
        dbg("gpgme_data_new_from_mem failed: %s", gpgme_strerror(err));
        gpgme_release(ctx);
        return -1;
    }
    err = gpgme_data_new(&out);
    if (err) {
        dbg("gpgme_data_new failed: %s", gpgme_strerror(err));
        gpgme_data_release(in);
        gpgme_release(ctx);
        return -1;
    }

    err = gpgme_op_decrypt(ctx, in, out);
    if (err) {
        dbg("gpgme_op_decrypt failed: %s", gpgme_strerror(err));
        gpgme_data_release(in);
        gpgme_data_release(out);
        gpgme_release(ctx);
        return -1;
    }

    size_t len = 0;
    char *mem = gpgme_data_release_and_get_mem(out, &len);
    gpgme_data_release(in);
    if (!mem) {
        dbg("gpgme_data_release_and_get_mem failed");
        gpgme_release(ctx);
        return -1;
    }

    *out_buf = malloc(len);
    if (!*out_buf) {
        dbg("malloc failed for plaintext copy");
        secure_zero(mem, len);
        gpgme_free(mem);
        gpgme_release(ctx);
        return -1;
    }
    memcpy(*out_buf, mem, len);
    *out_len = len;
    secure_zero(mem, len);
    gpgme_free(mem);
    gpgme_release(ctx);
    return 0;
}

/* Decrypts real_fd's full contents into a new memfd.
   On success: returns the memfd (already mlock'd via a self-mmap kept
   alive in *out_mapped_addr / *out_mapped_len -- caller must keep that
   mapping around for the fd's lifetime and munlock+munmap it on close).
   On failure: returns -1.
*/
static int decrypt_fd_to_memfd(int real_fd, size_t *out_len,
                                void **out_mapped_addr, size_t *out_mapped_len) {
    *out_mapped_addr = NULL;
    *out_mapped_len = 0;

    struct stat st;
    if (real_fstat(real_fd, &st) != 0) return -1;
    if (!S_ISREG(st.st_mode)) { errno = EINVAL; return -1; }
    off_t csize = st.st_size;
    if (csize <= 0) { errno = EINVAL; return -1; }

    unsigned char *cbuf = malloc((size_t)csize);
    if (!cbuf) return -1;
    ssize_t got = real_read_all(real_fd, cbuf, (size_t)csize, 0);
    if (got < 0 || (off_t)got != csize) {
        dbg("failed to read ciphertext fully");
        free(cbuf);
        return -1;
    }

    unsigned char *pbuf = NULL;
    size_t plen = 0;
    if (gpgme_decrypt_buffer_local(cbuf, (size_t)csize, &pbuf, &plen) != 0) {
        secure_zero(cbuf, (size_t)csize);
        free(cbuf);
        return -1;
    }
    secure_zero(cbuf, (size_t)csize);
    free(cbuf);

    int mfd = my_memfd_create("gpgintercept", MFD_CLOEXEC);
    if (mfd < 0) {
        dbg("memfd_create failed: %s", strerror(errno));
        secure_zero(pbuf, plen);
        free(pbuf);
        return -1;
    }

    if (plen > 0) {
        size_t left = plen;
        unsigned char *wp = pbuf;
        while (left > 0) {
            ssize_t w = write(mfd, wp, left);
            if (w < 0) {
                if (errno == EINTR) continue;
                dbg("write to memfd failed: %s", strerror(errno));
                secure_zero(pbuf, plen);
                free(pbuf);
                real_close(mfd);
                return -1;
            }
            left -= (size_t)w;
            wp += w;
        }
    }
    lseek(mfd, 0, SEEK_SET);
    secure_zero(pbuf, plen);
    free(pbuf);

    /* Protect the ACTUAL served memory (the memfd's backing pages), not
       just the transient buffer we already wiped. Map it into our own
       address space and mlock that mapping; the physical pages stay
       pinned (won't be swapped) for as long as this mapping is alive,
       which we keep until close(). */
    void *mapped = NULL;
    if (plen > 0) {
        mapped = real_mmap(NULL, plen, PROT_READ, MAP_SHARED, mfd, 0);
        if (mapped == MAP_FAILED) {
            dbg("mmap of memfd failed: %s", strerror(errno));
            mapped = NULL;
        } else if (mlock(mapped, plen) != 0) {
            dbg("mlock failed (continuing without it): %s", strerror(errno));
            /* Not fatal -- likely RLIMIT_MEMLOCK. Keep the mapping anyway;
               it doesn't hurt, it just isn't swap-protected. */
        }
    }

    *out_len = plen;
    *out_mapped_addr = mapped;
    *out_mapped_len = plen;
    return mfd;
}

/* ---- open substitution ---- */

static int try_open_and_decrypt_with_flags(int real_fd, int flags) {
    if (real_fd < 0) return real_fd;

    int acc = flags & O_ACCMODE;
    if (acc != O_RDONLY) {
        dbg("opened not read-only (acc=%d) - skipping decryption substitution", acc);
        return real_fd;
    }

    unsigned char peek[PEEK_BYTES];
    ssize_t got = real_pread(real_fd, peek, PEEK_BYTES, 0);
    if (got < 0) {
        dbg("peek failed: %s", strerror(errno));
        return real_fd;
    }
    if (!looks_like_pgp(peek, (size_t)got)) {
        return real_fd;
    }

    size_t plen = 0;
    void *mapped_addr = NULL;
    size_t mapped_len = 0;
    int mfd = decrypt_fd_to_memfd(real_fd, &plen, &mapped_addr, &mapped_len);
    if (mfd < 0) {
        dbg("decrypt_fd_to_memfd failed; leaving original fd untouched");
        return real_fd;
    }

    register_fd(mfd, mapped_addr, mapped_len);
    real_close(real_fd);
    dbg("substituted fd %d -> memfd %d (plaintext %zu bytes, mlocked=%s)",
        real_fd, mfd, plen, mapped_addr ? "yes" : "no");
    return mfd;
}

/* ---- interposed open family ---- */

int open(const char *pathname, int flags, ...) {
    pthread_once(&init_once, init_real_funcs);
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
    }
    if (!real_open) { errno = EIO; return -1; }
    int fd = (flags & O_CREAT) ? real_open(pathname, flags, mode) : real_open(pathname, flags);
    if (fd < 0) return fd;
    return try_open_and_decrypt_with_flags(fd, flags);
}

int open64(const char *pathname, int flags, ...) {
    pthread_once(&init_once, init_real_funcs);
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
    }
    if (real_open64) {
        int fd = (flags & O_CREAT) ? real_open64(pathname, flags, mode) : real_open64(pathname, flags);
        if (fd < 0) return fd;
        return try_open_and_decrypt_with_flags(fd, flags);
    }
    return open(pathname, flags, mode);
}

int openat(int dirfd, const char *pathname, int flags, ...) {
    pthread_once(&init_once, init_real_funcs);
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
    }
    if (!real_openat) { errno = EIO; return -1; }
    int fd = (flags & O_CREAT) ? real_openat(dirfd, pathname, flags, mode) : real_openat(dirfd, pathname, flags);
    if (fd < 0) return fd;
    return try_open_and_decrypt_with_flags(fd, flags);
}

int openat64(int dirfd, const char *pathname, int flags, ...) {
    pthread_once(&init_once, init_real_funcs);
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
    }
    if (real_openat64) {
        int fd = (flags & O_CREAT) ? real_openat64(dirfd, pathname, flags, mode) : real_openat64(dirfd, pathname, flags);
        if (fd < 0) return fd;
        return try_open_and_decrypt_with_flags(fd, flags);
    }
    return openat(dirfd, pathname, flags, mode);
}

/* ---- read family: plain passthrough, substitution already happened at open() ---- */

ssize_t read(int fd, void *buf, size_t count) {
    pthread_once(&init_once, init_real_funcs);
    if (!real_read) { errno = EIO; return -1; }
    return real_read(fd, buf, count);
}

ssize_t pread(int fd, void *buf, size_t count, off_t offset) {
    pthread_once(&init_once, init_real_funcs);
    if (!real_pread) { errno = EIO; return -1; }
    return real_pread(fd, buf, count, offset);
}

ssize_t pread64(int fd, void *buf, size_t count, off_t offset) {
    pthread_once(&init_once, init_real_funcs);
    if (real_pread64) return real_pread64(fd, buf, count, offset);
    return pread(fd, buf, count, offset);
}

/* ---- close: release the mlock'd mapping (if any) before closing the memfd ---- */

int close(int fd) {
    pthread_once(&init_once, init_real_funcs);
    if (!real_close) { errno = EIO; return -1; }

    fdinfo_t *info = unregister_fd(fd);
    if (info) {
        if (info->mapped_addr) {
            munlock(info->mapped_addr, info->mapped_len);
            munmap(info->mapped_addr, info->mapped_len);
        }
        /* Belt-and-braces: drop the memfd's own content too. */
        if (ftruncate(fd, 0) != 0) {
            dbg("ftruncate on memfd %d failed: %s", fd, strerror(errno));
        }
        free(info);
    }
    return real_close(fd);
}

/* ---- stat family: NO decryption. See fix #1 in header comment. ----
   These simply forward to the real libc calls. Callers that stat a
   still-encrypted path see the on-disk (ciphertext) size, not the
   plaintext size. fstat() on an already-substituted fd naturally
   reports the correct plaintext size for free, since it's a real memfd
   at that point -- no special-casing needed there. */

int stat(const char *path, struct stat *buf) {
    pthread_once(&init_once, init_real_funcs);
    if (!real_stat) { errno = EIO; return -1; }
    return real_stat(path, buf);
}

int lstat(const char *path, struct stat *buf) {
    pthread_once(&init_once, init_real_funcs);
    if (!real_lstat) { errno = EIO; return -1; }
    return real_lstat(path, buf);
}

int fstat(int fd, struct stat *buf) {
    pthread_once(&init_once, init_real_funcs);
    if (!real_fstat) { errno = EIO; return -1; }
    return real_fstat(fd, buf);
}

/* ---- mmap: forwarded unmodified (documented limitation, see header) ---- */

void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset) {
    pthread_once(&init_once, init_real_funcs);
    if (!real_mmap) { errno = EIO; return MAP_FAILED; }
    return real_mmap(addr, length, prot, flags, fd, offset);
}
