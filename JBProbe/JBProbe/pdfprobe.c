//
//  pdfprobe.c - CoreGraphics PDF xref /Index probe, implementation
//
//  Design constraints (same as imgprobe.c):
//
//   * no private API, no private header: CoreGraphics / CoreFoundation are
//     reached through dlopen + dlsym on public framework paths
//   * every stage is journaled and fsync'd BEFORE the call it describes, so a
//     crash leaves an attributable tail on disk (see pp_journal_path())
//   * no arithmetic on any value a CG call returns: this code must not be able
//     to crash on its own, or the probe's result is worthless
//
//  Static finding this probe tests (REPORT.md §12.8):
//
//      count <= 0x1555555555555555          (guard = UINT64_MAX/12)
//      size   = 24*count + 16               (madd x1,x3,#0x18,#0x10, wraps)
//      loop   = count rows, row idx writes at buf + 0x10 + 24*idx
//      /W [0 0 0]  => row byte width 0 => no stream consumed => EOF never fires
//
//      xref_oob.pdf: count = 0xAAAAAAAAAAAAAAB  ->  size = 0x18 = 24 bytes
//                    => row 0 already writes at buf+0x10, i.e. past the end
//
#include "pdfprobe.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ------------------------------------------------------------------ types */
/* Declared locally so no SDK header has to be pulled in. CGRect and
 * CGAffineTransform are plain aggregates; the layouts below are the documented
 * arm64 ones (CGPoint+CGSize = 4 doubles, transform = 6 doubles). */
typedef struct { double x, y, w, h; } pp_rect;
typedef const void *pp_obj;     /* CFTypeRef / CGPDFDocumentRef / ... */
typedef void       *pp_mut;     /* CGContextRef / CGColorSpaceRef     */

/* CoreFoundation */
static pp_obj (*p_CFURLCreateFromFileSystemRepresentation)(pp_obj, const char *, long, unsigned char);
static void   (*p_CFRelease)(pp_obj);

/* CoreGraphics */
static pp_obj (*p_CGPDFDocumentCreateWithURL)(pp_obj);
static pp_obj (*p_CGPDFDocumentCreateWithProvider)(pp_obj);
static long   (*p_CGPDFDocumentGetNumberOfPages)(pp_obj);
static pp_obj (*p_CGPDFDocumentGetPage)(pp_obj, unsigned long);
static pp_rect (*p_CGPDFPageGetBoxRect)(pp_obj, int);
static pp_mut (*p_CGBitmapContextCreate)(void *, size_t, size_t, size_t, size_t, pp_mut, unsigned int);
static void   (*p_CGContextDrawPDFPage)(pp_mut, pp_obj);
static pp_mut (*p_CGColorSpaceCreateDeviceRGB)(void);
static pp_obj (*p_CGDataProviderCreateWithData)(void *, const void *, size_t, void *);

static int g_sym_ready = 0;
static int g_sym_rc = PP_ERR_SYMBOLS;
static char g_sym_err[256];

/* --------------------------------------------------------------- journal */
static char g_journal[1024];
static int  g_journal_ready = 0;

const char *pp_journal_path(void)
{
    if (!g_journal_ready) {
        const char *tmp = getenv("TMPDIR");
        if (tmp == NULL || tmp[0] == '\0') tmp = "/tmp/";
        snprintf(g_journal, sizeof(g_journal), "%s/pdfprobe_journal.txt", tmp);
        g_journal_ready = 1;
    }
    return g_journal;
}

/* append one line and fsync: the line must survive a SIGKILL/SIGSEGV */
static void jstep(const char *fmt, ...)
{
    char line[512];
    va_list ap;
    FILE *f;
    const char *p = pp_journal_path();

    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);

    f = fopen(p, "a");
    if (f == NULL) return;
    fprintf(f, "%ld %s\n", (long)getpid(), line);
    fflush(f);
    {
        int fd = fileno(f);
        if (fd >= 0) fsync(fd);
    }
    fclose(f);
}

/* ------------------------------------------------------- dyld inspection */
static int image_of(const char *needle, char *path_out, size_t path_len,
                    uintptr_t *vmaddr_out, intptr_t *slide_out, unsigned char uuid_out[16])
{
    uint32_t n = _dyld_image_count();
    uint32_t i;

    for (i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        const struct mach_header_64 *mh;
        const uint8_t *lc;
        uint32_t j;
        uintptr_t text_vmaddr = 0;
        unsigned char uuid[16];
        int have_uuid = 0;

        if (nm == NULL || strstr(nm, needle) == NULL) continue;
        mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (mh == NULL) continue;

        memset(uuid, 0, sizeof(uuid));
        lc = (const uint8_t *)(mh + 1);
        for (j = 0; j < mh->ncmds; j++) {
            const struct load_command *cmd = (const struct load_command *)lc;
            if (cmd->cmdsize == 0) break;
            if (cmd->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *seg = (const struct segment_command_64 *)cmd;
                if (strncmp(seg->segname, "__TEXT", 16) == 0) text_vmaddr = (uintptr_t)seg->vmaddr;
            } else if (cmd->cmd == LC_UUID) {
                const struct uuid_command *uc = (const struct uuid_command *)cmd;
                memcpy(uuid, uc->uuid, 16);
                have_uuid = 1;
            }
            lc += cmd->cmdsize;
        }

        if (path_out && path_len) snprintf(path_out, path_len, "%s", nm);
        if (vmaddr_out) *vmaddr_out = text_vmaddr;
        if (slide_out)  *slide_out = _dyld_get_image_vmaddr_slide(i);
        if (uuid_out)   memcpy(uuid_out, uuid, 16);
        return have_uuid ? 1 : 1;
    }
    return 0;
}

static void uuid_str(const unsigned char u[16], char out[40])
{
    snprintf(out, 40,
             "%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
             u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
             u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

/* -------------------------------------------------------------- symbols */
static int load_symbols(void)
{
    void *cg, *cf;

    if (g_sym_ready) return g_sym_rc;
    g_sym_ready = 1;

    cg = dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics",
                RTLD_NOW | RTLD_GLOBAL);
    cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
                RTLD_NOW | RTLD_GLOBAL);
    if (cg == NULL || cf == NULL) {
        snprintf(g_sym_err, sizeof(g_sym_err), "dlopen failed (cg=%s, cf=%s)",
                 cg ? "ok" : "null", cf ? "ok" : "null");
        g_sym_rc = PP_ERR_SYMBOLS;
        return g_sym_rc;
    }

#define SYM(var, handle, name)                                                   \
    do {                                                                         \
        *(void **)(&var) = dlsym(handle, name);                                   \
        if (var == NULL) {                                                        \
            snprintf(g_sym_err, sizeof(g_sym_err), "missing symbol: %s", name);   \
            g_sym_rc = PP_ERR_SYMBOLS;                                            \
            return g_sym_rc;                                                      \
        }                                                                         \
    } while (0)

    SYM(p_CFURLCreateFromFileSystemRepresentation, cf, "CFURLCreateFromFileSystemRepresentation");
    SYM(p_CFRelease, cf, "CFRelease");
    SYM(p_CGPDFDocumentCreateWithURL, cg, "CGPDFDocumentCreateWithURL");
    SYM(p_CGPDFDocumentCreateWithProvider, cg, "CGPDFDocumentCreateWithProvider");
    SYM(p_CGPDFDocumentGetNumberOfPages, cg, "CGPDFDocumentGetNumberOfPages");
    SYM(p_CGPDFDocumentGetPage, cg, "CGPDFDocumentGetPage");
    SYM(p_CGPDFPageGetBoxRect, cg, "CGPDFPageGetBoxRect");
    SYM(p_CGBitmapContextCreate, cg, "CGBitmapContextCreate");
    SYM(p_CGContextDrawPDFPage, cg, "CGContextDrawPDFPage");
    SYM(p_CGColorSpaceCreateDeviceRGB, cg, "CGColorSpaceCreateDeviceRGB");
    SYM(p_CGDataProviderCreateWithData, cg, "CGDataProviderCreateWithData");
#undef SYM

    g_sym_rc = PP_OK;
    return g_sym_rc;
}

/* ----------------------------------------------------------------- utils */
#define APPEND(...)                                                              \
    do {                                                                         \
        if (log && loglen && off + 1 < loglen) {                                 \
            int _n = snprintf(log + off, loglen - off, __VA_ARGS__);             \
            if (_n > 0) off += (size_t)_n;                                       \
            if (off >= loglen) off = loglen - 1;                                 \
            log[off] = '\0';                                                     \
        }                                                                        \
    } while (0)

/* The document-creation stage is the one that matters; S2..S6 exist only so a
 * crash *after* a successful parse is distinguishable from a crash *at* parse. */
static int drive_document(pp_obj doc, char *log, size_t loglen, size_t *offp)
{
    size_t off = *offp;
    long pages;
    pp_obj page;
    pp_rect box;

    if (doc == NULL) {
        APPEND("S1 document  : NULL (CoreGraphics rejected the file)\n");
        *offp = off;
        return PP_ERR_DOC;
    }
    APPEND("S1 document  : ok %p\n", doc);

    jstep("S2 page count: enter");
    pages = p_CGPDFDocumentGetNumberOfPages(doc);
    jstep("S2 page count: returned %ld", pages);
    APPEND("S2 page count: %ld\n", pages);

    if (pages < 1) {
        APPEND("S2 page count: 0 -> parse survived, nothing to draw\n");
        p_CFRelease(doc);
        *offp = off;
        return PP_OK;
    }

    jstep("S3 page 1    : enter");
    page = p_CGPDFDocumentGetPage(doc, 1);
    if (page == NULL) {
        APPEND("S3 page 1    : NULL\n");
        p_CFRelease(doc);
        *offp = off;
        return PP_ERR_PAGE;
    }
    APPEND("S3 page 1    : ok %p\n", page);

    jstep("S4 media box : enter");
    box = p_CGPDFPageGetBoxRect(page, 0 /* kCGPDFMediaBox */);
    APPEND("S4 media box : %.1f %.1f %.1f %.1f\n", box.x, box.y, box.w, box.h);

    {
        unsigned char pix[64 * 64 * 4];
        pp_mut cs = p_CGColorSpaceCreateDeviceRGB();
        pp_mut ctx;

        jstep("S5 bitmap ctx: enter");
        memset(pix, 0xff, sizeof(pix));
        if (cs == NULL) {
            APPEND("S5 bitmap ctx: colour space NULL\n");
            p_CFRelease(doc);
            *offp = off;
            return PP_ERR_CTX;
        }
        ctx = p_CGBitmapContextCreate(pix, 64, 64, 8, 64 * 4, cs, 1 /* premultipliedLast */);
        p_CFRelease(cs);
        if (ctx == NULL) {
            APPEND("S5 bitmap ctx: NULL\n");
            p_CFRelease(doc);
            *offp = off;
            return PP_ERR_CTX;
        }
        APPEND("S5 bitmap ctx: ok %p\n", ctx);

        jstep("S6 draw page : enter");
        p_CGContextDrawPDFPage(ctx, page);
        jstep("S6 draw page : returned");
        APPEND("S6 draw page : returned\n");
        /* the context is deliberately leaked: disposing it is not part of what
         * we measure and would add a second crash source after the first */
    }

    APPEND("done         : parse + draw both survived\n");
    p_CFRelease(doc);
    *offp = off;
    return PP_OK;
}

/* ------------------------------------------------------------------ API */
int pp_copy_file_to_tmp(const char *src_path, char *out, size_t outlen)
{
    const char *dir;
    const char *base;
    char dst[1024];
    FILE *fs, *fd;
    struct stat st, st2;
    size_t total = 0;
    unsigned char buf[65536];

    if (src_path == NULL || out == NULL || outlen == 0) return PP_ERR_ARGS;
    if (stat(src_path, &st) != 0) return PP_ERR_RESOURCE;

    base = strrchr(src_path, '/');
    base = (base != NULL) ? base + 1 : src_path;

    dir = getenv("TMPDIR");
    if (dir == NULL || dir[0] == '\0') dir = "/tmp/";
    snprintf(dst, sizeof(dst), "%s/%s", dir, base);

    fs = fopen(src_path, "rb");
    if (fs == NULL) return PP_ERR_RESOURCE;
    fd = fopen(dst, "wb");
    if (fd == NULL) {
        fclose(fs);
        return PP_ERR_IO;
    }
    for (;;) {
        size_t n = fread(buf, 1, sizeof(buf), fs);
        if (n == 0) break;
        if (fwrite(buf, 1, n, fd) != n) {
            fclose(fs);
            fclose(fd);
            return PP_ERR_COPY;
        }
        total += n;
    }
    fflush(fd);
    fclose(fd);
    fclose(fs);

    if (stat(dst, &st2) != 0) return PP_ERR_COPY;
    /* a truncated copy would look exactly like a parser rejection */
    if ((uint64_t)st2.st_size != (uint64_t)st.st_size || total != (size_t)st.st_size)
        return PP_ERR_COPY;

    if (strlen(dst) + 1 > outlen) return PP_ERR_ARGS;
    strcpy(out, dst);
    return PP_OK;
}

int pp_try_file(const char *path, char *log, size_t loglen)
{
    size_t off = 0;
    int rc;
    pp_obj url = NULL;
    pp_obj doc = NULL;
    struct stat st;

    if (log && loglen) log[0] = '\0';
    if (path == NULL || path[0] == '\0') return PP_ERR_ARGS;
    if (stat(path, &st) != 0) {
        APPEND("path         : %s (stat failed)\n", path);
        return PP_ERR_IO;
    }
    APPEND("path         : %s (%lld bytes)\n", path, (long long)st.st_size);

    rc = load_symbols();
    if (rc != PP_OK) {
        APPEND("symbols      : %s\n", g_sym_err);
        return rc;
    }

    jstep("S0 url       : enter %s", path);
    url = p_CFURLCreateFromFileSystemRepresentation(NULL, path, (long)strlen(path), 0);
    APPEND("S0 url       : %s\n", url ? "ok" : "NULL");
    if (url == NULL) return PP_ERR_ARGS;

    jstep("S1 create    : enter (CGPDFDocumentCreateWithURL)");
    doc = p_CGPDFDocumentCreateWithURL(url);
    jstep("S1 create    : returned %p", doc);
    p_CFRelease(url);

    rc = drive_document(doc, log, loglen, &off);
    return rc;
}

int pp_try_data(const void *bytes, size_t len, char *log, size_t loglen)
{
    size_t off = 0;
    int rc;
    pp_obj provider = NULL;
    pp_obj doc = NULL;

    if (log && loglen) log[0] = '\0';
    if (bytes == NULL || len == 0) return PP_ERR_ARGS;
    APPEND("bytes        : %zu\n", len);

    rc = load_symbols();
    if (rc != PP_OK) {
        APPEND("symbols      : %s\n", g_sym_err);
        return rc;
    }

    jstep("S0 provider  : enter (%zu bytes)", len);
    provider = p_CGDataProviderCreateWithData(NULL, bytes, len, NULL);
    APPEND("S0 provider  : %s\n", provider ? "ok" : "NULL");
    if (provider == NULL) return PP_ERR_ARGS;

    jstep("S1 create    : enter (CGPDFDocumentCreateWithProvider)");
    doc = p_CGPDFDocumentCreateWithProvider(provider);
    jstep("S1 create    : returned %p", doc);
    p_CFRelease(provider);

    rc = drive_document(doc, log, loglen, &off);
    return rc;
}

int pp_env(char *log, size_t loglen)
{
    size_t off = 0;
    char path[512];
    uintptr_t vmaddr = 0;
    intptr_t slide = 0;
    unsigned char uuid[16];
    char us[40];

    if (log == NULL || loglen == 0) return PP_ERR_ARGS;
    log[0] = '\0';

    /* ImageIO: slide anchor + the TIFF window */
    memset(uuid, 0, sizeof(uuid));
    if (image_of("ImageIO.framework/ImageIO", path, sizeof(path), &vmaddr, &slide, uuid)) {
        uuid_str(uuid, us);
        APPEND("ImageIO      : %s\n", path);
        APPEND("  uuid       : %s\n", us);
        APPEND("  __TEXT va  : 0x%lx   slide: 0x%lx\n",
               (unsigned long)vmaddr, (unsigned long)slide);
        if (vmaddr != 0) {
            APPEND("  tile loop  : unslid 0x187d9a3d4 -> imageOffset 0x%lx  %s\n",
                   (unsigned long)(0x187d9a3d4UL - vmaddr),
                   (vmaddr == 0x1878b3000UL) ? "(MATCHES 24A446)" : "(BUILD MISMATCH)");
        }
        if (strcmp(us, "997ff3008bc936c7842468ae6743e952") != 0) {
            APPEND("  WARNING    : uuid is not the 24A446 ImageIO -> offsets in REPORT.md do not apply\n");
        }
    } else {
        APPEND("ImageIO      : NOT LOADED in this process\n");
    }

    /* CoreGraphics: the PDF window */
    memset(uuid, 0, sizeof(uuid));
    vmaddr = 0;
    if (image_of("CoreGraphics.framework/CoreGraphics", path, sizeof(path), &vmaddr, &slide, uuid)) {
        uuid_str(uuid, us);
        APPEND("CoreGraphics : %s\n", path);
        APPEND("  uuid       : %s\n", us);
        APPEND("  __TEXT va  : 0x%lx   slide: 0x%lx\n",
               (unsigned long)vmaddr, (unsigned long)slide);
        if (vmaddr != 0) {
            APPEND("  alloc stmt : unslid 0x183e04f6c  -> imageOffset 0x%lx\n",
                   (unsigned long)(0x183e04f6cUL - vmaddr));
            APPEND("  row loop   : unslid 0x183e04f10  -> imageOffset 0x%lx\n",
                   (unsigned long)(0x183e04f10UL - vmaddr));
            APPEND("  loop tail  : unslid 0x183e05088  -> imageOffset 0x%lx\n",
                   (unsigned long)(0x183e05088UL - vmaddr));
        }
    } else {
        APPEND("CoreGraphics : NOT LOADED in this process\n");
    }

    APPEND("journal      : %s\n", pp_journal_path());
    APPEND("note         : a negative imageOffset above means this build is not\n");
    APPEND("               24A446 - re-derive before reading any .ips\n");
    return PP_OK;
}
