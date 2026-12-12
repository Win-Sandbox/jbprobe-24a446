//
//  pdfprobe.h - CoreGraphics PDF xref /Index probe (24A446, A15)
//
//  Turns the static finding in REPORT.md §12.8 ("CoreGraphics PDF xref stream
//  /Index, 0x183e04f46 -- 24*count wraps the allocation, row loop bounded by
//  count, /W [0 0 0] means the row stream is empty so EOF never fires") into an
//  on-device observation.
//
//  Nothing here exploits anything: it asks CoreGraphics to parse a 256-byte PDF
//  whose /Index count wraps a 64-bit multiplication, and it journals every stage
//  before the risky call so a crash can be attributed afterwards.
//
//  Public SDK only. CoreGraphics / CoreFoundation are reached through
//  dlopen + dlsym (public framework path, public symbols), same policy as
//  imgprobe.c, so no framework has to be linked and no private header is used.
//
//  Status: written against the 24A446 static analysis, UNVERIFIED ON DEVICE.
//
#ifndef PDFPROBE_H
#define PDFPROBE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* return codes (all < 0 are failures) */
#define PP_OK             0
#define PP_ERR_ARGS     (-1)   /* bad arguments / empty path                 */
#define PP_ERR_SYMBOLS  (-2)   /* CoreGraphics/CF symbol missing on build    */
#define PP_ERR_RESOURCE (-3)   /* bundled file not found in the app bundle   */
#define PP_ERR_COPY     (-4)   /* bundle -> tmp copy failed / size mismatch  */
#define PP_ERR_DOC      (-5)   /* CGPDFDocumentCreate* returned NULL         */
#define PP_ERR_PAGE     (-6)   /* page 1 unavailable                         */
#define PP_ERR_CTX      (-7)   /* bitmap context / colour space NULL         */
#define PP_ERR_IO       (-8)   /* stat/open/read failure                     */

/* Route 1: CGPDFDocumentCreateWithURL on `path`, then force the document to be
 * materialised (page count -> page 1 -> box -> draw into a 64x64 bitmap).
 *
 * The vulnerable sizing happens inside document creation (xref stream parse),
 * so stage S1 is the interesting one; S2..S5 only exist to separate
 * "document was accepted but drawing crashed" from "document creation crashed".
 *
 * Every stage is fsync'd into the step journal BEFORE the call, so the last
 * journal line names the stage that died. Never dereferences a CG result twice
 * and never divides by anything it returns. */
int  pp_try_file(const char *path, char *log, size_t loglen);

/* Route 2: identical stages, but the bytes arrive through
 * CGDataProviderCreateWithData + CGPDFDocumentCreateWithProvider, which skips
 * URL/stat handling and any file-system-side sniffing. */
int  pp_try_data(const void *bytes, size_t len, char *log, size_t loglen);

/* Copy a bundled resource into tmp. `src_path` is the absolute path Swift got
 * from -[NSBundle pathForResource:ofType:] (the C side has no NSBundle). The
 * destination is TMPDIR/<basename>.
 *
 * The copy is size-verified: a truncated copy would be indistinguishable from a
 * parser rejection at the observation stage, so it must be an error instead. */
int  pp_copy_file_to_tmp(const char *src_path, char *out, size_t outlen);

/* Build-identity report: CoreGraphics / ImageIO uuid, slide, __TEXT vmaddr, and
 * the window offset computed from the vmaddr for THIS process. This is what
 * makes a collected .ips attributable to the static offsets; if the printed
 * ImageIO offset is not 0x4e73d4, the build is not 24A446 and every address in
 * the report has to be re-derived. */
int  pp_env(char *log, size_t loglen);

/* Append-only step journal (in tmp). Survives a crash. */
const char *pp_journal_path(void);

#ifdef __cplusplus
}
#endif

#endif /* PDFPROBE_H */
