//
//  imgprobe.h - ImageIO TIFF mode-4 (tiled + chunky) decode trigger
//
//  Purpose: turn the *static* finding in the ImageIO 27.0.1 (24A446) build into
//  an on-device observation. Nothing here exploits anything: it only asks
//  ImageIO to decode a file whose geometry makes the vulnerable 32-bit sizing
//  wrap, and records every stage before the risky call so a crash can be
//  attributed afterwards.
//
//  Public SDK only: ImageIO / CoreGraphics / CoreFoundation are reached through
//  dlopen + dlsym (public framework path, public symbols), so the target needs
//  no framework link edit and no private headers.
//
//  Status: statically written, UNVERIFIED ON DEVICE.
//
#ifndef IMGPROBE_H
#define IMGPROBE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* return codes (all < 0 are failures) */
#define IP_OK            0
#define IP_ERR_ARGS     (-1)   /* bad arguments / empty path                */
#define IP_ERR_SYMBOLS  (-2)   /* ImageIO/CF symbol missing on this build   */
#define IP_ERR_RESOURCE (-3)   /* bundled file not found in the app bundle  */
#define IP_ERR_COPY     (-4)   /* bundle -> tmp copy failed / size mismatch */
#define IP_ERR_SOURCE   (-5)   /* CGImageSourceCreate* returned NULL        */
#define IP_ERR_DECODE   (-6)   /* source opened but image index 0 is NULL   */
#define IP_ERR_IO       (-7)   /* stat/open/read failure                    */

/* Route 1: open `path` by URL and decode.
 *
 *   stage A: CGImageSourceCreateWithURL + CGImageSourceCreateImageAtIndex(0)
 *            + CGImageGetDataProvider/CGDataProviderCopyData to force the
 *            actual pixel decode (CreateImageAtIndex alone can stay lazy).
 *   stage B: the same source with
 *            kCGImageSourceCreateThumbnailFromImageAlways = true and
 *            kCGImageSourceThumbnailMaxPixelSize = 1024
 *            -> CGImageSourceCreateThumbnailAtIndex(0). Independent decode
 *            entry, different downsample path, same tile reader.
 *
 * Every stage is written to *log and fsync'd into the step journal BEFORE the
 * decode call, so the last journal line names the stage that crashed.
 * Returns IP_OK if at least one stage produced a CGImage, else a negative code.
 * Never dereferences or divides by an ImageIO result. */
int  ip_try_file(const char *path, char *log, size_t loglen);

/* Route 2: same two stages, but the bytes come from memory via
 * CGImageSourceCreateWithData. Used to separate "file/URL handling" from
 * "decoder" when route 1 does nothing. */
int  ip_try_data(const void *bytes, size_t len, char *log, size_t loglen);

/* Copy a bundled resource (`name`, e.g. "iio_oob.tif" or "iio_oob") into the
 * app's tmp dir and write the resulting absolute path into out[].
 * ImageIO needs a real file path; the bundle itself is read-only and, on a
 * signed install, not directly openable by path from user code in all cases. */
int  ip_copy_resource_to_tmp(const char *name, char *out, size_t outlen);

/* Environment report: ImageIO image path/uuid/slide, the runtime address of
 * decodeTileChunky for THIS process, and the expected fault window. This is
 * what makes a collected .ips attributable to the static offsets. */
int  ip_env(char *log, size_t loglen);

/* Absolute path of the append-only step journal (in tmp). Survives a crash;
 * read it after relaunch to see which stage the previous run died in. */
const char *ip_step_log_path(void);

#ifdef __cplusplus
}
#endif

#endif /* IMGPROBE_H */
