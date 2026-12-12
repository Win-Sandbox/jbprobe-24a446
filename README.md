# JBProbe - build repo

Builds an **unsigned** `JBProbe.ipa` with GitHub Actions so it can be sideloaded
from a Windows or Linux host (Sideloadly / AltStore re-sign it with a free Apple
ID at install time).

## What the app is

A probe for two userland memory-corruption findings in iOS 27.0.1 (24A446) on
iPhone 14,2 / A15:

| route | artefact | what it triggers |
|---|---|---|
| ImageIO TIFF (mode 4 = tiled + chunky) | 9 `.tif` samples | 32-bit product `cols * tileRowSize * tileLength` wraps the tile-buffer allocation; the guard compares against an unsigned `end - cur` that underflows once the cursor passes the end |
| CoreGraphics PDF xref `/Index` | `xref_oob.pdf` (256 B) | the `/Index` count is divided by 12 for the guard but multiplied by 24 for the allocation; `count = 0xAAAAAAAAAAAAAAB` allocates 24 B while the row loop is still bounded by `count` |

Both are **decoder robustness probes**, not exploits: the app asks ImageIO /
CoreGraphics to decode a file whose geometry wraps a size computation, and
journals every stage to disk before the risky call so a crash can be attributed
afterwards. Nothing is written outside the app's own sandbox.

## Getting the IPA

1. Actions -> **build-ipa** -> *Run workflow* (or just push)
2. download the `JBProbe-ipa` artifact
3. unzip -> `JBProbe.ipa`
4. Sideloadly: drag the ipa in, free Apple ID, `Sideload`
5. device: Settings -> Privacy & Security -> **Developer Mode** -> on -> reboot
6. device: Settings -> General -> VPN & Device Management -> trust the developer app

A free signature lasts 7 days. **Uninstalling deletes the app container**, which
holds the crash journals - export the in-app log before reinstalling.

## What to run first

1. `ImageIO environment report` and `CoreGraphics environment report`
   (they print each framework's uuid and `__TEXT` vmaddr; if the ImageIO
   tile-loop offset is not `0x4e73d4`, the build is not 24A446 and no crash
   report can be scored against the offsets)
2. `PDF 1: Copy` -> `PDF 2: Parse by URL`
3. pull crash reports and classify them against the expected instruction windows

The TIFF samples and the system preview paths (QuickLook / Files) are a second
round: they decode in other processes, where the heap layout is not observable
from the app.

## Samples

| sample | bytes | malloc(S) | first OOB | contiguous OOB |
|---|---|---|---|---|
| `tiny2304.tif` | 2,254,592 | 30,464 | +16 | 30,496 B |
| `tiny31232.tif` | 8,796,672 | 31,232 | +16 | 31,264 B |
| `tiny31744.tif` | 17,300,992 | 31,744 | +32 | 31,808 B |
| `tuned_hdr0-1m.tif` | 1,147,026 | 1,048,576 | +0 | 65,536 B |
| `tuned_minfile-trs16.tif` | 721,130 | 524,288 | +64 | 131,152 B |
| `tuned_pay16-256k.tif` | 1,310,720 | 262,144 | +16 | 52,448 B |
| `tuned_span512k-trs64.tif` | 1,114,394 | 524,288 | +64 | 524,416 B |
| `tuned_wide256-hdr0.tif` | 4,464,786 | 4,194,304 | +0 | 262,144 B |
| `iio_oob.tif` | 3,300,146 | 2,632,704 | - | 167,552 B past end |
| `xref_oob.pdf` | 256 | 24 | row 0 | zero-fill, 24 B stride |

Every row is re-derived from the sample's own IFD tags / xref dictionary by the
generator-verifier pair in the research bundle; the numbers above are what those
checks assert.

## Layout

```
.github/workflows/build-ipa.yml   CI
JBProbe/                          Xcode project (folder-synchronised group:
                                  dropped .c/.swift/.tif are compiled/bundled
                                  without editing project.pbxproj)
  JBProbe.xcodeproj/
    xcshareddata/xcschemes/JBProbe.xcscheme   shared scheme (CI needs it)
  JBProbe/
    ContentView.swift             capability + fs probes, section host
    IMGProbe.swift / imgprobe.c   ImageIO route, 9-sample picker
    PDFProbe.swift / pdfprobe.c   CoreGraphics route
    probe_c.c                     sandbox / container_query / fsgetpath probes
    *.tif, xref_oob.pdf           samples
```

`imgprobe.c` / `pdfprobe.c` reach ImageIO, CoreGraphics and CoreFoundation
through `dlopen` + `dlsym` on public framework paths, so no framework has to be
linked and no private header is used. `JBProbe.entitlements` is deliberately
minimal - none of the probes need a private entitlement.

## Not in this repo

The static analysis itself (firmware extraction, kernel/SPTM/TXM audit, the
per-finding offset ledger, the TIFF/PDF generators and their verifiers) stays in
the research bundle; this repo only carries what CI needs to produce the IPA.
