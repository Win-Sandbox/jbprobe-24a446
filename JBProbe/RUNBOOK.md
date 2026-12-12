# RUNBOOK — ImageIO mode-4 TIFF tile overflow, on-device

Scope: turn the **static** finding in ImageIO 27.0.1 (24A446) into an observed
result on the target device. This is a *crash/robustness verification*, not a
jailbreak step and not an exploit: the app asks ImageIO to decode a TIFF whose
tile geometry wraps a 32-bit size computation, and we read the crash report.

- artifact: `JBProbe/iio_oob.tif`, 3,300,146 B, md5 `7d572c23d8c4f8b9cf0f9ef6c750c38f`
- generator/verifier: `work/poc/iio/gen_tiff.py`, `work/poc/iio/verify_tiff.py`
- static evidence: `notes/raw/imageio_audit_notes.txt`

---

## 1. What has to be true for this to be an interpretable test

| item | value used by the probe | why it matters |
|---|---|---|
| device | iPhone14,2 (A15 / d63ap) | offsets were disassembled for A15 iOS 27.0.1 |
| OS build | 27.0.1 (24A446) | every address below is build-specific |
| ImageIO uuid | `997ff3008bc936c7842468ae6743e952` | if it differs, **all offsets shift** |
| `__TEXT` vmaddr | `0x1878b3000` | `imageOffset = address − base` in the .ips |

`ip_env` prints image path, uuid, slide, the runtime address of
`decodeTileChunky`, and the expected `imageOffset` window. **Run it first.** If
it says `DIFFERENT build`, stop treating the offsets in this document as
authoritative — re-derive from the device's own ImageIO before reading any .ips.

### The arithmetic being triggered (mode 4 = tiled + chunky)

```
decodeTileChunky @ 0x187d9a3d4
  0x187d9a444  cols        = (tileWidth + imageWidth - 1) / tileWidth
  0x187d9a450  mul w21, cols, tileRowSize         32-bit, no overflow check
  0x187d9a454  mul w25, w21, tileLength           32-bit, 3 factors
  0x187d9a464  malloc(w25)                        <-- composite buffer
  0x187d9a5bc  cmp/ccmp/b.hi                      guard vs (end - cur), UNSIGNED
  0x187d9a5d0  memcpy(cur2, cur1, tileRowSize)    <-- OOB heap write
```

`iio_oob.tif` geometry: W=200000, H=16, BPS=8, SPP=1, PlanarConfig=1,
TileWidth=16, TileLength=21488, 12500 tiles.

```
needed  = 12500 * 16 * 21488 = 4,297,600,000 = 0x1_0028_2C00
malloc  = 0x1_0028_2C00 & 0xFFFFFFFF = 2,632,704 = 0x282C00
stride  = cols * tileRowSize = 200,000   -> 13 whole tiles fit
tile 14 writes [2,800,000, 2,800,256)    -> 167,552 B past the end
```

Once `cur2 > end2`, `(end2 - cur2)` underflows to ~2^64 and the guard can never
fail again, so **the remaining 12,486 tiles all write past the allocation**.
Success is therefore expected almost immediately (tile 14 of 12500, ~3.6 KB of
file read), not after a long grind.

Both `kCGImageSourceCreateWithURL` and `kCGImageSourceCreateWithData` routes,
and both the plain image-at-index-0 and the forced-thumbnail decode, reach the
same `mul`/`memcpy` pair. Stage A can stay lazy in ImageIO, which is why the
probe forces `CGDataProviderCopyData` — "it returned a CGImage" is not evidence
that pixels were decoded.

---

## 2. Build and install

### 2a. With a Mac / Xcode 27

```bash
xcodebuild -project JBProbe.xcodeproj -scheme JBProbe -sdk iphoneos \
           -configuration Debug -derivedDataPath build build
xcrun devicectl device install app --device <UDID> \
      build/Build/Products/Debug-iphoneos/JBProbe.app
```

`Debug` is fine and preferred here: no asset-catalog/optimisation variables
between runs. The ImageIO route needs **no entitlement at all**, so it works
even when the App Group capability is unavailable.

### 2b. Without a Mac (Sideloadly / AltStore)

1. GitHub Actions → `build-ipa.yml` → download `JBProbe-unsigned.ipa`.
2. Sideloadly → device → your Apple ID → Start. Free personal team is enough
   **for this route**.
3. Trust the developer profile: Settings → General → VPN & Device Management.

Free-sign caveats that actually matter here:

- the profile expires after **7 days** (app stops launching, must be re-signed);
- **App Groups are not granted to free teams** — steps 2/5 of the sandbox
  matrix in the main README will fail. That is expected and does **not** affect
  the ImageIO route;
- the bundle id must stay stable across re-signs, otherwise iOS treats it as a
  new app and the tmp dir (with the crash journal) is recreated;
- a sideloaded build still produces normal crash reports, it is not filtered out.

### 2c. Sanity check before tapping anything

- App launches, `Build` footer shows the version.
- Tap **Environment report** → expect `uuid: 997ff300…` and
  `expected .ips imageOffset: 0x4e73d4 .. 0x4e75e0`.

---

## 3. On-device procedure

Run the three numbered buttons **in order, one press at a time**, waiting for
the status line to stop spinning (`busy` indicator) before the next press:

1. **`1. Copy bundled iio_oob.tif -> tmp`**
   Copies the 3.3 MB bundle resource to `NSTemporaryDirectory()` and shows the
   absolute path. Expect `rc = 0`. If `rc = -3`: the .tif is not in
   *Copy Bundle Resources* — add it (this project uses a
   `PBXFileSystemSynchronizedRootGroup`, so dropping the file into `JBProbe/`
   is normally enough; for hand-made .pbxproj edits check the Resources phase).
2. **`2. Decode by URL (index 0, then thumbnail)`**
   This is the primary trigger. It prints the source status/count, then
   stage A (`CGImageSourceCreateImageAtIndex` + forced `CGDataProviderCopyData`),
   then stage B (thumbnail, `kCGImageSourceCreateThumbnailFromImageAlways=true`,
   `kCGImageSourceThumbnailMaxPixelSize=1024`).
   **Expect the app to die here.** A surviving run prints
   `RESULT: decode completed normally (no crash)`.
3. **`3. Decode by Data (second entry)`**
   Only meaningful if step 2 did not crash, or to confirm the result is
   independent of the URL ingestion path. Reads the same file bytes into
   `Data` and calls `CGImageSourceCreateWithData`.

After any crash: relaunch → **Read crash journal**. The journal is fsync'd
before every decode call, so its last line names the stage that was running when
the process died, e.g.:

```
==== ip_try_file ====
path=/private/var/.../tmp/iio_oob.tif exists=1 size=3300146
[url] source=0x... status=0 count=1
[url] stage A: CGImageSourceCreateImageAtIndex(src, 0, NULL)
```

That line being last = the crash happened inside the index-0 decode, not in
file/URL handling.

Repeat the sequence **twice per launch** and **twice per device state**
(cold launch / after a previous crash) — allocator state changes which chunk the
overflow lands in, and that changes whether you get SIGSEGV/SIGBUS vs a malloc
abort.

---

## 4. Expected success signatures

Treat any of these as **the primitive being reached**:

### A. Access fault inside the copy loop (cleanest evidence) — most likely

- `exception.type` = `EXC_BAD_ACCESS`, `signal` = `SIGSEGV` or `SIGBUS`
- `exception.codes` = `[1, 0x…]` / `faultingAddress` = an address just past a
  heap chunk (or the next unmapped page)
- thread 0 backtrace contains **ImageIO** frames with `imageOffset` inside
  `0x4e73d4 .. 0x4e75e0` (= `0x187d9a3d4 .. 0x187d9a5e0`), top frame usually the
  memcpy inlined at `0x4e74xx` or the loop tail at `0x4e75xx`
- often with `memmove`/`__memcpy` in libsystem_platform just above it

### B. Heap-metadata abort (equally valid)

- `exception.type` = `EXC_CRASH`, `signal` = `SIGABRT`
- `terminationReason` / `… Reason:` contains `malloc: Heap corruption detected`,
  `*** error for object 0x…: … corrupted`, or `free(): invalid pointer`
- thread 0 top frames in `libsystem_malloc.dmp` (`malloc_zone_error`,
  `free_small`, `small_free_list_…`) with ImageIO frames **below** them
- interpretation: the overflow clobbered an adjacent chunk header instead of
  crossing a page. Same bug, later detection.

### C. Crash one frame in (still on-path)

`EXC_BAD_ACCESS` in `CGDataProviderCopyData` / `TIFFReadPlugin::decodeImageImp`
with the ImageIO offsets slightly *below* `0x4e73d4` — the fault came from the
mode dispatch or the raw-tile buffer instead of the composite one. Record it,
note the offsets, do not conflate it with A/B.

### NOT success

- `EXC_CRASH (SIGKILL)` with `0x8badf00d` or a `JetsamEvent` report: watchdog /
  memory kill. Inconclusive — the decode was simply too slow or the surface too
  large for the state the device was in. Re-run on charger, screen on, other
  apps closed.
- No `JBProbe` entry in Analytics Data at all: crash reporting may be disabled
  for the device profile, or the app was killed by the system. Use
  `idevicecrashreport` (below) before concluding anything.

---

## 5. Collecting the report

### On device

Settings → Privacy & Security → Analytics & Improvements → **Analytics Data** →
scroll for `JBProbe-2026-…` (newest at top) → open → Share → save to Files / AirDrop.

(iOS 27 keeps the same path; on older layout it is
Settings → Privacy → Analytics & Improvements → Analytics Data.)

### From a host with libimobiledevice

```bash
idevice_id -l                             # or: ideviceinfo -k UniqueDeviceID
idevicecrashreport -u <UDID> ./crashdir   # copy the raw .ips files out
ls -l ./crashdir | grep -i jbprobe
```

`idevicecrashreport` copies `.ips` (JSON) files verbatim; add `-e` on older
builds to also produce decoded `.crash` plists. Filter with
`-f JBProbe` when pulling repeatedly. The device does not need to be jailbroken;
the pairing record is enough.

Keep the raw file. Do not paste a re-typed summary — the offsets must come from
the JSON.

---

## 6. Exactly five fields to paste back

1. **`procName`** (and `pid`) — must be `JBProbe`, otherwise the crash belongs
   to another process and says nothing about this probe.
2. **`exception.type` + `signal` + `codes`** — e.g.
   `EXC_BAD_ACCESS / SIGSEGV / [1, 0x0000000000000010]`, or
   `EXC_CRASH / SIGABRT / [0, 0]`. Together with the `terminationReason` text
   for malloc aborts.
3. **faulting address** — `exception.codes[1]` (or top-level `faultingAddress`).
   This is what tells you *where* it landed relative to the wrapped buffer.
4. **thread 0 backtrace** — the frame list of `threads[faultingThread]`, with
   `imageIndex` + `imageOffset` for the top ~12 frames (symbol names are often
   absent for ImageIO; the offsets are the citable part).
5. **ImageIO uuid** — from `usedImages[...]` where `name`/`path` is ImageIO,
   plus its `base`. This proves the offsets are comparable to
   `0x4e73d4..0x4e75e0` and not to a different build.

Optional but useful: `vmRegionInfo` (shows the region right past the drop zone —
`__DATA` heap vs guard page) and `asi`/`lastExceptionBacktrace` if present.

---

## 7. Interpreting the outcome

| observation | reading |
|---|---|
| step 2 ran to completion, log says `decode completed normally`, no .ips | the runtime guard did not wrap on this device/build/allocator state for this geometry. **Does not disprove the static finding** — it only means this artifact did not cross a page or a chunk header here. Record geometry, uuid, and try a variant (different TileLength / tile count). |
| .ips matches signature **A** | overflow reached and wrote past the allocation → static finding confirmed at runtime. |
| .ips matches signature **B** | same, detected by the allocator instead of the MMU. Still confirmation. |
| .ips with ImageIO frames **outside** the window, or in ColorSync/CoreGraphics/JPEG | **crash elsewhere** — a different bug in the decode pipeline. Report separately; do not count it as this finding. |
| `SIGKILL` / `0x8badf00d` / jetsam | inconclusive environment kill, not a memory-safety result. |
| app disappears, zero reports | collection problem, not a result. Pull with `idevicecrashreport` and re-run. |

Rule of thumb for distinguishing "no crash" from "crash elsewhere": the window
`0x4e73d4..0x4e75e0` in **ImageIO's** image is a 524-byte range inside one
function. Anything else — another framework, or an offset hundreds of KB away —
is a different defect and must be filed as such.

---

## 8. Cost and side effects (read before tapping)

- The TIFF is **3.3 MB**, 12500 tiles; ImageIO's composite buffer is
  ~2.5 MB while the *logical* requirement is 4.3 GB. Decoding is
  **CPU-heavy and allocation-heavy** for a phone app: expect a few hundred ms
  of pegged cores plus ~13 MB of decoded surfaces before anything crashes (the
  crash normally lands within the first ~14 tiles, i.e. immediately).
- The probe runs on a background queue so the UI is not the thing that hangs;
  if the process is killed by the watchdog you get no crash log from this app.
- Nothing is written outside the app's own tmp dir; the journal
  (`imgprobe_steps.log`) is a few KB. Delete by removing/reinstalling the app.
- Allocator state changes the outcome: run cold, run again after a previous
  crash, once with the app freshly launched. Two to four runs per device are
  reasonable.
- **A failure to crash does not disprove the static finding.** The finding is
  about the code path (`mul` without overflow check + unsigned underflow in the
  guard); a given artifact may simply land on a benign chunk boundary. State
  that explicitly in the report.

---

## 8. 只有 Windows 时的安装路径（当前状态：设备已连上，App 未安装）

设备侧已确认（2026-12-12，read-only lockdown）：

| 项 | 值 | 期望 |
|---|---|---|
| ProductType | `iPhone14,2` | ✅ |
| HardwareModel / BoardId | `D63AP` / `12` | ✅ |
| HardwarePlatform / ChipID | `t8110` / `33040 (0x8110)` | ✅ |
| BuildVersion / ProductVersion | `24A446` / `27.0.1` | ✅ |
| CPUArchitecture | `arm64e` | ✅ |
| UDID | `00008110-000A513E1E2A801E` | — |

⇒ REPORT.md 里每一个地址的"这是本机固件"前提**成立**。

### 8.1 构建（不需要 Mac，本身零设备影响）
```bash
# 把 work/poc/JBProbe/.github/workflows/build-ipa.yml 推到仓库
# Actions -> build-ipa -> Run workflow -> 下载 JBProbe-ipa artifact
```
workflow 会校验 `Payload/JBProbe.app` 里确实有 `.tif`/`.pdf`（否则每个 decode 阶段都会
`IP_ERR_RESOURCE`，整场实验白跑）。

### 8.2 安装（Windows）
1. Sideloadly（Windows 版）→ 拖入 `JBProbe.ipa`
2. Apple ID 填免费账号；勾选 *Sideload*
3. iOS 侧：设置 → 隐私与安全性 → **开发者模式** → 打开 → 重启（唯一一次设备级改动，不动数据）
4. 装完先信任：设置 → 通用 → VPN与设备管理 → 开发者 App → 信任
5. 免费签名 7 天 —— **卸载 = 删容器 = 丢 journal**，每次实验先 Export log

### 8.3 观测（Windows，零设备影响）
```bash
python -m pymobiledevice3 crash pull --udid <UDID> ./crash      # 不带 --remove 就是只读拷贝
python work/tools/ips_match.py ./crash/*.ips
```
若那份 `.ips` 里没有 ImageIO（只有 CoreGraphics），先跑 App 里的 **ImageIO environment report**
拿到 CoreGraphics 的 `__TEXT va`，然后：
```bash
python work/tools/ips_match.py --anchor CoreGraphics=0x<pp_env 打印的值>
```
一次设置，之后所有报告都能算未滑动地址。

### 8.4 最小影响的第一轮（只做这三步）
1. `ImageIO environment report` + `CoreGraphics environment report` → 抄下 uuid/偏移
2. `PDF 1: Copy` → `PDF 2: Parse by URL`（256 B，单样本，单进程）
3. `idevicecrashreport` / `crash pull` → `ips_match.py` → 填 `work/device/RESULTS_TEMPLATE.md`

TIFF 与系统预览路径留到第 2 轮，不要在第一天混跑。
