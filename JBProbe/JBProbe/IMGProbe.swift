//
//  IMGProbe.swift
//  JBProbe - ImageIO TIFF tile-decode route (mode 4: tiled + chunky)
//
//  Three actions, in order:
//    1. copy the bundled iio_oob.tif into tmp   (ip_copy_resource_to_tmp)
//    2. decode it through CGImageSourceCreateWithURL  (ip_try_file)
//       stage A = image at index 0, stage B = thumbnail (fromImageAlways, 1024)
//    3. decode the same bytes through CGImageSourceCreateWithData (ip_try_data)
//
//  Everything is injected into the shared log via `emit` (ContentView passes its
//  own append(_:) so trimming and export stay in one place).
//
//  The decode is CPU-heavy (200000 x 16 px TIFF, 12500 tiles, 3.3 MB) and is
//  expected to kill the process. The in-app log therefore does NOT survive;
//  imgprobe.c fsyncs a step journal into tmp before every decode call - use
//  "Read crash journal" after relaunch to see the last stage reached.
//
//  No private API: ImageIO / CoreGraphics / CoreFoundation are called from C
//  through dlopen+dlsym on public symbols (see imgprobe.c).
//
import SwiftUI
import Foundation

struct IMGProbeSection: View {
    /// Shared log sink - always called on the main thread.
    let emit: (String) -> Void

    /// Every sample staged by `work/tools/prep_device.py`. All of them are in
    /// the bundle: the Xcode project uses a folder-synchronised group, so a
    /// dropped file is bundled without editing project.pbxproj.
    /// Numbers for each row are in `work/device/SAMPLES.md`.
    private static let samples: [String] = [
        "iio_oob.tif",            // 3,300,146 B  W=200000 TL=21488  first OOB +167,552 B
        "tuned_pay16-256k.tif",   // 1,310,720 B  malloc 262,144  delta +16  span 52,448
        "tuned_minfile-trs16.tif",//   721,130 B  malloc 524,288  delta +64  span 131,152
        "tuned_hdr0-1m.tif",      // 1,147,026 B  malloc 1,048,576 delta  0  span 65,536
        "tuned_wide256-hdr0.tif", // 4,464,786 B  malloc 4,194,304 delta  0  span 262,144
        "tuned_span512k-trs64.tif",//1,114,394 B  malloc 524,288  delta +64  span 524,416
        "tiny2304.tif",           // 2,254,592 B  malloc 30,464   delta +16  span 30,496
        "tiny31232.tif",          // 8,796,672 B  malloc 31,232   delta +16  span 31,264
        "tiny31744.tif",          //17,300,992 B  malloc 31,744   delta +32  span 31,808
    ]

    @State private var sample = "iio_oob.tif"
    @State private var tiffPath = ""
    @State private var busy = false

    private var journalPath: String {
        guard let p = ip_step_log_path() else { return "<unavailable>" }
        return String(cString: p)
    }

    var body: some View {
        Section {
            Picker("Sample", selection: $sample) {
                ForEach(Self.samples, id: \.self) { Text($0).tag($0) }
            }
            .disabled(busy)

            Button("1. Copy bundled \(sample) -> tmp") { copyResource() }
                .disabled(busy)
            Button("2. Decode by URL (index 0, then thumbnail)") { decodeURL() }
                .disabled(busy)
            Button("3. Decode by Data (second entry)") { decodeData() }
                .disabled(busy)

            if !tiffPath.isEmpty {
                Text(tiffPath)
                    .font(.system(.caption2, design: .monospaced))
                    .textSelection(.enabled)
            }
            if busy {
                HStack(spacing: 8) {
                    ProgressView()
                    Text("decoding - the app may die here, that is the point")
                        .font(.caption)
                }
            }
        } header: {
            Text("ImageIO route (TIFF tile overflow)")
        } footer: {
            VStack(alignment: .leading, spacing: 4) {
                Text("25.x/27.x ImageIO decodeTileChunky sizes the tile buffer with a 32-bit product (cols*tileRowSize*tileLength). Every sample above wraps it; the malloc size and the contiguous OOB span differ per row (see SAMPLES.md).")
                Text("A crash is the success signal. No crash only means the runtime guard did not wrap here - it does not disprove the static finding.")
            }
            .font(.caption2)
        }

        Section {
            Button("Environment report (ImageIO uuid / slide / offsets)") { envReport() }
                .disabled(busy)
            Button("Read crash journal") { readJournal() }
            Text(journalPath)
                .font(.system(.caption2, design: .monospaced))
                .textSelection(.enabled)
        } header: {
            Text("Diagnostics")
        } footer: {
            Text("The journal is fsync'd per step, so after a crash it names the last stage reached. Compare its timestamps across runs.")
                .font(.caption2)
        }
    }

    // MARK: - actions

    private func copyResource() {
        guard !busy else { return }
        self.busy = true
        let wanted = sample
        self.emit("\n=== ImageIO 1: bundle -> tmp (\(wanted)) ===\n")

        DispatchQueue.global(qos: .userInitiated).async {
            var path = [CChar](repeating: 0, count: 4096)
            let rc = wanted.withCString { n in ip_copy_resource_to_tmp(n, &path, path.count) }

            var line = ""
            if rc == IP_OK {
                line = "copied: \(String(cString: path))\n"
            } else if rc == IP_ERR_RESOURCE {
                line = "bundled file not found (rc=\(rc)) - check Copy Bundle Resources\n"
            } else {
                line = "copy failed: rc=\(rc) (tmpdir write / size mismatch)\n"
            }
            let resolved = String(cString: path)

            DispatchQueue.main.async {
                if rc == IP_OK { self.tiffPath = resolved }
                self.emit(line)
                self.busy = false
            }
        }
    }

    private func decodeURL() {
        var path = tiffPath
        if path.isEmpty {
            // fall back to the bundled copy's destination name
            path = NSTemporaryDirectory() + sample
        }
        runDecode(title: "ImageIO 2: decode by URL (\(sample))", path: path) { p in
            var out = [CChar](repeating: 0, count: 8192)
            let rc = p.withCString { cs in ip_try_file(cs, &out, out.count) }
            return (rc, String(cString: out))
        }
    }

    private func decodeData() {
        var path = tiffPath
        if path.isEmpty { path = NSTemporaryDirectory() + sample }
        let p = path

        guard !busy else { return }
        self.busy = true
        self.emit("\n=== ImageIO 3: decode by Data (\(sample)) ===\n")

        DispatchQueue.global(qos: .userInitiated).async {
            guard let data = try? Data(contentsOf: URL(fileURLWithPath: p)) else {
                DispatchQueue.main.async {
                    self.emit("cannot read \(p) - run step 1 first\n")
                    self.busy = false
                }
                return
            }
            var out = [CChar](repeating: 0, count: 8192)
            let rc = data.withUnsafeBytes { raw -> Int32 in
                ip_try_data(raw.baseAddress, raw.count, &out, out.count)
            }
            let text = String(cString: out)

            DispatchQueue.main.async {
                self.emit("bytes sent: \(data.count)\n")
                self.emit(text)
                self.emit("rc = \(rc)\n")
                self.busy = false
            }
        }
    }

    private func envReport() {
        guard !busy else { return }
        var out = [CChar](repeating: 0, count: 4096)
        let rc = ip_env(&out, out.count)
        self.emit("\n=== ImageIO environment (rc=\(rc)) ===\n")
        self.emit(String(cString: out))
    }

    private func readJournal() {
        let p = journalPath
        self.emit("\n=== crash journal: \(p) ===\n")
        if let text = try? String(contentsOfFile: p, encoding: .utf8) {
            let tail = text.count > 24_000 ? String(text.suffix(24_000)) : text
            self.emit(tail.hasSuffix("\n") ? tail : tail + "\n")
        } else {
            self.emit("(empty or unreadable - no decode has run since this tmp dir was created)\n")
        }
    }

    // MARK: - queue plumbing

    /// Runs the C probe off the main thread (the decode is CPU-heavy and can
    /// trip the watchdog), then delivers its log text on the main thread.
    private func runDecode(title: String,
                           path: String,
                           _ body: @escaping (String) -> (Int32, String)) {
        guard !busy else { return }
        self.busy = true
        self.emit("\n=== \(title) ===\n")
        self.emit("path: \(path)\n")

        DispatchQueue.global(qos: .userInitiated).async {
            let (rc, text) = body(path)
            DispatchQueue.main.async {
                self.emit(text.hasSuffix("\n") ? text : text + "\n")
                self.emit("rc = \(rc)\n")
                self.busy = false
            }
        }
    }
}
