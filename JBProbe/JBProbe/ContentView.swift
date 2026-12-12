//
//  ContentView.swift
//  JBProbe - on-device capability probe for iOS 27.x (iPhone14,2 / A15 target)
//
//  Every action writes into a single log that can be exported with the share
//  sheet, so a device session produces one self-contained evidence file.
//
import SwiftUI
import Foundation

struct ContentView: View {
    @State private var target = "/private/var/mobile/Containers/Shared/AppGroup"
    @State private var group = "group.<PH:team>.jbprobe"
    @State private var cls: String = "7"
    @State private var part: String = "3"
    @State private var flags: String = "0x0000008000000000"
    @State private var doWrite = false
    @State private var maxInode = "4096"
    @State private var log = "JBProbe ready.\n"
    @State private var handle: Int64 = -255

    private var buf = [CChar](repeating: 0, count: 1 << 16)

    var body: some View {
        NavigationStack {
            Form {
                Section("Target") {
                    TextField("Target path", text: $target)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    TextField("App group id", text: $group)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                }

                Section("container_query parameters") {
                    HStack {
                        TextField("class (7)", text: $cls).keyboardType(.numbersAndPunctuation)
                        TextField("part (3)", text: $part).keyboardType(.numbersAndPunctuation)
                    }
                    TextField("flags (hex)", text: $flags)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Toggle("allow write test", isOn: $doWrite)
                }

                Section("Actions") {
                    Button("1. Capability probe (symbols)") { caps() }
                    Button("2. Escape via Library/Caches symlink") { escape() }
                    Button("3. Access test on target") { access() }
                    Button("4. Release sandbox extension") { release() }
                    Button("5. container_query matrix (cls x part x flags)") { matrix() }
                }

                Section("fsgetpath (pathleak)") {
                    TextField("max inode", text: $maxInode).keyboardType(.numberPad)
                    Button("Scan inodes of target filesystem") { pathleak() }
                }

                Section("ImageIO (TIFF tile overflow)") {
                    IMGProbeSection { append($0) }
                }

                Section("CoreGraphics (PDF xref /Index)") {
                    PDFProbeSection { append($0) }
                }

                Section("Log") {
                    ScrollView {
                        Text(log)
                            .font(.system(.caption, design: .monospaced))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .textSelection(.enabled)
                    }
                    .frame(minHeight: 260)
                    ShareLink(item: log) { Label("Export log", systemImage: "square.and.arrow.up") }
                    Button("Clear log") { log = ""; pq_log_reset() }
                }

                Section("Build") {
                    Text(identityString())
                        .font(.system(.caption2, design: .monospaced))
                }
            }
            .navigationTitle("JBProbe")
        }
    }

    // MARK: - helpers

    private func append(_ text: String) {
        log += text
        if log.count > 400_000 { log = String(log.suffix(200_000)) }
    }

    private func drainCLog() {
        let p = pq_log_get()
        if let s = p.map({ String(cString: $0) }), !s.isEmpty {
            append(s.hasSuffix("\n") ? s : s + "\n")
        }
        pq_log_reset()
    }

    private func groupCachesPath() -> String? {
        guard let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
            return nil
        }
        return url.appendingPathComponent("Library/Caches").path
    }

    private func identityString() -> String {
        let v = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "?"
        let b = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "?"
        let os = ProcessInfo.processInfo.operatingSystemVersionString
        return "app \(v) (\(b)) · device \(ProcessInfo.processInfo.hostName) · \(os)"
    }

    // MARK: - actions

    private func caps() {
        append("\n=== capability probe ===\n")
        var out = [CChar](repeating: 0, count: 8192)
        _ = pq_caps(&out, out.count)
        append(String(cString: out))
    }

    private func escape() {
        append("\n=== escape ===\n")
        guard let caches = groupCachesPath() else {
            append("app group container unresolvable - check entitlement/signing\n")
            return
        }
        append("caches path: \(caches)\n")
        let c = UInt64(cls) ?? 7
        let p = UInt64(part) ?? 3
        let f = UInt64(flags.hasPrefix("0x") ? String(flags.dropFirst(2)) : flags, radix: 16) ?? 0x0000008000000000
        handle = target.withCString { t in
            group.withCString { g in
                caches.withCString { cp in
                    pq_escape_via_caches(t, g, cp, c, p, f)
                }
            }
        }
        drainCLog()
        append("handle = \(handle)\n")
    }

    private func access() {
        append("\n=== access test ===\n")
        var out = [CChar](repeating: 0, count: 8192)
        _ = target.withCString { t in pq_access_test(t, doWrite, &out, out.count) }
        append(String(cString: out))
    }

    private func release() {
        append("\n=== release ===\n")
        pq_escape_release(handle)
        append("released \(handle)\n")
        handle = -255
    }

    private func matrix() {
        append("\n=== container_query matrix ===\n")
        guard let caches = groupCachesPath() else { append("no group container\n"); return }
        let classes: [UInt64] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14]
        let parts: [UInt64]   = [0, 1, 2, 3, 4, 5, 6, 7]
        let flagset: [UInt64] = [0, 0x0000008000000000, 0x0000000800000000]
        var out = [CChar](repeating: 0, count: 1 << 16)
        let probe = "/private/var/mobile"
        _ = group.withCString { g in
            caches.withCString { cp in
                probe.withCString { pt in
                    classes.withUnsafeBufferPointer { cb in
                        parts.withUnsafeBufferPointer { pb in
                            flagset.withUnsafeBufferPointer { fb in
                                pq_escape_matrix(g, cp, pt, cb.baseAddress, Int32(cb.count),
                                                 pb.baseAddress, Int32(pb.count),
                                                 fb.baseAddress, Int32(fb.count),
                                                 &out, out.count)
                            }
                        }
                    }
                }
            }
        }
        append(String(cString: out))
    }

    private func pathleak() {
        append("\n=== fsgetpath scan ===\n")
        let maxi = UInt64(maxInode) ?? 4096
        var out = [CChar](repeating: 0, count: 1 << 16)
        let n = target.withCString { t in pq_fsgetpath_scan(t, maxi, &out, out.count) }
        drainCLog()
        append("resolved \(n) paths\n")
        append(String(cString: out))
    }
}
