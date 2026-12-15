import SwiftUI
import UIKit

struct ContentView: View {
    @State private var report = ""
    @State private var escapeCount = 0
    @State private var ran = false
    @State private var extraService = ""

    //
    // Live escape-class CVEs per build, from data/cves.csv (Apple 150141/149230/149715).
    // 27.3 is the freshest build: everything published is fixed there.
    //
    private let liveByBuild: [String: Int] = [
        "27.0": 44,
        "27.0.1": 44,
        "27.1": 44,
        "27.2": 36,
        "27.2.1": 36,
        "27.3": 0
    ]

    // Chain coverage: 27.0 through 27.2.1, and 26.x below 26.7.4
    // (CVE-2026-132466 / 132413 fixed in 27.3 and 26.7.4, same day).
    private let targetEntryCVE = "CVE-2026-132466"

    private func versionTuple(_ s: String) -> [Int] {
        let digits = s.trimmingCharacters(in: CharacterSet(charactersIn: "0123456789.").inverted)
        if digits.isEmpty { return [0] }
        return digits.split(separator: ".").map { Int($0) ?? 0 }
    }

    private func compareVersion(_ a: String, _ b: String) -> Int {
        let x = versionTuple(a)
        let y = versionTuple(b)
        let n = max(x.count, y.count)
        for i in 0..<n {
            let l = i < x.count ? x[i] : 0
            let r = i < y.count ? y[i] : 0
            if l < r { return -1 }
            if l > r { return 1 }
        }
        return 0
    }

    private var inChainTarget: Bool {
        guard let major = versionTuple(systemVersion).first else { return false }
        if major == 27 { return compareVersion(systemVersion, "27.3") < 0 }
        if major == 26 { return compareVersion(systemVersion, "26.7.4") < 0 }
        return false
    }

    private var systemVersion: String {
        UIDevice.current.systemVersion
    }

    private var liveCount: Int? {
        liveByBuild[systemVersion]
    }

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    deviceCard
                    targetCard
                    verdictCard

                    TextField("extra mach service (optional)", text: $extraService)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .textFieldStyle(.roundedBorder)

                    Button(action: runProbe) {
                        Text(ran ? "Run probe again" : "Run sandbox probe")
                            .bold()
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                    }
                    .buttonStyle(.borderedProminent)

                    if ran {
                        Text(report)
                            .font(.system(size: 11, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
                .padding()
            }
            .navigationTitle("Portolan Probe")
        }
        .navigationViewStyle(.stack)
        .onAppear {
            if !ran { runProbe() }
        }
    }

    private var deviceCard: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Device").font(.headline)
            Text("iOS \(systemVersion)  ·  \(UIDevice.current.model)")
            if let n = liveCount {
                Text("published escape-class CVEs live on this build: \(n)")
                    .foregroundColor(n == 0 ? .green : .orange)
            } else if inChainTarget {
                Text("in the chain target range (26.x < 26.7.4) — no 27.x matrix row")
                    .foregroundColor(.orange)
            } else {
                Text("build \(systemVersion) not in the 27.x matrix")
                    .foregroundColor(.secondary)
            }
            if systemVersion == "27.3" {
                Text("27.3 carries every published fix — baseline probe only, no public escape exists on this build.")
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(Color(uiColor: .secondarySystemBackground))
        .cornerRadius(12)
    }

    private var targetCard: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Chain target").font(.headline)
            Text("27.0 – 27.2.1 and 26.x < 26.7.4  ·  entry \(targetEntryCVE)")
            if inChainTarget {
                Text("this device is in the chain target range — probe is the acceptance harness")
                    .font(.footnote)
                    .foregroundColor(.orange)
            } else {
                Text("this device is outside the target range — the fix landed in 27.3 / 26.7.4")
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(Color(uiColor: .secondarySystemBackground))
        .cornerRadius(12)
    }

    private var verdictCard: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(ran ? (escapeCount > 0 ? "ESCAPE DETECTED" : "Baseline — sandbox holds")
                     : "Not run")
                .font(.headline)
                .foregroundColor(ran ? (escapeCount > 0 ? .red : .green) : .secondary)
            if ran {
                Text("escape evidence lines: \(escapeCount)")
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(Color(uiColor: .secondarySystemBackground))
        .cornerRadius(12)
    }

    private func runProbe() {
        let cap = 32768
        var buf = [CChar](repeating: 0, count: cap)
        let n: Int32 = buf.withUnsafeMutableBufferPointer { ptr in
            if extraService.isEmpty {
                return portolan_probe_run(ptr.baseAddress, cap, nil)
            }
            return extraService.withCString { s in
                portolan_probe_run(ptr.baseAddress, cap, s)
            }
        }
        escapeCount = Int(n)
        report = String(cString: buf)
        ran = true
    }
}
