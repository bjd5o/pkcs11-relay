// Mac command line for checks P13 and P14 (prototypes/ctk/Shared/P384Probe.swift).
// `p384-probe` runs P13; `p384-probe bio` runs P14 (Touch ID).
import Foundation

if CommandLine.arguments.dropFirst().first == "bio" {
    let done = DispatchSemaphore(value: 0)
    Task {
        for line in await P384Probe.biometricRun() { print(line) }
        done.signal()
    }
    done.wait()
} else {
    P384Probe.run { print($0) }
}
