import SwiftUI

/// Pending requests and pairings, refreshed by the long-poll while the app is open.
struct InboxView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var keychain: KeychainFeature

    /// Relayed requests and this device's keychain requests, soonest to expire first.
    private var requests: [RequestView] {
        (model.inbox.requests + keychain.requests).sorted { $0.secondsLeft < $1.secondsLeft }
    }

    var body: some View {
        NavigationStack {
            List {
                if keychain.returnHint {
                    Section {
                        Text("Done: return to the app that asked.")
                        Button("OK") { keychain.returnHint = false }
                    }
                }
                if requests.isEmpty && model.inbox.pairings.isEmpty {
                    Text("Nothing waiting. Requests appear here while the app is open.")
                        .foregroundStyle(.secondary)
                }
                if !requests.isEmpty {
                    Section("Requests") {
                        ForEach(requests, id: \.requestId) { r in
                            NavigationLink(value: r.requestId) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("\(r.operation) with \(r.keyLabel)").font(.headline)
                                    Text(r.local
                                        ? "Keychain on this device · calling app unknown"
                                        : "\(r.clientId) · claims: \(r.claimedPurpose)")
                                        .font(.subheadline).foregroundStyle(.secondary)
                                    Text("\(r.secondsLeft) s left").font(.caption)
                                }
                            }
                            .accessibilityIdentifier("request-\(r.keyLabel)")
                        }
                    }
                }
                if !model.inbox.pairings.isEmpty {
                    Section("New clients") {
                        ForEach(model.inbox.pairings, id: \.clientId) { p in
                            NavigationLink(value: "pair:" + p.clientId) {
                                VStack(alignment: .leading) {
                                    Text(p.clientId).font(.headline)
                                    Text(p.ownKeychain == true ? "This device's keychain" : p.host)
                                        .font(.subheadline).foregroundStyle(.secondary)
                                }
                            }
                            .accessibilityIdentifier("pairing-\(p.clientId)")
                        }
                    }
                }
                if !keychain.rejections.isEmpty {
                    Section {
                        ForEach(keychain.rejections, id: \.requestId) { r in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(reasonText(r.reason)).font(.subheadline)
                                Text(r.why).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    } header: {
                        Text("Keychain requests refused")
                    } footer: {
                        Text("Each was answered with a denial at once.")
                    }
                }
                if model.inbox.rejected > 0 {
                    Section {
                        ForEach(model.inbox.rejections, id: \.requestId) { r in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(r.clientId).font(.headline)
                                Text(reasonText(r.reason)).font(.subheadline)
                                Text(r.why).font(.caption).foregroundStyle(.secondary)
                            }
                            .accessibilityIdentifier("rejected-\(r.reason)")
                        }
                        Button("Deny \(model.inbox.rejected) request(s) that failed their checks") {
                            Task { await model.answerRejections() }
                        }
                    } header: {
                        Text("Failed their checks")
                    }
                }
            }
            .navigationTitle("Requests")
            .navigationDestination(for: String.self) { id in
                if id.hasPrefix("pair:"), let p = model.inbox.pairings.first(where: { "pair:" + $0.clientId == id }) {
                    PairingView(pairing: p)
                } else if let r = requests.first(where: { $0.requestId == id }) {
                    ApprovalView(request: r)
                } else {
                    Text("This item is no longer pending.")
                }
            }
        }
    }
}

/// What a rejection reason code means, for the inbox.
func reasonText(_ code: String) -> String {
    switch code {
    case "client_not_granted": return "No valid grant for this client on this device"
    case "client_revoked": return "This client has been revoked"
    case "key_not_granted": return "The client isn't allowed to use this key"
    case "expired": return "Expired before it could be shown"
    default: return "Refused by this app's checks"
    }
}
