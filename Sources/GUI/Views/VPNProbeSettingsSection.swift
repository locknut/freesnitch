import SwiftUI

/// Settings > General > VPN detection: the addresses whose routes decide
/// whether a VPN owns the default route, which is what VPN triggers act on.
/// They live in the helper; MDM can set them (`VPNProbeAddresses`), and then
/// they are shown read-only.
struct VPNProbeSettingsSection: View {
    @ObservedObject var profileClient: ProfileClient
    @State private var text = ""
    @State private var shownStatus: TunnelProbeStatus?
    @State private var error: String?

    private var status: TunnelProbeStatus? { profileClient.snapshot?.tunnelProbes }
    private var managed: Bool { status?.source == .managed }
    private var canEdit: Bool { profileClient.isAvailable && status != nil && !managed }
    private var entered: [String] { TunnelProbe.split(text) }

    var body: some View {
        Section("VPN detection") {
            HStack {
                // A prompt, not a value: an empty field would read as if it
                // held addresses already.
                TextField("Probe addresses", text: $text,
                          prompt: Text("Public IP addresses, separated by commas"))
                    .onSubmit { apply() }
                Button("Apply") { apply() }
                    .disabled(!canEdit || entered == status?.addresses)
                Button("Use Defaults") { useDefaults() }
                    .disabled(!canEdit || status?.source != .custom)
            }
            .disabled(!canEdit)
            if let error {
                Text(error).font(.caption).foregroundColor(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text(caption)
                .font(.caption).foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .onAppear {
            show(status)
            profileClient.refresh()
        }
        .onChange(of: status) { show($0) }
    }

    private var caption: String {
        guard let status else {
            return String(localized: "The probe addresses live in the privileged helper, so they can be changed once an up-to-date helper is connected.")
        }
        let rule = String(localized: "VPN triggers count a VPN as connected only while every one of these addresses is routed through its tunnel. Nothing is sent to them.")
        switch status.source {
        case .managed:
            return rule + " " + String(localized: "Managed by your organization.")
        case .custom:
            return rule + " " + String(localized: "Use Defaults goes back to \(status.defaults.joined(separator: ", ")).")
        case .standard:
            return rule + " " + String(localized: "Change them only if a VPN you use leaves one of these out of its tunnel. Give public addresses, at least one IPv4.")
        }
    }

    /// Replaces the field with what the helper holds, unless the user is
    /// part way through an edit of the same value.
    private func show(_ status: TunnelProbeStatus?) {
        guard status != shownStatus else { return }
        shownStatus = status
        text = status?.addresses.joined(separator: ", ") ?? ""
    }

    private func apply() {
        let addresses = entered
        do { _ = try TunnelProbe(addresses: addresses) } catch {
            self.error = error.localizedDescription
            return
        }
        error = nil
        profileClient.setTunnelProbes(addresses) { ok, message in
            if !ok { error = message }
        }
    }

    private func useDefaults() {
        error = nil
        profileClient.setTunnelProbes(nil) { ok, message in
            if !ok { error = message }
        }
    }
}
