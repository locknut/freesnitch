import Foundation

struct ExtensionInspection {
    let report: ExtensionReport
    let approvalState: String
    /// Why approval reads as it does; doctor shows it when approval is unknown (#255).
    var approvalDetail: String = ""
    let filterConfigurationState: String
    let filterEnabledState: String
    let snapshotState: String
    let runningState: String
    /// Set when the app bundle's extension folder exists but could not be
    /// listed, so whether this is a firewall build is unknown (#256).
    var bundleInspectionError: String? = nil
}

struct SystemExtensionObservation: Sendable {
    let state: String
    let detail: String
}

struct FilterObservation: Sendable {
    let configuration: String
    let enabled: String
    let detail: String
}

enum ExtensionInspector {
    /// `link` is the extension as the helper reaches it. Without one (an
    /// older or unreachable helper) running and snapshot stay unknown: the
    /// command line has no XPC access of its own to the live extension.
    static func inspect(presence: EmbeddedExtensionPresence = CLIAppBundle.embeddedNetworkExtension,
                        link: ExtensionLinkStatus? = nil) async -> ExtensionInspection {
        let system: SystemExtensionObservation
        let filter: FilterObservation
        var bundleInspectionError: String?
        switch presence {
        case .present:
            system = await Task.detached { SystemExtensionProbe.read() }.value
            filter = await FilterPreferencesProbe.read()
        case .absent:
            system = SystemExtensionObservation(state: "not-in-build", detail: "This FreeSnitch app build does not embed the network extension.")
            filter = FilterObservation(configuration: "not-in-build", enabled: "no", detail: "The monitor-only build has no content filter configuration.")
        case .unreadable(let error):
            bundleInspectionError = error
            let detail = "The app bundle's system extension folder could not be inspected, so it is unknown whether this build embeds the network extension: \(error)."
            system = SystemExtensionObservation(state: "unknown", detail: detail)
            filter = FilterObservation(configuration: "unknown", enabled: "unknown", detail: "")
        }

        let linked = presence == .present ? link : nil
        let running: String
        let xpcMessage: String
        switch linked?.reachable {
        case true?:
            running = "yes"
            xpcMessage = ""
        case false?:
            running = "no"
            xpcMessage = "The helper cannot reach the network extension's XPC service: \((linked?.problem ?? "no answer").trimmingCharacters(in: CharacterSet(charactersIn: ". ")))."
        case nil:
            running = "unknown"
            xpcMessage = "The helper has not reported the network extension, so its running and rule snapshot state are unknown; approval and filter configuration are reported separately."
        }
        let snapshot = SnapshotReport(state: linked?.snapshotState ?? "unknown",
                                      mode: nil,
                                      ruleCount: linked?.ruleCount,
                                      updatedAt: nil,
                                      generation: linked?.generation,
                                      message: xpcMessage.isEmpty ? nil : xpcMessage)
        let message = [system.detail, filter.detail, xpcMessage]
            .filter { !$0.isEmpty }
            .joined(separator: " ")
        let report = ExtensionReport(
            identifier: AppConstants.bundleIdNetExt,
            approval: system.state,
            running: running,
            filterConfiguration: filter.configuration,
            filterEnabled: filter.enabled,
            snapshot: snapshot,
            message: message.isEmpty ? nil : message
        )
        return ExtensionInspection(report: report,
                                   approvalState: system.state,
                                   approvalDetail: system.detail,
                                   filterConfigurationState: filter.configuration,
                                   filterEnabledState: filter.enabled,
                                   snapshotState: snapshot.state,
                                   runningState: running,
                                   bundleInspectionError: bundleInspectionError)
    }
}

enum SystemExtensionProbe {
    static func read() -> SystemExtensionObservation {
        let executable = "/usr/bin/systemextensionsctl"
        guard FileManager.default.isExecutableFile(atPath: executable) else {
            return SystemExtensionObservation(state: "unknown", detail: "systemextensionsctl is unavailable on this macOS installation.")
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = ["list"]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        do {
            try process.run()
            let data = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            let text = String(data: data, encoding: .utf8) ?? ""
            return parse(text, exitStatus: process.terminationStatus)
        } catch {
            return SystemExtensionObservation(state: "unknown", detail: "Could not query system extension approval: \(error.localizedDescription).")
        }
    }

    static func parse(_ text: String, exitStatus: Int32) -> SystemExtensionObservation {
        let lines = text.components(separatedBy: .newlines)
        let matchingLines = lines.filter { $0.contains(AppConstants.bundleIdNetExt) }
        guard !matchingLines.isEmpty else {
            // Only a listing that succeeded can show the extension is missing.
            // A failed query proves nothing about approval (#255).
            guard exitStatus == 0 else {
                return SystemExtensionObservation(state: "unknown", detail: "The system extension approval query failed (systemextensionsctl exit status \(exitStatus)) and listed no FreeSnitch extension, so approval could not be determined.")
            }
            return SystemExtensionObservation(state: "not-approved", detail: "The FreeSnitch network extension is not listed as installed or approved.")
        }

        let statuses = matchingLines.map { $0.lowercased() }
        let hasActiveGeneration = statuses.contains { status in
            let negativeState = status.contains("terminated") ||
                status.contains("deactivated") ||
                status.contains("disabled") ||
                status.contains("inactive") ||
                status.contains("not running") ||
                status.contains("not approved") ||
                status.contains("waiting for user approval") ||
                status.contains("needs user approval") ||
                status.contains("waiting for approval") ||
                status.contains("needs approval")
            return !negativeState &&
                (status.contains("active") ||
                 status.contains("activated") ||
                 status.contains("enabled") ||
                 status.contains("running"))
        }
        if hasActiveGeneration {
            return SystemExtensionObservation(state: "approved", detail: "The FreeSnitch network extension is approved by macOS.")
        }

        let hasApprovalProblem = statuses.contains { status in
            status.contains("waiting for user approval") ||
                status.contains("needs user approval") ||
                status.contains("not approved") ||
                status.contains("deactivated") ||
                status.contains("disabled")
        }
        if hasApprovalProblem {
            return SystemExtensionObservation(state: "not-approved", detail: "The FreeSnitch network extension is installed but is waiting for approval or is disabled.")
        }

        let allTerminatedWaitingToUninstall = statuses.allSatisfy { status in
            status.contains("terminated") && status.contains("waiting to uninstall")
        }
        if allTerminatedWaitingToUninstall {
            return SystemExtensionObservation(state: "unknown", detail: "The FreeSnitch network extension has only terminated generations waiting to uninstall; no approved generation was found.")
        }
        return SystemExtensionObservation(state: "unknown", detail: "The FreeSnitch network extension is listed, but macOS reported no active generation.")
    }
}

enum FilterPreferencesProbe {
    static func read() async -> FilterObservation {
        // Only called by ExtensionInspector once the bundle is known to embed
        // the network extension; absent and unreadable are handled there.
        guard let state = AppPreferences.string(forKey: AppPreferences.Key.filterConfigurationState) else {
            return FilterObservation(configuration: "unknown",
                                     enabled: "unknown",
                                     detail: "The GUI has not published a content filter configuration status. The CLI cannot call NEFilterManager without the GUI's restricted entitlement.")
        }
        let detail = AppPreferences.string(forKey: AppPreferences.Key.filterConfigurationDetail)
            ?? "The GUI published filter configuration state \(state)."
        switch state {
        case "installed-enabled": return FilterObservation(configuration: "installed", enabled: "yes", detail: detail)
        case "installed-disabled": return FilterObservation(configuration: "installed", enabled: "no", detail: detail)
        case "missing": return FilterObservation(configuration: "missing", enabled: "no", detail: detail)
        default: return FilterObservation(configuration: "unknown", enabled: "unknown", detail: detail)
        }
    }
}

enum PFProbe {
    static let anchor = PFReport(anchor: PFManagerName.anchor,
                                 path: PFManagerName.path,
                                 installed: "unknown",
                                 valid: "unknown",
                                 helperLoaded: nil,
                                 message: nil)

    static func read(helperStatus: HelperStatus?) -> PFReport {
        let path = PFManagerName.path
        let exists = FileManager.default.fileExists(atPath: path)
        let helperLoaded = helperStatus?.pfctlActive
        let helperError = helperStatus?.pfctlError

        if let helperError, !helperError.isEmpty {
            return PFReport(anchor: PFManagerName.anchor,
                            path: path,
                            installed: exists ? "yes" : "unknown",
                            valid: "invalid",
                            helperLoaded: helperLoaded,
                            message: "The helper recorded a pf failure: \(helperError). A malformed host specification can reject the entire ruleset. Remove or correct the offending rule, then retry enforcement.")
        }
        guard exists else {
            return PFReport(anchor: PFManagerName.anchor,
                            path: path,
                            installed: "no",
                            valid: helperLoaded == true ? "unknown" : "not-installed",
                            helperLoaded: helperLoaded,
                            message: helperLoaded == true
                                ? "The helper says the pf anchor is loaded, but the anchor file is missing."
                                : "The pf anchor is not installed; this is normal while enforcement is off.")
        }

        let validation = runSyntaxCheck(path: path)
        if validation.ok {
            return PFReport(anchor: PFManagerName.anchor,
                            path: path,
                            installed: "yes",
                            valid: "valid",
                            helperLoaded: helperLoaded,
                            message: validation.message)
        }
        if validation.isSyntaxFailure {
            return PFReport(anchor: PFManagerName.anchor,
                            path: path,
                            installed: "yes",
                            valid: "invalid",
                            helperLoaded: helperLoaded,
                            message: "The pf anchor failed syntax validation: \(validation.message) A single malformed host specification can reject the entire ruleset. Remove or correct the offending rule, then retry enforcement.")
        }
        return PFReport(anchor: PFManagerName.anchor,
                        path: path,
                        installed: "yes",
                        valid: "unknown",
                        helperLoaded: helperLoaded,
                        message: validation.message)
    }

    private static func runSyntaxCheck(path: String) -> (ok: Bool, isSyntaxFailure: Bool, message: String) {
        let executable = "/sbin/pfctl"
        guard FileManager.default.isExecutableFile(atPath: executable) else {
            return (false, false, "pfctl is unavailable, so the anchor could not be checked.")
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = ["-n", "-a", PFManagerName.anchor, "-f", path]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        do {
            try process.run()
            let data = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            let rawMessage = (String(data: data, encoding: .utf8) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if process.terminationStatus == 0 {
                return (true, false, rawMessage.isEmpty ? "The pf anchor passed syntax validation." : rawMessage)
            }
            let lower = rawMessage.lowercased()
            let syntax = lower.contains("syntax") || lower.contains("parse") || lower.contains("host") || lower.contains("address") || lower.contains("invalid")
            let message = compactPFMessage(rawMessage)
            return (false, syntax, message.isEmpty ? "pfctl rejected the anchor with exit status \(process.terminationStatus)." : message)
        } catch {
            return (false, false, "Could not run pfctl for a syntax check: \(error.localizedDescription).")
        }
    }

    private static func compactPFMessage(_ raw: String) -> String {
        let lines = raw.split(whereSeparator: \.isNewline).map(String.init)
        let useful = lines.filter {
            let lower = $0.lowercased()
            return lower.contains("could not parse") || lower.contains("syntax error") || lower.contains("invalid")
        }
        let selected = Array((useful.isEmpty ? lines : useful).prefix(4))
        let omitted = max(0, (useful.isEmpty ? lines.count : useful.count) - selected.count)
        var result = selected.joined(separator: " ")
        if omitted > 0 { result += " (\(omitted) more pfctl diagnostics omitted)" }
        return result
    }
}

enum PFManagerName {
    static let anchor = "puresnitch"
    static let path = "/etc/pf.anchors/puresnitch"
}

extension CLIRunner {
    static let restartAfterUpdateAdvice = "If FreeSnitch was updated recently, restart the Mac: macOS sometimes leaves an updated network extension without its XPC service until a restart, and nothing else clears it."

    static func launchdLine(_ disabled: Bool?) -> String {
        switch disabled {
        case true?: return "NO, launchd has the helper marked disabled (undo: sudo launchctl enable system/\(AppConstants.bundleIdHelper))"
        case false?: return "yes"
        case nil: return "unknown"
        }
    }

    /// One line for the extension as the helper reaches it.
    static func extensionLinkLine(_ link: ExtensionLinkStatus?, now: Date = Date()) -> String {
        guard let link else { return "unknown (the helper did not report it)" }
        guard link.reachable != false else {
            let since = link.unreachableFor(now: now).map { " for \(Int($0)) s" } ?? ""
            let problem = (link.problem ?? "no answer").trimmingCharacters(in: CharacterSet(charactersIn: ". "))
            var line = "NOT reachable\(since): \(problem)"
            if link.persistentlyUnreachable(now: now) { line += ". " + restartAfterUpdateAdvice }
            return line
        }
        guard link.reachable == true else { return "not checked yet" }
        var parts = ["reachable"]
        if let version = link.extensionVersion { parts.append("build \(version)") }
        if let instances = link.filterInstances { parts.append("\(instances) filter\(instances == 1 ? "" : "s") running") }
        if let inSync = link.policyInSync { parts.append(inSync ? "policy in sync" : "policy NOT in sync with the helper") }
        if link.failClosed == true {
            parts.append(link.onRecoveryList == true ? "fail-closed: ON RECOVERY LIST ONLY" : "fail-closed: on, policy in force")
        }
        if !link.helperDelivers { parts.append("checked now; the helper does not deliver policy") }
        return parts.joined(separator: ", ")
    }

    /// Signs that FreeSnitch was switched off or cut off behind the user's
    /// back: the helper marked disabled in launchd, or filters held on their
    /// recovery list.
    static func appendTamperFindings(findings: inout [DoctorFinding], status: HelperStatus?) {
        guard let status else { return }
        if status.launchdDisabled == true {
            findings.append(DoctorFinding(id: "helper_launchd", state: "problem",
                                          message: "launchd has the FreeSnitch helper marked disabled. It runs now, but it will not start at the next boot.",
                                          action: "Run `sudo launchctl enable system/\(AppConstants.bundleIdHelper)`, then rerun doctor.",
                                          exitCode: nil))
        }
        if let link = status.extensionLink, link.reachable == true, link.onRecoveryList == true {
            findings.append(DoctorFinding(id: "extension_fail_closed", state: "problem",
                                          message: "At least one filter is fail-closed on its recovery list: no current policy is in force, so only the recovery entries are allowed.",
                                          action: link.policyInSync == false
                                            ? "The helper is resending its policy; rerun doctor in a few seconds. If it persists, check the helper's log."
                                            : "Check that the helper is running and delivers policy, then rerun doctor.",
                                          exitCode: nil))
        }
    }
}
