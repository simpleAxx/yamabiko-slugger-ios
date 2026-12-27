// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation
import SwiftUI
import TsubasaCore

#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

// MARK: - Shared Mesh Control IPC / HTTP DTOs (macOS Daemon & iOS PacketTunnelProvider)

public struct MeshNewRequest: Codable, Sendable {
    public var name: String
    public init(name: String) { self.name = name }
}

public struct MeshNewResponse: Codable, Sendable {
    public var ok: Bool
    public var key: String
    public var status: MeshStatusSnapshot
    public init(ok: Bool = true, key: String, status: MeshStatusSnapshot) {
        self.ok = ok
        self.key = key
        self.status = status
    }
}

public struct MeshJoinRequest: Codable, Sendable {
    public var line: String
    public var name: String
    public init(line: String, name: String = "") {
        self.line = line
        self.name = name
    }
}

public struct MeshLeaveRequest: Codable, Sendable {
    public var sharedID: String?
    public init(sharedID: String? = nil) { self.sharedID = sharedID }
}

public struct MeshExitRequest: Codable, Sendable {
    public var exit: String
    public init(exit: String) { self.exit = exit }
}

public struct MeshFindRequest: Codable, Sendable {
    public var enabled: Bool
    public init(enabled: Bool) { self.enabled = enabled }
}

public struct MeshAskResponse: Codable, Sendable {
    public var ok: Bool
    public var answer: MeshAnswer
    public var status: MeshStatusSnapshot
    public init(ok: Bool = true, answer: MeshAnswer, status: MeshStatusSnapshot) {
        self.ok = ok
        self.answer = answer
        self.status = status
    }
}

public struct MeshRemoteRequest: Codable, Sendable {
    public var node: String
    /// `"inspect"` | `"update"` | `"set"` | `"restart"`
    public var action: String
    public var settings: [String: String?]?

    public init(node: String, action: String, settings: [String: String?]? = nil) {
        self.node = node
        self.action = action
        self.settings = settings
    }
}

public struct MeshRemoteResponse: Codable, Sendable {
    public var ok: Bool
    public var inspect: RemoteNodeInspectSnapshot?
    public var trial: RemoteTrialResult?
    public var error: String?

    public init(
        ok: Bool = true,
        inspect: RemoteNodeInspectSnapshot? = nil,
        trial: RemoteTrialResult? = nil,
        error: String? = nil
    ) {
        self.ok = ok
        self.inspect = inspect
        self.trial = trial
        self.error = error
    }
}

/// Envelope used for iOS `NEPacketTunnelProvider` `sendProviderMessage` Mesh IPC.
public struct MeshIPCRequest: Codable, Sendable {
    public var op: String // "status" | "new" | "join" | "leave" | "ask" | "exit" | "find" | "remote"
    public var name: String?
    public var line: String?
    public var sharedID: String?
    public var ask: MeshAsk?
    public var exit: String?
    public var findEnabled: Bool?
    public var remote: MeshRemoteRequest?

    public init(
        op: String,
        name: String? = nil,
        line: String? = nil,
        sharedID: String? = nil,
        ask: MeshAsk? = nil,
        exit: String? = nil,
        findEnabled: Bool? = nil,
        remote: MeshRemoteRequest? = nil
    ) {
        self.op = op
        self.name = name
        self.line = line
        self.sharedID = sharedID
        self.ask = ask
        self.exit = exit
        self.findEnabled = findEnabled
        self.remote = remote
    }
}

// MARK: - Exit Route Options (`Direct`, `NAME.internal`, `BY>NAME.internal`)

public struct MeshExitOption: Identifiable, Hashable, Sendable {
    public var id: String { spec }
    public let spec: String       // "" | "tokyo.internal" | "hk>tokyo.internal"
    public let title: String
    public let subtitle: String
    public let rttMs: Double?

    public init(spec: String, title: String, subtitle: String, rttMs: Double? = nil) {
        self.spec = spec
        self.title = title
        self.subtitle = subtitle
        self.rttMs = rttMs
    }

    public static func buildOptions(from status: MeshStatusSnapshot) -> [MeshExitOption] {
        var out: [MeshExitOption] = [
            MeshExitOption(spec: "", title: "直连 (Direct)", subtitle: "仅访问组网内机器，公网流量走本地网络", rttMs: nil)
        ]
        let allPeers = status.nodes.filter { !$0.isSelf && !$0.isRevoked }
            + status.shared.flatMap(\.peers).filter { !$0.isRevoked }
        let exits = allPeers.filter { $0.canExit || $0.only.contains(where: { $0.what == meshAnywhere }) }
        let relays = status.nodes.filter { !$0.isSelf && !$0.isRevoked && $0.canRelay }

        for ex in exits {
            let directSpec = "\(ex.name).internal"
            out.append(MeshExitOption(
                spec: directSpec,
                title: directSpec,
                subtitle: ex.online ? (ex.direct ? "自动直连" : "自动中继\(ex.viaRelay.map { " · via \($0)" } ?? "")") : "离线",
                rttMs: ex.rttMs > 0 ? ex.rttMs : nil
            ))
            for rel in relays where rel.id != ex.id && rel.online {
                let hop2 = rel.links.first { $0.to == ex.id && !$0.via }
                let combinedRTT: Double? = (rel.rttMs > 0 && (hop2?.rttMs ?? 0) > 0) ? (rel.rttMs + (hop2?.rttMs ?? 0)) : nil
                let spec = "\(rel.name)>\(ex.name).internal"
                out.append(MeshExitOption(
                    spec: spec,
                    title: spec,
                    subtitle: "经 \(rel.name) 盲中继出站（端到端加密）",
                    rttMs: combinedRTT
                ))
            }
        }
        return out
    }
}

// MARK: - Native CoreImage QR Code Generator (macOS + iOS, Level M, supports <=331B lines)

public enum MeshQRCodeRenderer {
    /// Generates a crisp nearest-neighbor QR code `CGImage` (Level M error correction, v1–v13, up to 331 bytes).
    public static func makeCGImage(from text: String, scale: CGFloat = 8.0) -> CGImage? {
        guard !text.isEmpty, let data = text.data(using: .utf8) else { return nil }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = data
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let transformed = output.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        let ctx = CIContext(options: [.useSoftwareRenderer: false])
        return ctx.createCGImage(transformed, from: transformed.extent)
    }

    @ViewBuilder
    public static func qrView(for text: String, size: CGFloat = 180) -> some View {
        if let cg = makeCGImage(from: text, scale: 10.0) {
            #if os(macOS)
            Image(nsImage: NSImage(cgImage: cg, size: NSSize(width: size, height: size)))
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .frame(width: size, height: size)
                .padding(12)
                .background(Color.white, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            #elseif os(iOS)
            Image(uiImage: UIImage(cgImage: cg))
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .frame(width: size, height: size)
                .padding(12)
                .background(Color.white, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            #endif
        } else {
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color.secondary.opacity(0.12))
                .frame(width: size, height: size)
                .overlay {
                    Image(systemName: "qrcode")
                        .font(.largeTitle)
                        .foregroundStyle(.secondary)
                }
        }
    }
}

// MARK: - Cross-Platform Clipboard Helper

public enum MeshClipboard {
    public static func copy(_ text: String) {
        #if os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #elseif os(iOS)
        UIPasteboard.general.string = text
        #endif
    }

    public static func paste() -> String? {
        #if os(macOS)
        return NSPasteboard.general.string(forType: .string)
        #elseif os(iOS)
        return UIPasteboard.general.string
        #endif
    }
}
