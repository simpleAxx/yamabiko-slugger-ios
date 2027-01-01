import SwiftUI
import TsubasaCore
import UIKit
import YamabikoShared

struct ActivityView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme
    @State private var section = 0
    @State private var searchText = ""

    private var accent: Color {
        vpn.currentLine.accentColor(for: colorScheme)
    }

    private var filteredFlows: [FlowRecord] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return vpn.flows }
        return vpn.flows.filter {
            $0.host.lowercased().contains(q) || $0.addr.lowercased().contains(q) || $0.action.lowercased().contains(q) || $0.ruleTag.lowercased().contains(q)
        }
    }

    private var filteredErrors: [String] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return vpn.errorLogs }
        return vpn.errorLogs.filter { $0.lowercased().contains(q) }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                Picker("视图", selection: $section) {
                    Text("网络连接 (\(vpn.isConnectedOrConnecting ? vpn.flows.count : vpn.connectionLogs.count))").tag(0)
                    Text("错误 (\(vpn.errorLogs.count))").tag(1)
                }
                .pickerStyle(.segmented)
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(Color.ybBackground)

                if section == 0 {
                    flowsList
                } else {
                    errorsList
                }
            }
            .background(Color.ybBackground)
            .navigationTitle("连接")
            .navigationBarTitleDisplayMode(.large)
            .searchable(text: $searchText, prompt: section == 0 ? "搜索域名、地址或动作" : "筛选错误关键词")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    if section == 0 {
                        Menu {
                            Button {
                                Task { await vpn.refreshFlows() }
                            } label: {
                                Label("刷新连接", systemImage: "arrow.clockwise")
                            }
                            .disabled(!vpn.isConnectedOrConnecting)
                            Button(role: .destructive) {
                                vpn.clearConnectionLogs()
                            } label: {
                                Label("清空网络连接日志", systemImage: "trash")
                            }
                            .disabled(vpn.connectionLogs.isEmpty)
                        } label: {
                            Image(systemName: "ellipsis.circle")
                        }
                    } else {
                        Menu {
                            Button {
                                UIPasteboard.general.string = vpn.buildDiagnosticReportText()
                                vpn.showToast("已复制脱敏诊断报告", kind: .success)
                            } label: {
                                Label("复制脱敏诊断报告", systemImage: "doc.on.doc")
                            }
                            Button(role: .destructive) {
                                vpn.clearErrorLogs()
                            } label: {
                                Label("清空错误日志", systemImage: "trash")
                            }
                        } label: {
                            Image(systemName: "ellipsis.circle")
                        }
                    }
                }
            }
            .task(id: "\(vpn.isConnectedOrConnecting)-\(section)") {
                guard vpn.isConnectedOrConnecting, section == 0 else { return }
                while !Task.isCancelled {
                    await vpn.refreshFlows()
                    try? await Task.sleep(for: .seconds(2))
                }
            }
        }
    }

    private var flowsList: some View {
        List {
            if !vpn.isConnectedOrConnecting && vpn.connectionLogs.isEmpty {
                ContentUnavailableView(
                    "隧道未连接",
                    systemImage: "wifi.slash",
                    description: Text("连接后将自动刷新实时连接，连接日志会单独记录并保留。")
                )
            } else if !vpn.isConnectedOrConnecting {
                Section("历史网络连接日志 (\(vpn.connectionLogs.count))") {
                    ForEach(Array(vpn.connectionLogs.reversed().enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                            .swipeActions(edge: .trailing) {
                                Button(role: .destructive) {
                                    vpn.deleteLogLine(line, category: .connection)
                                } label: {
                                    Label("删除", systemImage: "trash")
                                }
                            }
                    }
                }
                .listRowBackground(Color.ybCard)
            } else if filteredFlows.isEmpty {
                ContentUnavailableView(
                    "暂无连接",
                    systemImage: "list.bullet.rectangle",
                    description: Text("当前没有活跃或最近的连接记录。")
                )
            } else {
                ForEach(filteredFlows) { flow in
                    let color = badgeColor(for: flow)
                    let subtitleParts: [String] = {
                        var items: [String] = []
                        if !flow.host.isEmpty { items.append(flow.addr) }
                        if !flow.isActive { items.append("已结束") }
                        return items
                    }()
                    HIGRow(
                        icon: badgeIcon(for: flow),
                        iconColor: color,
                        title: flow.host.isEmpty ? flow.addr : flow.host,
                        subtitle: subtitleParts.isEmpty ? nil : subtitleParts.joined(separator: " · ")
                    ) {
                        HStack(spacing: 6) {
                            HIGPill(text: badgeText(for: flow), color: color)
                            VStack(alignment: .trailing, spacing: 1) {
                                Text("↓ \(Formatters.bytes(flow.bytesDown))")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.primary)
                                Text("↑ \(Formatters.bytes(flow.bytesUp))")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    .listRowInsets(EdgeInsets(top: 6, leading: 14, bottom: 6, trailing: 14))
                }
            }
        }
        .yamabikoCompactList()
        .refreshable {
            await vpn.refreshFlows()
        }
    }

    private var errorsList: some View {
        List {
            if let last = vpn.lastDisconnectError, !last.isEmpty {
                Section {
                    HIGRow(
                        icon: "exclamationmark.triangle.fill",
                        iconColor: .ybDanger,
                        title: "最近一次 VPN 断开原因",
                        subtitle: last,
                        titleColor: .ybDanger
                    )
                }
                .listRowBackground(Color.ybCard)
            }

            Section("历史错误日志 (\(filteredErrors.count))") {
                if filteredErrors.isEmpty {
                    Text("暂无错误记录")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(Array(filteredErrors.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                            .swipeActions(edge: .trailing) {
                                Button(role: .destructive) {
                                    vpn.deleteLogLine(line, category: .error)
                                } label: {
                                    Label("删除", systemImage: "trash")
                                }
                            }
                    }
                }
            }
            .listRowBackground(Color.ybCard)
        }
        .yamabikoCompactList()
    }

    private func badgeText(for flow: FlowRecord) -> String {
        if flow.action.hasPrefix("lane:") { return "出口:\(String(flow.action.dropFirst(5)))" }
        switch flow.action {
        case "mesh": return "组网"
        case "mitm": return "MitM"
        case "rewrite": return flow.ruleTag.isEmpty ? "重写" : "重写:\(flow.ruleTag)"
        case "direct": return "直连"
        case "block": return "拦截"
        default: return "代理"
        }
    }

    private func badgeIcon(for flow: FlowRecord) -> String {
        if flow.action.hasPrefix("lane:") { return "arrow.triangle.branch" }
        switch flow.action {
        case "mesh": return "network"
        case "mitm": return "lock.open"
        case "rewrite": return "wand.and.stars"
        case "direct": return "arrow.right"
        case "block": return "hand.raised.fill"
        default: return "arrow.up.right"
        }
    }

    private func badgeColor(for flow: FlowRecord) -> Color {
        if flow.action.hasPrefix("lane:") { return .ybTeal }
        switch flow.action {
        case "mesh": return .ybTeal
        case "mitm": return .ybViolet
        case "rewrite": return .ybWarning
        case "direct": return .ybSuccess
        case "block": return .ybDanger
        default: return accent
        }
    }
}

/// Core runtime logs detail view pushed exclusively from Settings (no upload button inside).
struct LogsDetailView: View {
    @Environment(VPNManager.self) private var vpn
    @State private var searchText = ""

    private var filteredLogs: [String] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return vpn.logs }
        return vpn.logs.filter { $0.lowercased().contains(q) }
    }

    var body: some View {
        ScrollView {
            if filteredLogs.isEmpty {
                VStack(spacing: 8) {
                    Text(vpn.isConnectedOrConnecting ? "暂无新日志…" : "暂无历史日志。连接 VPN 后将自动同步核心日志，并保留在此页。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    if let ipcErr = vpn.ipcError, !ipcErr.isEmpty {
                        Text(ipcErr)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.ybDanger)
                            .multilineTextAlignment(.center)
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(32)
            } else {
                Text(filteredLogs.joined(separator: "\n"))
                    .font(.system(.caption2, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .background(
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .fill(Color.ybCard)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .strokeBorder(Color.ybBorder, lineWidth: 0.5)
                    )
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
            }
        }
        .background(Color.ybBackground)
        .searchable(text: $searchText, prompt: "筛选日志关键词")
        .navigationTitle("VPN 系统日志")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    Task { await vpn.refreshLogs() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .disabled(!vpn.isConnectedOrConnecting)

                Button {
                    UIPasteboard.general.string = vpn.logs.joined(separator: "\n")
                    vpn.showToast("已复制全部日志", kind: .success)
                } label: {
                    Image(systemName: "doc.on.doc")
                }
                .disabled(vpn.logs.isEmpty)

                Button(role: .destructive) {
                    vpn.clearCoreLogs()
                } label: {
                    Image(systemName: "trash")
                }
                .disabled(vpn.logs.isEmpty)
            }
        }
        .refreshable {
            await vpn.refreshLogs()
        }
        .task(id: vpn.isConnectedOrConnecting) {
            guard vpn.isConnectedOrConnecting else { return }
            while !Task.isCancelled {
                await vpn.refreshLogs()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }
}
