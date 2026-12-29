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

    private var filteredLogs: [String] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return vpn.logs }
        return vpn.logs.filter { $0.lowercased().contains(q) }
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
                    Text("连接 (\(vpn.flows.count))").tag(0)
                    Text("日志 (\(vpn.logs.count))").tag(1)
                    Text("错误 (\(vpn.errorLogs.count))").tag(2)
                }
                .pickerStyle(.segmented)
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .background(Color(uiColor: .systemGroupedBackground))

                if section == 0 {
                    flowsList
                } else if section == 1 {
                    logsList
                } else {
                    errorsList
                }
            }
            .background(Color(uiColor: .systemGroupedBackground))
            .navigationTitle("连接与日志")
            .navigationBarTitleDisplayMode(.large)
            .searchable(text: $searchText, prompt: section == 0 ? "搜索域名、地址或动作" : "筛选关键词")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    if section == 0 {
                        Button {
                            Task { await vpn.refreshFlows() }
                        } label: {
                            Image(systemName: "arrow.clockwise")
                        }
                        .disabled(!vpn.isConnectedOrConnecting)
                    } else if section == 1 {
                        HStack(spacing: 12) {
                            Button {
                                Task { await vpn.refreshLogs() }
                            } label: {
                                Image(systemName: "arrow.clockwise")
                            }
                            .disabled(!vpn.isConnectedOrConnecting)

                            Menu {
                                Button {
                                    UIPasteboard.general.string = vpn.logs.joined(separator: "\n")
                                    vpn.showToast("已复制全部日志")
                                } label: {
                                    Label("复制全部日志", systemImage: "doc.on.doc")
                                }
                            } label: {
                                Image(systemName: "ellipsis.circle")
                            }
                        }
                    } else {
                        Menu {
                            Button {
                                UIPasteboard.general.string = vpn.buildDiagnosticReportText()
                                vpn.showToast("已复制脱敏诊断报告")
                            } label: {
                                Label("复制脱敏诊断报告", systemImage: "doc.on.doc")
                            }
                            Button(role: .destructive) {
                                vpn.errorLogs.removeAll()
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
                guard vpn.isConnectedOrConnecting else { return }
                while !Task.isCancelled {
                    if section == 0 {
                        await vpn.refreshFlows()
                    } else if section == 1 {
                        await vpn.refreshLogs()
                    }
                    try? await Task.sleep(for: .seconds(2))
                }
            }
        }
    }

    private var flowsList: some View {
        List {
            if !vpn.isConnectedOrConnecting {
                ContentUnavailableView(
                    "隧道未连接",
                    systemImage: "wifi.slash",
                    description: Text("连接后将自动刷新实时连接。")
                )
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
                        HStack(spacing: 8) {
                            HIGPill(text: badgeText(for: flow), color: color)
                            VStack(alignment: .trailing, spacing: 1) {
                                Text("↓ \(Formatters.bytes(flow.bytesDown))")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.primary)
                                Text("↑ \(Formatters.bytes(flow.bytesUp))")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable {
            await vpn.refreshFlows()
        }
    }

    private var logsList: some View {
        ScrollView {
            if filteredLogs.isEmpty {
                VStack(spacing: 8) {
                    Text(vpn.isConnectedOrConnecting ? "暂无新日志…" : "连接 VPN 后将自动同步核心日志。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    if let ipcErr = vpn.ipcError, !ipcErr.isEmpty {
                        Text(ipcErr)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.red)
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
                    .padding(14)
                    .background(
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .fill(Color(uiColor: .secondarySystemGroupedBackground))
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .strokeBorder(Color(uiColor: .separator).opacity(0.22), lineWidth: 0.5)
                    )
                    .padding(.horizontal, 16)
                    .padding(.top, 4)
                    .padding(.bottom, 20)
            }
        }
        .refreshable {
            await vpn.refreshLogs()
        }
        .background(Color(uiColor: .systemGroupedBackground))
    }

    private var errorsList: some View {
        List {
            Section {
                HIGActionRow(
                    title: vpn.uploadingLogs ? "正在上传…" : "上传脱敏错误日志",
                    icon: "icloud.and.arrow.up",
                    iconColor: .blue,
                    isLoading: vpn.uploadingLogs
                ) {
                    Task { await vpn.uploadErrorLogs() }
                }
                .disabled(vpn.uploadingLogs || vpn.config.errorUploadURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                if let reportURL = vpn.buildDiagnosticReportURL() {
                    ShareLink(item: reportURL) {
                        HIGRow(
                            icon: "square.and.arrow.up",
                            iconColor: .indigo,
                            title: "导出诊断报告 (.txt)"
                        ) {
                            Image(systemName: "chevron.right")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(.tertiary)
                        }
                    }
                }

                if let last = vpn.lastDisconnectError, !last.isEmpty {
                    HIGRow(
                        icon: "exclamationmark.triangle.fill",
                        iconColor: .red,
                        title: "最近一次 VPN 断开原因",
                        subtitle: last,
                        titleColor: .red
                    )
                }
            } footer: {
                Text("上传或导出前会自动脱敏所有密码与私钥。")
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
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
    }

    private func badgeText(for flow: FlowRecord) -> String {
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
        switch flow.action {
        case "mesh": return .cyan
        case "mitm": return .purple
        case "rewrite": return .orange
        case "direct": return .green
        case "block": return .red
        default: return accent
        }
    }
}
