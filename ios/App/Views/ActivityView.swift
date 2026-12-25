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

                if section == 0 {
                    flowsList
                } else if section == 1 {
                    logsList
                } else {
                    errorsList
                }
            }
            .navigationTitle("连接与日志")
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
                                Task { await vpn.uploadErrorLogs() }
                            } label: {
                                Label("上传错误日志", systemImage: "icloud.and.arrow.up")
                            }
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
                Text("隧道未连接，连接后将自动刷新实时连接。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else if filteredFlows.isEmpty {
                Text("暂无活跃或最近连接。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(filteredFlows) { flow in
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(flow.host.isEmpty ? flow.addr : flow.host)
                                .font(.subheadline.weight(.medium))
                                .lineLimit(1)
                            HStack(spacing: 6) {
                                Text(badgeText(for: flow))
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(badgeColor(for: flow).opacity(0.16))
                                    .foregroundStyle(badgeColor(for: flow))
                                    .clipShape(Capsule())
                                if !flow.host.isEmpty {
                                    Text(flow.addr)
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                                if !flow.isActive {
                                    Text("已结束")
                                        .font(.caption2)
                                        .foregroundStyle(.tertiary)
                                }
                            }
                        }
                        Spacer()
                        VStack(alignment: .trailing, spacing: 2) {
                            Text("↓ \(Formatters.bytes(flow.bytesDown))")
                                .font(.caption.monospacedDigit())
                            Text("↑ \(Formatters.bytes(flow.bytesUp))")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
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
                .padding(32)
            } else {
                Text(filteredLogs.joined(separator: "\n"))
                    .font(.system(.caption2, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(14)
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
                Button {
                    Task { await vpn.uploadErrorLogs() }
                } label: {
                    HStack {
                        if vpn.uploadingLogs { ProgressView() } else { Image(systemName: "icloud.and.arrow.up") }
                        Text(vpn.uploadingLogs ? "正在上传…" : "上传脱敏错误日志")
                    }
                }
                .disabled(vpn.uploadingLogs || vpn.config.errorUploadURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                if let reportURL = vpn.buildDiagnosticReportURL() {
                    ShareLink(item: reportURL) {
                        Label("导出 / 分享诊断报告 (.txt)", systemImage: "square.and.arrow.up")
                    }
                }

                if let last = vpn.lastDisconnectError, !last.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("最近一次 VPN 断开原因")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.red)
                        Text(last)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                    }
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
    }

    private func badgeText(for flow: FlowRecord) -> String {
        switch flow.action {
        case "mitm": return "MitM"
        case "rewrite": return flow.ruleTag.isEmpty ? "重写" : "重写:\(flow.ruleTag)"
        case "direct": return "直连"
        default: return "代理"
        }
    }

    private func badgeColor(for flow: FlowRecord) -> Color {
        switch flow.action {
        case "mitm": return .purple
        case "rewrite": return .orange
        case "direct": return .green
        default: return accent
        }
    }
}
