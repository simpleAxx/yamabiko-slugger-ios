import SwiftUI
import UIKit
import YamabikoShared

struct MitmRewriteView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme
    @State private var newHostname = ""
    @State private var showingAddRewrite = false
    @State private var editingRewrite: RewriteRuleItem?
    @State private var generatingCA = false
    @State private var installingCA = false

    private var accent: Color {
        vpn.currentLine.accentColor(for: colorScheme)
    }

    var body: some View {
        @Bindable var vpn = vpn
        List {
            Section {
                HStack(spacing: 12) {
                    HIGIconBadge(systemName: "lock.rotation", color: .ybSuccess)
                    Toggle("启用 HTTPS 解密 (MitM)", isOn: $vpn.config.mitm.enabled)
                        .onChange(of: vpn.config.mitm.enabled) { _, _ in vpn.saveConfigPublic() }
                        .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }
                }
                .frame(minHeight: 30)

                HStack(spacing: 12) {
                    HIGIconBadge(systemName: "checkmark.shield", color: .ybWarning)
                    Toggle("忽略上游服务器证书校验", isOn: $vpn.config.mitm.skipVerify)
                        .onChange(of: vpn.config.mitm.skipVerify) { _, _ in vpn.saveConfigPublic() }
                        .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }
                }
                .frame(minHeight: 30)
            } header: {
                Text("HTTPS 解密 (MitM)")
            } footer: {
                Text("基于纯 Swift CryptoKit + Network.framework，仅解密下方白名单中的域名，其余 TLS 流量完全透传。手动修改与保存只保存配置，不会自动重连；修改本页内容后点右上角「应用并重连」生效。")
            }
            .listRowBackground(Color.ybCard)

            Section {
                if vpn.config.mitm.hasCA {
                    HIGRow(
                        icon: "checkmark.seal.fill",
                        iconColor: .ybSuccess,
                        title: "根证书已就绪",
                        subtitle: vpn.config.mitm.caFingerprint.isEmpty
                            ? nil
                            : "SHA256: \(String(vpn.config.mitm.caFingerprint.prefix(24)))…"
                    )
                } else {
                    HIGRow(
                        icon: "exclamationmark.shield",
                        iconColor: .ybWarning,
                        title: "尚未生成根证书",
                        subtitle: "点击下方按钮自动生成并通过 Safari 安装"
                    )
                }

                HIGActionRow(
                    title: installingCA ? "正在启动安装…" : "一键安装根证书（Safari）",
                    icon: "arrow.down.circle.fill",
                    iconColor: accent,
                    isLoading: installingCA
                ) {
                    installingCA = true
                    Task {
                        await vpn.installMitMCAInSafari()
                        installingCA = false
                    }
                }
                .disabled(installingCA || generatingCA)

                HIGActionRow(
                    title: "打开系统设置",
                    subtitle: "安装描述文件并开启完全信任",
                    icon: "gear",
                    iconColor: .ybSlate,
                    showChevron: true
                ) {
                    if let url = URL(string: UIApplication.openSettingsURLString) {
                        UIApplication.shared.open(url)
                    }
                }

                if vpn.config.mitm.hasCA {
                    if let mcURL = vpn.buildMitMMobileConfigURL() {
                        ShareLink(item: mcURL) {
                            HIGRow(
                                icon: "square.and.arrow.up",
                                iconColor: .ybInfo,
                                title: "导出描述文件 (.mobileconfig)"
                            ) {
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(.tertiary)
                            }
                        }
                    }
                    if let pemURL = vpn.buildMitMCertPEMURL() {
                        ShareLink(item: pemURL) {
                            HIGRow(
                                icon: "doc.badge.arrow.up",
                                iconColor: .ybViolet,
                                title: "导出根证书 (.pem)"
                            ) {
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(.tertiary)
                            }
                        }
                    }
                }

                HIGActionRow(
                    title: vpn.config.mitm.hasCA ? "重新生成根证书" : "仅生成新的根证书",
                    icon: "arrow.triangle.2.circlepath",
                    iconColor: .ybTeal,
                    isLoading: generatingCA
                ) {
                    generatingCA = true
                    Task {
                        await vpn.generateMitMCA()
                        generatingCA = false
                    }
                }
                .disabled(generatingCA || installingCA)
            } header: {
                Text("根证书 (CA)")
            } footer: {
                Text("安装步骤：① 一键安装并在 Safari 弹窗点击「允许」 → ② 系统设置 > 已下载描述文件 > 安装 → ③ 通用 > 关于本机 > 证书信任设置 > 开启「Yamabiko MitM Root CA」完全信任。")
            }
            .listRowBackground(Color.ybCard)

            Section {
                ForEach(vpn.config.mitm.hostnames, id: \.self) { host in
                    HIGRow(icon: "globe", iconColor: .ybSuccess, title: host)
                        .swipeActions {
                            Button(role: .destructive) {
                                vpn.config.mitm.hostnames.removeAll { $0 == host }
                                vpn.saveConfigPublic()
                            } label: {
                                Label("删除", systemImage: "trash")
                            }
                        }
                }
                HIGTextFieldRow(icon: "plus.circle.fill", iconColor: .ybSuccess) {
                    HStack(spacing: 8) {
                        TextField("*.example.com 或 -exclude.example.com", text: $newHostname)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .onSubmit { addHostname() }
                        Button("添加") { addHostname() }
                            .buttonStyle(.borderless)
                            .fontWeight(.semibold)
                            .disabled(newHostname.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            } header: {
                Text("解密域名白名单 (\(vpn.config.mitm.hostnames.count))")
            } footer: {
                Text("支持 *.domain.com 通配、.domain.com 后缀匹配，以及 -sub.domain.com 排除（排除优先）。")
            }
            .listRowBackground(Color.ybCard)

            Section {
                ForEach($vpn.config.mitm.rewrites) { $item in
                    HStack(spacing: 12) {
                        Toggle("", isOn: Binding(
                            get: { item.enabled },
                            set: { val in
                                item.enabled = val
                                vpn.saveConfigPublic()
                            }
                        ))
                        .labelsHidden()
                        .fixedSize()

                        Button {
                            editingRewrite = item
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.pattern)
                                    .font(.subheadline.monospacedDigit())
                                    .foregroundStyle(item.enabled ? .primary : .secondary)
                                    .lineLimit(1)
                                HStack(spacing: 6) {
                                    HIGPill(text: item.kind.title, color: .ybWarning)
                                    if !item.replacement.isEmpty {
                                        Text(item.replacement)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                }
                            }
                            .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }
                            Spacer(minLength: 4)
                        }
                        .buttonStyle(.plain)
                    }
                    .frame(minHeight: 30)
                    .swipeActions {
                        Button(role: .destructive) {
                            let tid = item.id
                            vpn.config.mitm.rewrites.removeAll { $0.id == tid }
                            vpn.saveConfigPublic()
                        } label: {
                            Label("删除", systemImage: "trash")
                        }
                    }
                }

                HIGActionRow(
                    title: "添加重写规则",
                    icon: "plus.circle",
                    iconColor: .ybWarning
                ) {
                    showingAddRewrite = true
                }

                HIGActionRow(
                    title: "从剪贴板批量导入重写规则",
                    icon: "doc.on.clipboard",
                    iconColor: .ybInfo
                ) {
                    if let text = UIPasteboard.general.string, !text.isEmpty {
                        Task { await vpn.importFromClipboard(text, context: .mitm) }
                    } else {
                        vpn.showToast("剪贴板为空", kind: .warning)
                    }
                }
            } header: {
                Text("URL 重写与请求拦截 (\(vpn.config.mitm.rewrites.count))")
            } footer: {
                Text("明文 HTTP 直接生效；HTTPS 需开启上方 MitM 并信任根证书。支持全部 10 种动作：reject / reject-200 / reject-img / reject-dict / reject-array / 302 / 307 / url / header-replace / header-del。")
            }
            .listRowBackground(Color.ybCard)
        }
        .yamabikoCompactList()
        .navigationTitle("HTTPS 解密与重写")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if vpn.isConnectedOrConnecting {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("应用并重连") {
                        Task { await vpn.reconnect() }
                    }
                    .font(.subheadline)
                    .disabled(!vpn.hasPendingMitMChanges || vpn.isBusy)
                }
            }
        }
        .sheet(isPresented: $showingAddRewrite) {
            RewriteEditorSheet(existing: nil) { item in
                vpn.config.mitm.rewrites.append(item)
                vpn.saveConfigPublic()
            }
        }
        .sheet(item: $editingRewrite) { item in
            RewriteEditorSheet(existing: item) { updated in
                if let idx = vpn.config.mitm.rewrites.firstIndex(where: { $0.id == updated.id }) {
                    vpn.config.mitm.rewrites[idx] = updated
                    vpn.saveConfigPublic()
                }
            }
        }
    }

    private func addHostname() {
        let h = newHostname.trimmingCharacters(in: .whitespacesAndNewlines)
        if !h.isEmpty && !vpn.config.mitm.hostnames.contains(h) {
            vpn.config.mitm.hostnames.append(h)
            newHostname = ""
            vpn.saveConfigPublic()
        }
    }
}

private struct RewriteEditorSheet: View {
    let existing: RewriteRuleItem?
    let onSave: (RewriteRuleItem) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var pattern = ""
    @State private var replacement = ""
    @State private var kind: RewriteKind = .rejectDict

    var body: some View {
        NavigationStack {
            Form {
                Section("匹配正则 (URL)") {
                    TextField("^https://ad\\.example\\.com/.*", text: $pattern)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.footnote, design: .monospaced))
                }
                .listRowBackground(Color.ybCard)
                Section("动作") {
                    Picker("类型", selection: $kind) {
                        ForEach(RewriteKind.allCases) { k in
                            Text(k.title).tag(k)
                        }
                    }
                    if kind.needsReplacement {
                        TextField(kind.replacementPlaceholder, text: $replacement)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.system(.footnote, design: .monospaced))
                    }
                }
                .listRowBackground(Color.ybCard)
            }
            .yamabikoCompactList()
            .navigationTitle(existing == nil ? "添加重写规则" : "编辑重写规则")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        let p = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !p.isEmpty else { return }
                        onSave(RewriteRuleItem(
                            id: existing?.id ?? UUID(),
                            enabled: existing?.enabled ?? true,
                            pattern: p,
                            replacement: kind.needsReplacement ? replacement : "",
                            kind: kind
                        ))
                        dismiss()
                    }
                    .disabled(pattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .onAppear {
                if let existing {
                    pattern = existing.pattern
                    replacement = existing.replacement
                    kind = existing.kind
                }
            }
        }
    }
}
