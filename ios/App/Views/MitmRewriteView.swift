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
        Form {
            Section {
                Toggle("启用 HTTPS 解密 (MitM)", isOn: $vpn.config.mitm.enabled)
                    .onChange(of: vpn.config.mitm.enabled) { _, _ in vpn.saveConfigPublic() }
                Toggle("忽略上游服务器证书校验", isOn: $vpn.config.mitm.skipVerify)
                    .onChange(of: vpn.config.mitm.skipVerify) { _, _ in vpn.saveConfigPublic() }
            } header: {
                Text("HTTPS 解密 (MitM)")
            } footer: {
                Text("基于纯 Swift CryptoKit + Network.framework，仅解密下方白名单中的域名，其余 TLS 流量完全透传。修改后重连 VPN 生效。")
            }

            Section {
                if vpn.config.mitm.hasCA {
                    VStack(alignment: .leading, spacing: 4) {
                        Label("根证书已就绪", systemImage: "checkmark.seal.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.green)
                        if !vpn.config.mitm.caFingerprint.isEmpty {
                            Text("SHA256: \(String(vpn.config.mitm.caFingerprint.prefix(24)))…")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }
                } else {
                    Text("尚未生成 MitM 根证书，点击下方按钮可自动生成并通过 Safari 安装到本机。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                Button {
                    installingCA = true
                    Task {
                        await vpn.installMitMCAInSafari()
                        installingCA = false
                    }
                } label: {
                    HStack(spacing: 8) {
                        if installingCA { ProgressView() } else { Image(systemName: "arrow.down.circle.fill") }
                        Text(installingCA ? "正在启动安装…" : "一键安装根证书到本机（Safari）")
                            .fontWeight(.semibold)
                    }
                    .foregroundStyle(accent)
                }
                .disabled(installingCA || generatingCA)

                Button {
                    if let url = URL(string: UIApplication.openSettingsURLString) {
                        UIApplication.shared.open(url)
                    }
                } label: {
                    Label("打开系统设置（安装并信任描述文件）", systemImage: "gear")
                }

                if vpn.config.mitm.hasCA {
                    if let mcURL = vpn.buildMitMMobileConfigURL() {
                        ShareLink(item: mcURL) {
                            Label("导出描述文件 (.mobileconfig)", systemImage: "square.and.arrow.up")
                        }
                    }
                    if let pemURL = vpn.buildMitMCertPEMURL() {
                        ShareLink(item: pemURL) {
                            Label("导出根证书 (.pem)", systemImage: "doc.badge.arrow.up")
                        }
                    }
                }

                Button {
                    generatingCA = true
                    Task {
                        await vpn.generateMitMCA()
                        generatingCA = false
                    }
                } label: {
                    HStack {
                        if generatingCA { ProgressView() }
                        Text(vpn.config.mitm.hasCA ? "重新生成根证书" : "仅生成新的根证书")
                    }
                }
                .disabled(generatingCA || installingCA)
            } header: {
                Text("根证书 (CA)")
            } footer: {
                Text("安装步骤：① 一键安装并在 Safari 弹窗点击「允许」 → ② 系统设置 > 已下载描述文件 > 安装 → ③ 通用 > 关于本机 > 证书信任设置 > 开启「Yamabiko MitM Root CA」完全信任。")
            }

            Section {
                ForEach(vpn.config.mitm.hostnames, id: \.self) { host in
                    Text(host)
                        .font(.subheadline.monospaced())
                        .swipeActions {
                            Button(role: .destructive) {
                                vpn.config.mitm.hostnames.removeAll { $0 == host }
                                vpn.saveConfigPublic()
                            } label: {
                                Label("删除", systemImage: "trash")
                            }
                        }
                }
                HStack {
                    TextField("*.example.com 或 -exclude.example.com", text: $newHostname)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .onSubmit { addHostname() }
                    Button("添加") { addHostname() }
                        .buttonStyle(.borderless)
                        .disabled(newHostname.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            } header: {
                Text("解密域名白名单 (\(vpn.config.mitm.hostnames.count))")
            } footer: {
                Text("支持 *.domain.com 通配、.domain.com 后缀匹配，以及 -sub.domain.com 排除（排除优先）。")
            }

            Section {
                ForEach($vpn.config.mitm.rewrites) { $item in
                    HStack(spacing: 10) {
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
                                    .font(.caption.monospaced())
                                    .foregroundStyle(item.enabled ? .primary : .secondary)
                                    .lineLimit(1)
                                HStack(spacing: 6) {
                                    Text(item.kind.title)
                                        .font(.caption2.weight(.semibold))
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1)
                                        .background(Color(uiColor: .tertiarySystemGroupedBackground))
                                        .clipShape(Capsule())
                                    if !item.replacement.isEmpty {
                                        Text(item.replacement)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                }
                            }
                            Spacer()
                        }
                        .buttonStyle(.plain)
                    }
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

                Button {
                    showingAddRewrite = true
                } label: {
                    Label("添加重写规则", systemImage: "plus.circle")
                }

                Button {
                    if let text = UIPasteboard.general.string, !text.isEmpty {
                        let parsed = RulePresetImporter.parseRewriteLines(text)
                        if parsed.isEmpty {
                            vpn.showToast("剪贴板未解析出有效重写规则")
                        } else {
                            vpn.config.mitm.rewrites.append(contentsOf: parsed)
                            vpn.saveConfigPublic()
                            vpn.showToast("已导入 \(parsed.count) 条 URL 重写规则")
                        }
                    } else {
                        vpn.showToast("剪贴板为空")
                    }
                } label: {
                    Label("从剪贴板批量导入重写规则", systemImage: "doc.on.clipboard")
                }
            } header: {
                Text("URL 重写与请求拦截 (\(vpn.config.mitm.rewrites.count))")
            } footer: {
                Text("明文 HTTP 直接生效；HTTPS 需开启上方 MitM 并信任根证书。支持全部 10 种动作：reject / reject-200 / reject-img / reject-dict / reject-array / 302 / 307 / url / header-replace / header-del。")
            }
        }
        .navigationTitle("HTTPS 解密与重写")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if vpn.isConnectedOrConnecting {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("应用并重连") {
                        Task { await vpn.reconnect() }
                    }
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
            }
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
