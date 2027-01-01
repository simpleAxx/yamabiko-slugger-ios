import SwiftUI
import UIKit
import YamabikoShared

struct ModulesView: View {
    @Environment(VPNManager.self) private var vpn
    @State private var moduleURL = ""
    @State private var installing = false
    @State private var refreshing = false
    @State private var inspectingModule: YamabikoModule?

    private var needsMitMWarn: Bool {
        let anyMitM = vpn.config.modules.contains { $0.enabled && (!$0.mitmHostnames.isEmpty || !$0.bodyRewrites.isEmpty || !$0.scripts.isEmpty) }
        return anyMitM && (!vpn.config.mitm.enabled || !vpn.config.mitm.hasCA)
    }

    var body: some View {
        List {
            if needsMitMWarn {
                Section {
                    NavigationLink {
                        MitmRewriteView()
                    } label: {
                        HIGRow(
                            icon: "exclamationmark.triangle.fill",
                            iconColor: .ybWarning,
                            title: "需要开启 HTTPS 解密",
                            subtitle: "请开启 MitM 并安装信任根证书"
                        )
                    }
                }
                .listRowBackground(Color.ybCard)
            }

            Section {
                HIGTextFieldRow(icon: "link", iconColor: .ybViolet) {
                    TextField("https://.../module.sgmodule", text: $moduleURL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.done)
                }

                HIGActionRow(
                    title: installing ? "正在安装…" : "从 URL 安装模块",
                    icon: "square.and.arrow.down",
                    iconColor: .ybViolet,
                    isLoading: installing
                ) {
                    let target = moduleURL.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !target.isEmpty else { return }
                    installing = true
                    Task {
                        await vpn.importModuleFromURL(target, deferReconnect: true)
                        installing = false
                        moduleURL = ""
                    }
                }
                .disabled(installing || moduleURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                HIGActionRow(
                    title: "从剪贴板导入模块",
                    icon: "doc.on.clipboard",
                    iconColor: .ybInfo
                ) {
                    if let clip = UIPasteboard.general.string, !clip.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        installing = true
                        Task {
                            await vpn.importFromClipboard(clip, context: .modules)
                            installing = false
                        }
                    } else {
                        vpn.showToast("剪贴板为空", kind: .warning)
                    }
                }
                .disabled(installing)

                HIGActionRow(
                    title: refreshing ? "更新中…" : "更新全部远程模块",
                    icon: "arrow.clockwise",
                    iconColor: .ybTeal,
                    isLoading: refreshing
                ) {
                    refreshing = true
                    Task {
                        await vpn.refreshAllModules(deferReconnect: true)
                        refreshing = false
                    }
                }
                .disabled(refreshing || !vpn.config.modules.contains(where: { !$0.sourceURL.isEmpty }))
            } header: {
                Text("安装模块")
            } footer: {
                Text("兼容 Surge .sgmodule、Shadowrocket .module、Loon .plugin 及 QX 重写格式。支持 [Rule]、[URL Rewrite]、[Map Local]、[Body Rewrite]、[Script] (JavaScriptCore) 与 [MITM]。剪贴板也可直接粘贴模块/规则/订阅 URL、配置内容或代理链接，自动识别导入。手动安装、更新与开关只保存，不会自动重连；修改本页内容后点右上角「应用并重连」生效。")
            }
            .listRowBackground(Color.ybCard)

            Section("已安装模块（\(vpn.config.modules.count)）") {
                if vpn.config.modules.isEmpty {
                    ContentUnavailableView(
                        "尚未安装模块",
                        systemImage: "puzzlepiece.extension",
                        description: Text("填入模块 URL 或从剪贴板导入即可启用去广告、重写与脚本增强。")
                    )
                } else {
                    ForEach(vpn.config.modules) { mod in
                        HStack(spacing: 12) {
                            Toggle("", isOn: Binding(
                                get: { mod.enabled },
                                set: { vpn.toggleModule(id: mod.id, enabled: $0) }
                            ))
                            .labelsHidden()
                            .fixedSize()

                            Button {
                                inspectingModule = mod
                            } label: {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(mod.name)
                                        .font(.body)
                                        .foregroundStyle(mod.enabled ? .primary : .secondary)
                                        .lineLimit(1)
                                    if !mod.desc.isEmpty {
                                        Text(mod.desc)
                                            .font(.footnote)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(2)
                                    }
                                    HStack(spacing: 6) {
                                        if !mod.rules.isEmpty { HIGPill(text: "规则 \(mod.rules.count)", color: .ybInfo) }
                                        if !mod.rewrites.isEmpty { HIGPill(text: "重写 \(mod.rewrites.count)", color: .ybWarning) }
                                        if !mod.bodyRewrites.isEmpty { HIGPill(text: "响应体 \(mod.bodyRewrites.count)", color: .ybViolet) }
                                        if !mod.scripts.isEmpty { HIGPill(text: "脚本 \(mod.scripts.count)", color: .ybPink) }
                                        if !mod.mitmHostnames.isEmpty { HIGPill(text: "MitM \(mod.mitmHostnames.count)", color: .ybSuccess) }
                                    }
                                }
                                .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }
                                Spacer(minLength: 4)
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(.tertiary)
                            }
                            .buttonStyle(.plain)
                        }
                        .frame(minHeight: 30)
                        .swipeActions(edge: .trailing) {
                            Button(role: .destructive) {
                                vpn.deleteModule(id: mod.id)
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
        .navigationTitle("模块")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if vpn.isConnectedOrConnecting {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("应用并重连") {
                        Task { await vpn.reconnect() }
                    }
                    .font(.subheadline)
                    .disabled(!vpn.hasPendingModuleChanges || vpn.isBusy)
                }
            }
        }
        .sheet(item: $inspectingModule) { mod in
            ModuleDetailSheet(module: mod)
        }
    }
}

private struct ModuleDetailSheet: View {
    let module: YamabikoModule
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section("基本信息") {
                    LabeledContent("名称", value: module.name)
                    if !module.author.isEmpty { LabeledContent("作者", value: module.author) }
                    if !module.desc.isEmpty { Text(module.desc).font(.footnote).foregroundStyle(.secondary) }
                    if !module.sourceURL.isEmpty {
                        Text(module.sourceURL).font(.caption2.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                    if !module.updatedAt.isEmpty { LabeledContent("更新时间", value: module.updatedAt) }
                }
                .listRowBackground(Color.ybCard)
                if !module.mitmHostnames.isEmpty {
                    Section("MitM 域名 (\(module.mitmHostnames.count))") {
                        ForEach(module.mitmHostnames, id: \.self) { h in
                            Text(h).font(.caption.monospaced())
                        }
                    }
                    .listRowBackground(Color.ybCard)
                }
                if !module.rules.isEmpty {
                    Section("规则 (\(module.rules.count))") {
                        ForEach(module.rules) { r in
                            Text("\(r.kind.shortTitle): \(r.value) → \(r.action)")
                                .font(.caption.monospaced())
                        }
                    }
                    .listRowBackground(Color.ybCard)
                }
                if !module.rewrites.isEmpty {
                    Section("URL 重写 / Map Local (\(module.rewrites.count))") {
                        ForEach(module.rewrites) { rw in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(rw.pattern).font(.caption.monospaced())
                                Text(rw.kind.title).font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                    }
                    .listRowBackground(Color.ybCard)
                }
                if !module.bodyRewrites.isEmpty {
                    Section("响应体改写 (\(module.bodyRewrites.count))") {
                        ForEach(module.bodyRewrites.indices, id: \.self) { i in
                            let br = module.bodyRewrites[i]
                            VStack(alignment: .leading, spacing: 2) {
                                Text(br.urlPattern).font(.caption.monospaced())
                                Text("\(br.mode): \(br.matchPattern)").font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                    }
                    .listRowBackground(Color.ybCard)
                }
                if !module.scripts.isEmpty {
                    Section("脚本 (\(module.scripts.count))") {
                        ForEach(module.scripts) { sc in
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(sc.name) (\(sc.type))").font(.caption.weight(.semibold))
                                Text(sc.pattern).font(.caption2.monospaced()).foregroundStyle(.secondary)
                                Text(sc.scriptContent.isEmpty ? "脚本未下载" : "已缓存 \(sc.scriptContent.utf8.count) 字节")
                                    .font(.caption2)
                                    .foregroundStyle(sc.scriptContent.isEmpty ? .ybDanger : .ybSuccess)
                            }
                        }
                    }
                    .listRowBackground(Color.ybCard)
                }
            }
            .yamabikoCompactList()
            .navigationTitle(module.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("关闭") { dismiss() }
                }
            }
        }
    }
}
