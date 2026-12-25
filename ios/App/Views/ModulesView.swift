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
        Form {
            if needsMitMWarn {
                Section {
                    NavigationLink {
                        MitmRewriteView()
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("已启用模块需要 HTTPS 解密 (MitM)")
                                    .font(.subheadline.weight(.semibold))
                                Text("请开启 MitM 并安装信任根证书，点击前往配置。")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }

            Section {
                TextField("https://.../module.sgmodule", text: $moduleURL)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.done)

                Button {
                    let target = moduleURL.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !target.isEmpty else { return }
                    installing = true
                    Task {
                        await vpn.importModuleFromURL(target)
                        installing = false
                        moduleURL = ""
                    }
                } label: {
                    HStack(spacing: 6) {
                        if installing { ProgressView() } else { Image(systemName: "square.and.arrow.down") }
                        Text(installing ? "正在安装模块与脚本…" : "从 URL 安装模块 (.sgmodule / .plugin)")
                    }
                }
                .disabled(installing || moduleURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                Button {
                    if let clip = UIPasteboard.general.string, !clip.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        installing = true
                        Task {
                            await vpn.importModule(text: clip)
                            installing = false
                        }
                    } else {
                        vpn.showToast("剪贴板为空")
                    }
                } label: {
                    Label("从剪贴板导入模块", systemImage: "doc.on.clipboard")
                }
                .disabled(installing)

                Button {
                    refreshing = true
                    Task {
                        await vpn.refreshAllModules()
                        refreshing = false
                    }
                } label: {
                    HStack(spacing: 6) {
                        if refreshing { ProgressView() } else { Image(systemName: "arrow.clockwise") }
                        Text(refreshing ? "更新中…" : "更新全部远程模块")
                    }
                }
                .disabled(refreshing || !vpn.config.modules.contains(where: { !$0.sourceURL.isEmpty }))
            } header: {
                Text("安装模块")
            } footer: {
                Text("兼容 Surge .sgmodule、Shadowrocket .module、Loon .plugin 及 QX 重写格式。支持 [Rule]、[URL Rewrite]、[Map Local]、[Body Rewrite]、[Script] (JavaScriptCore) 与 [MITM]。")
            }

            Section("已安装模块（\(vpn.config.modules.count)）") {
                if vpn.config.modules.isEmpty {
                    ContentUnavailableView(
                        "尚未安装模块",
                        systemImage: "puzzlepiece.extension",
                        description: Text("填入模块 URL 或从剪贴板导入即可启用去广告、重写与脚本增强。")
                    )
                } else {
                    ForEach(vpn.config.modules) { mod in
                        HStack(spacing: 10) {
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
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(mod.enabled ? .primary : .secondary)
                                        .lineLimit(1)
                                    if !mod.desc.isEmpty {
                                        Text(mod.desc)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(2)
                                    }
                                    HStack(spacing: 6) {
                                        if !mod.rules.isEmpty { pill("规则 \(mod.rules.count)", .blue) }
                                        if !mod.rewrites.isEmpty { pill("重写 \(mod.rewrites.count)", .orange) }
                                        if !mod.bodyRewrites.isEmpty { pill("响应体 \(mod.bodyRewrites.count)", .purple) }
                                        if !mod.scripts.isEmpty { pill("脚本 \(mod.scripts.count)", .pink) }
                                        if !mod.mitmHostnames.isEmpty { pill("MitM \(mod.mitmHostnames.count)", .green) }
                                    }
                                }
                                Spacer()
                            }
                            .buttonStyle(.plain)
                        }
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
        }
        .navigationTitle("模块")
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
        .sheet(item: $inspectingModule) { mod in
            ModuleDetailSheet(module: mod)
        }
    }

    private func pill(_ text: String, _ color: Color) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .background(Capsule().fill(color.opacity(0.14)))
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
                    if !module.desc.isEmpty { Text(module.desc).font(.caption).foregroundStyle(.secondary) }
                    if !module.sourceURL.isEmpty {
                        Text(module.sourceURL).font(.caption2.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                    if !module.updatedAt.isEmpty { LabeledContent("更新时间", value: module.updatedAt) }
                }
                if !module.mitmHostnames.isEmpty {
                    Section("MitM 域名 (\(module.mitmHostnames.count))") {
                        ForEach(module.mitmHostnames, id: \.self) { h in
                            Text(h).font(.caption.monospaced())
                        }
                    }
                }
                if !module.rules.isEmpty {
                    Section("规则 (\(module.rules.count))") {
                        ForEach(module.rules) { r in
                            Text("\(r.kind.shortTitle): \(r.value) → \(r.action)")
                                .font(.caption.monospaced())
                        }
                    }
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
                }
                if !module.scripts.isEmpty {
                    Section("脚本 (\(module.scripts.count))") {
                        ForEach(module.scripts) { sc in
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(sc.name) (\(sc.type))").font(.caption.weight(.semibold))
                                Text(sc.pattern).font(.caption2.monospaced()).foregroundStyle(.secondary)
                                Text(sc.scriptContent.isEmpty ? "脚本未下载" : "已缓存 \(sc.scriptContent.utf8.count) 字节")
                                    .font(.caption2)
                                    .foregroundStyle(sc.scriptContent.isEmpty ? .red : .green)
                            }
                        }
                    }
                }
            }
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
