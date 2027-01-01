import SwiftUI
import TsubasaCore
import UIKit
import YamabikoShared

struct SettingsView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme
    @State private var themeHaptic = 0
    @State private var showNetworkTips = false

    private var appVersion: String {
        let ver = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "3.8.6"
        let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? ""
        return build.isEmpty ? ver : "\(ver) (b\(build))"
    }

    var body: some View {
        NavigationStack {
            List {
                // Appearance & Theme Color
                Section("外观与主题") {
                    Picker("显示模式", selection: Binding(
                        get: { vpn.config.look.appearance },
                        set: { vpn.setAppearance($0) }
                    )) {
                        ForEach(AppearancePreference.allCases, id: \.self) { mode in
                            Text(mode.title).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)

                    LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
                        ForEach(ShinkansenLine.all) { line in
                            let selected = vpn.config.look.line == line.id
                            let lineColor = line.accentColor(for: colorScheme)
                            Button {
                                themeHaptic += 1
                                vpn.setShinkansenLine(line.id)
                            } label: {
                                HStack(spacing: 8) {
                                    Circle()
                                        .fill(lineColor)
                                        .frame(width: 9, height: 9)
                                        .overlay(Circle().stroke(lineColor.opacity(0.28), lineWidth: 3))
                                    Text(line.name)
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.primary)
                                    Spacer(minLength: 0)
                                    if selected {
                                        Image(systemName: "checkmark")
                                            .font(.caption2.weight(.bold))
                                            .foregroundStyle(lineColor)
                                    }
                                }
                                .padding(.horizontal, 10)
                                .frame(minHeight: YBLayout.minHitHeight)
                                .background(
                                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                                        .fill(selected ? lineColor.opacity(0.14) : Color.ybSurfaceMuted)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                                        .strokeBorder(selected ? lineColor : Color.clear, lineWidth: 1.2)
                                )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.vertical, 2)
                }
                .listRowBackground(Color.ybCard)

                // Network / DNS
                Section {
                    NavigationLink {
                        DNSSettingsView()
                    } label: {
                        HIGRow(
                            icon: "network",
                            iconColor: .ybInfo,
                            title: "DNS 设置",
                            subtitle: vpn.config.strictPrivacyDNS
                                ? "\(vpn.config.dnsSettings.preset.title) · 严格隐私 DNS"
                                : vpn.config.dnsSettings.preset.title
                        )
                    }

                    HStack(spacing: 12) {
                        HIGIconBadge(systemName: "arrow.triangle.branch", color: .ybSuccess)
                        Toggle(isOn: Binding(
                            get: { vpn.config.directIPv6Enabled },
                            set: { newValue in
                                Task { await vpn.setDirectIPv6Enabled(newValue) }
                            }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("启用 IPv6")
                                    .font(.body)
                                Text(vpn.config.directIPv6Enabled ? "直连走原生 IPv6，代理域名不暴露国内 IPv6" : "IPv6 一律拒绝（防泄漏）")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }
                    }
                    .frame(minHeight: 30)

                } header: {
                    HStack {
                        Text("网络")
                        Spacer()
                        Button {
                            showNetworkTips = true
                        } label: {
                            Image(systemName: "info.circle")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("网络说明")
                    }
                    .textCase(nil)
                }
                .listRowBackground(Color.ybCard)
                .sheet(isPresented: $showNetworkTips) {
                    NetworkTipsView()
                }

                // Logs & Diagnostics
                Section {
                    NavigationLink {
                        LogsDetailView()
                    } label: {
                        HIGRow(
                            icon: "doc.text.magnifyingglass",
                            iconColor: .ybTeal,
                            title: "VPN 系统日志"
                        ) {
                            Text("\(vpn.logs.count) 行")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }

                    HIGActionRow(
                        title: vpn.uploadingLogs ? "正在上传…" : "上传脱敏诊断日志（系统+连接+错误）",
                        icon: "icloud.and.arrow.up",
                        iconColor: .ybInfo,
                        isLoading: vpn.uploadingLogs
                    ) {
                        Task { await vpn.uploadErrorLogs() }
                    }
                    .disabled(vpn.uploadingLogs || vpn.effectiveErrorUploadURL == nil)

                    if let reportURL = vpn.buildDiagnosticReportURL() {
                        ShareLink(item: reportURL) {
                            HIGRow(
                                icon: "square.and.arrow.up",
                                iconColor: .ybViolet,
                                title: "导出诊断报告 (.txt)"
                            ) {
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(.tertiary)
                            }
                        }
                    }

                    NavigationLink {
                        LogSettingsView()
                    } label: {
                        HIGRow(
                            icon: "slider.horizontal.3",
                            iconColor: .ybSlate,
                            title: "日志设置",
                            subtitle: "三类日志开关、保存时间、清空"
                        )
                    }

                    NavigationLink {
                        DiagnosticUploadConfigView()
                    } label: {
                        HIGRow(
                            icon: "gearshape.2",
                            iconColor: .ybWarning,
                            title: "诊断上传配置",
                            subtitle: vpn.config.errorUploadURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? (vpn.effectiveErrorUploadURL == nil ? "未配置订阅" : "自动使用当前面板") : "已配置手动上传地址"
                        )
                    }
                } header: {
                    Text("日志与诊断")
                } footer: {
                    Text("上传或导出前会自动脱敏所有密码与私钥。错误发生时会自动上传到当前订阅的面板服务器（节流去重，可在诊断上传配置中关闭）。")
                }
                .listRowBackground(Color.ybCard)

                // Device Identity
                Section("设备信息") {
                    HIGActionRow(
                        title: "设备指纹",
                        icon: "iphone",
                        iconColor: .ybSlate,
                        trailingText: String(DeviceIdentity.deviceID.prefix(14)) + "…",
                        trailingIcon: "doc.on.doc"
                    ) {
                        UIPasteboard.general.string = DeviceIdentity.deviceID
                        vpn.showToast("已复制设备指纹 X-Device-Id", kind: .success)
                    }
                }
                .listRowBackground(Color.ybCard)

                Section {
                    EmptyView()
                } footer: {
                    Text("Yamabiko v\(appVersion)")
                        .frame(maxWidth: .infinity, alignment: .center)
                        .font(.footnote)
                        .foregroundStyle(.tertiary)
                        .padding(.top, 6)
                }
                .listRowBackground(Color.ybCard)
            }
            .yamabikoCompactList()
            .navigationTitle("设置")
            .navigationBarTitleDisplayMode(.large)
            .sensoryFeedback(.selection, trigger: themeHaptic)
        }
    }
}

private struct DiagnosticUploadConfigView: View {
    @Environment(VPNManager.self) private var vpn

    var body: some View {
        List {
            Section {
                HIGTextFieldRow(icon: "icloud.and.arrow.up", iconColor: .ybInfo) {
                    TextField("错误日志上传 URL（可选）", text: Binding(
                        get: { vpn.config.errorUploadURL },
                        set: { vpn.config.errorUploadURL = $0; vpn.saveConfigPublic() }
                    ))
                    .font(.subheadline)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                }

                HIGTextFieldRow(icon: "key.fill", iconColor: .ybWarning) {
                    SecureField("Authorization 请求头（可选）", text: Binding(
                        get: { vpn.config.errorUploadAuth },
                        set: { vpn.config.errorUploadAuth = $0; vpn.saveConfigPublic() }
                    ))
                    .font(.subheadline)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                }
            } footer: {
                Text("手动 URL 留空时，自动从当前订阅地址派生面板上传地址（…/sub/<token>/error-logs），无需配置；填写手动 URL 时以手动为准。")
            }
            .listRowBackground(Color.ybCard)

            Section {
                Toggle("错误时自动上传日志", isOn: Binding(
                    get: { vpn.config.errorUploadAutoEnabled },
                    set: { vpn.config.errorUploadAutoEnabled = $0; vpn.saveConfigPublic() }
                ))
            } footer: {
                Text("开启后，记录到错误时会自动向当前面板服务器发送脱敏诊断信息：15 秒防抖合并、30 分钟内最多一次、相同报告 6 小时内不重复发送。手动上传不受节流限制。")
            }
            .listRowBackground(Color.ybCard)
        }
        .yamabikoCompactList()
        .navigationTitle("诊断上传配置")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// DNS preset picker: probe DoH endpoint + domestic UDP resolver, plus the
/// strict-privacy toggle. Non-custom presets apply immediately (hot switch
/// inside the running tunnel); custom values apply only after validation.
private struct DNSSettingsView: View {
    @Environment(VPNManager.self) private var vpn
    @State private var draftPreset: DNSPreset = .aliyun
    @State private var draftCustomURL: String = ""
    @State private var draftCustomBootstrap: String = ""
    @State private var didSyncDraft = false

    private var effective: ResolvedDNSConfig {
        vpn.config.dnsSettings.effectiveResolved
    }

    private var draftSettings: DNSSettings {
        DNSSettings(
            preset: draftPreset,
            customDoHURL: draftCustomURL,
            customBootstrapIP: draftCustomBootstrap
        )
    }

    var body: some View {
        List {
            // Currently effective endpoints (what the tunnel runs with).
            Section("当前生效") {
                effectiveRow("当前预设", vpn.config.dnsSettings.preset.title)
                effectiveRow("探针 DoH", effective.probeEndpoint.urlString)
                effectiveRow("Bootstrap IP", effective.probeEndpoint.bootstrapIPs.joined(separator: "、"))
                effectiveRow("国内 UDP", effective.domesticUDPServers.joined(separator: "、"))
            }
            .listRowBackground(Color.ybCard)

            Section {
                ForEach(DNSPreset.allCases, id: \.self) { preset in
                    Button {
                        select(preset)
                    } label: {
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(preset.title)
                                    .font(.subheadline)
                                    .foregroundStyle(.primary)
                                Text(preset.subtitle)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer(minLength: 6)
                            if draftPreset == preset {
                                Image(systemName: "checkmark")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.ybInfo)
                            }
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }

                if draftPreset == .cloudflare {
                    Label {
                        Text("Cloudflare 从海外视角应答，域名探针基本失效：国内站点也可能被判为代理而走隧道；直连 1.1.1.1 在国内还可能被干扰。仅在明确需要时使用。")
                            .font(.caption)
                            .foregroundStyle(.ybWarning)
                    } icon: {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.ybWarning)
                    }
                }
            } header: {
                Text("DNS 预设")
            } footer: {
                Text("探针用 DoH 判断未被规则覆盖的域名是否直连；国内 UDP 用于直连域名的明文解析。切换预设会清空旧探针判定缓存，连接中切换为热切换、不断开隧道。")
            }
            .listRowBackground(Color.ybCard)

            if draftPreset == .custom {
                Section {
                    HIGTextFieldRow(icon: "lock.shield", iconColor: .ybTeal) {
                        TextField("DoH 地址，如 https://dns.example.com/dns-query", text: $draftCustomURL)
                            .font(.subheadline)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    HIGTextFieldRow(icon: "number", iconColor: .ybViolet) {
                        TextField("Bootstrap IP，如 223.5.5.5", text: $draftCustomBootstrap)
                            .font(.subheadline)
                            .keyboardType(.numbersAndPunctuation)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    if let error = draftSettings.validationError {
                        Text(error)
                            .font(.caption)
                            .foregroundStyle(.ybDanger)
                    }
                    Button("应用自定义 DNS") {
                        let settings = draftSettings
                        Task { await vpn.setDNSSettings(settings) }
                    }
                    .disabled(draftSettings.validationError != nil || draftSettings == vpn.config.dnsSettings)
                } header: {
                    Text("自定义")
                } footer: {
                    Text("Bootstrap IP 是 DoH 服务器的 IPv4 地址（可填多个，逗号分隔），用于在不依赖 DNS 的情况下直连 DoH；国内 UDP 解析也使用该地址。探针判定是否可信取决于该解析器是否从国内视角应答。")
                }
                .listRowBackground(Color.ybCard)
            }

            Section {
                Toggle("严格隐私 DNS", isOn: Binding(
                    get: { vpn.config.strictPrivacyDNS },
                    set: { newValue in
                        let settings = vpn.config.dnsSettings
                        Task { await vpn.setDNSSettings(settings, strictPrivacyDNS: newValue) }
                    }
                ))
            } footer: {
                Text("开启后，未知域名只经隧道内 DNS 解析，不向国内 DNS 发出明文查询；域名探针同时停用，未被规则覆盖的域名默认走代理。")
            }
            .listRowBackground(Color.ybCard)
        }
        .yamabikoCompactList()
        .navigationTitle("DNS 设置")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            guard !didSyncDraft else { return }
            didSyncDraft = true
            draftPreset = vpn.config.dnsSettings.preset
            draftCustomURL = vpn.config.dnsSettings.customDoHURL
            draftCustomBootstrap = vpn.config.dnsSettings.customBootstrapIP
        }
    }

    private func select(_ preset: DNSPreset) {
        draftPreset = preset
        // Custom values need explicit validation + apply; the rest apply now.
        guard preset != .custom else { return }
        let settings = DNSSettings(
            preset: preset,
            customDoHURL: draftCustomURL,
            customBootstrapIP: draftCustomBootstrap
        )
        Task { await vpn.setDNSSettings(settings) }
    }

    private func effectiveRow(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Spacer(minLength: 6)
            Text(value)
                .font(.caption.monospaced())
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
    }
}


/// Log recording switches, retention and clearing for the three
/// separately-recorded categories (system / connection / error).
private struct LogSettingsView: View {
    @Environment(VPNManager.self) private var vpn
    @State private var confirmClearAll = false

    private var settings: LogSettings { vpn.config.logSettings }

    private func binding(_ keyPath: WritableKeyPath<LogSettings, Bool>) -> Binding<Bool> {
        Binding(get: { settings[keyPath: keyPath] },
                set: { var next = settings; next[keyPath: keyPath] = $0; vpn.updateLogSettings(next) })
    }

    private func count(for category: LogCategory) -> Int {
        switch category {
        case .system: return vpn.logs.count
        case .connection: return vpn.connectionLogs.count
        case .error: return vpn.errorLogs.count
        }
    }

    private func clear(_ category: LogCategory) {
        switch category {
        case .system: vpn.clearCoreLogs()
        case .connection: vpn.clearConnectionLogs()
        case .error: vpn.clearErrorLogs()
        }
        vpn.showToast("已清空\(category.title)", kind: .success)
    }

    var body: some View {
        List {
            Section {
                Toggle("记录 VPN 系统日志", isOn: binding(\.systemEnabled))
                Toggle("记录网络连接日志", isOn: binding(\.connectionEnabled))
                Toggle("记录错误日志", isOn: binding(\.errorEnabled))
            } header: {
                Text("记录开关")
            } footer: {
                Text("关闭后停止记录新日志，已有历史保留，可在下方手动清空。统一上传只包含已记录的内容。")
            }
            .listRowBackground(Color.ybCard)

            Section {
                Picker("保存时间", selection: Binding(
                    get: { settings.retentionDays },
                    set: { var next = settings; next.retentionDays = $0; vpn.updateLogSettings(next) }
                )) {
                    ForEach(LogSettings.retentionOptions, id: \.self) { days in
                        Text(days == 0 ? "永久保存" : "\(days) 天").tag(days)
                    }
                }
            } header: {
                Text("保存时间")
            } footer: {
                Text("超过保存时间的日志自动删除（启动与每次记录时清理）。每类另有行数上限：系统 1000 行、连接 500 条、错误 250 条。")
            }
            .listRowBackground(Color.ybCard)

            Section("清空日志") {
                ForEach(LogCategory.allCases, id: \.self) { category in
                    Button(role: .destructive) {
                        clear(category)
                    } label: {
                        HStack {
                            Text("清空\(category.title)")
                            Spacer()
                            Text("\(count(for: category)) 条")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                    .disabled(count(for: category) == 0)
                }
                Button(role: .destructive) {
                    confirmClearAll = true
                } label: {
                    Text("清空全部日志")
                }
                .disabled(vpn.logs.isEmpty && vpn.connectionLogs.isEmpty && vpn.errorLogs.isEmpty)
            }
            .listRowBackground(Color.ybCard)
        }
        .yamabikoCompactList()
        .navigationTitle("日志设置")
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("清空全部日志？", isPresented: $confirmClearAll, titleVisibility: .visible) {
            Button("清空全部", role: .destructive) {
                vpn.clearAllLogs()
                vpn.showToast("已清空全部日志", kind: .success)
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("系统、网络连接、错误三类日志将全部删除，无法恢复。")
        }
    }
}


/// Network section explainer, kept behind a small tips button instead of a
/// long section footer.
private struct NetworkTipsView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    tip(
                        title: "启用 IPv6",
                        body: "默认关闭：IPv6 流量收进隧道后直接拒绝，AAAA 不应答，避免双栈网络泄漏或卡顿。启用后，规则/直连模式下判定为直连的域名会解析真实 AAAA 并走原生 IPv6 直连；代理、拦截、指定出口与未判定域名的 AAAA 与 HTTPS/SVCB（ipv6hint）一律不应答，不暴露国内 IPv6，全局模式仍拒绝全部 IPv6。注意：开启后，IPv6 字面量地址、或经应用自带 DNS 学到的 AAAA 也会直连。严格隐私 DNS 开启时本开关不生效。连接中切换为热切换、不断开隧道。"
                    )
                    tip(
                        title: "UDP 自动判定",
                        body: "无需开关，自动判定：规则模式下，国内 IP 段的 UDP（微信/钉钉/腾讯会议等通话媒体）一律直连、不进隧道；国外及无法判定归属的 UDP 走代理隧道。明确写了代理/拦截/指定出口规则的 UDP、以及未知 DNS，仍按规则走。"
                    )
                }
                .padding(20)
            }
            .background(Color.ybBackground)
            .navigationTitle("网络说明")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
    }

    private func tip(title: String, body: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.headline)
            Text(body)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}
