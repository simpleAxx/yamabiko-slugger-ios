import SwiftUI
import TsubasaCore
import UIKit
import YamabikoShared

struct RulesView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme
    @State private var showingAddRule = false
    @State private var editingRule: RoutingRule?
    @State private var newDirectCIDR = ""
    @State private var testDomain = ""
    @State private var testResult: NameTryResult?
    @State private var testingDomain = false
    @State private var nameSearch = ""
    @State private var showingRuleImportSheet = false
    @State private var ruleImportURL = ""
    @State private var isReorderingRules = false

    private var accent: Color {
        vpn.currentLine.accentColor(for: colorScheme)
    }

    private var filteredNames: [NameDecision] {
        let q = nameSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return vpn.recentNames }
        return vpn.recentNames.filter {
            $0.name.lowercased().contains(q) || $0.by.lowercased().contains(q) || $0.verdict.lowercased().contains(q)
        }
    }

    var body: some View {
        @Bindable var vpn = vpn
        NavigationStack {
            Form {
                Section {
                    Picker("分流策略", selection: Binding(
                        get: { vpn.config.routingPolicy },
                        set: { policy in Task { await vpn.setRoutingPolicy(policy) } }
                    )) {
                        ForEach(RoutingPolicy.allCases, id: \.self) { p in
                            Text(p.title).tag(p)
                        }
                    }
                    .pickerStyle(.segmented)
                    .disabled(vpn.isBusy)

                    Text(vpn.config.routingPolicy.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } header: {
                    Text("路由模式")
                }

                Section {
                    Toggle("启用 FakeIP 模式 (198.18.0.0/16)", isOn: $vpn.config.fakeIPEnabled)
                        .onChange(of: vpn.config.fakeIPEnabled) { _, _ in vpn.saveConfigPublic() }
                    if !vpn.config.fakeIPFilter.isEmpty {
                        HStack {
                            Text("fake-ip-filter 跳过列表")
                                .font(.subheadline)
                            Spacer()
                            Text("\(vpn.config.fakeIPFilter.count) 项")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    Text("DNS 与 FakeIP")
                } footer: {
                    Text("开启 FakeIP 后按 Clash 规则顺序精确分流，并支持在 google.cn 等直连规则下依然先触发 HTTPS 重写（如 302 跳转）。")
                }

                Section {
                    TextField("https://.../rules.json", text: $vpn.config.rulePackURL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.done)
                        .onSubmit { vpn.saveConfigPublic() }

                    Button {
                        vpn.saveConfigPublic()
                        let target = vpn.config.rulePackURL
                        Task { await vpn.importRulePackFromURL(target) }
                    } label: {
                        HStack(spacing: 6) {
                            if vpn.isUpdatingRules { ProgressView() } else { Image(systemName: "square.and.arrow.down") }
                            Text(vpn.isUpdatingRules ? "正在同步规则…" : "一键导入 / 同步全部规则")
                        }
                    }
                    .disabled(vpn.isUpdatingRules || vpn.config.rulePackURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                    Button {
                        if let text = UIPasteboard.general.string, !text.isEmpty {
                            if let pack = RulePresetImporter.parse(text: text) {
                                vpn.applyRulePack(pack, replaceRules: true)
                            } else {
                                vpn.problem = "剪贴板内容无法识别为 JSON 规则集或 Clash YAML 规则"
                                vpn.showToast(vpn.problem ?? "")
                            }
                        } else {
                            vpn.showToast("剪贴板为空")
                        }
                    } label: {
                        Label("从剪贴板导入 JSON / Clash 规则", systemImage: "doc.on.clipboard")
                    }

                    Button {
                        Task { await vpn.refreshCustomRuleLists(silent: false) }
                    } label: {
                        Label("刷新远程规则列表", systemImage: "arrow.clockwise")
                    }

                    Button(role: .destructive) {
                        vpn.clearAllImportedRules()
                    } label: {
                        Label("清空所有外部规则", systemImage: "trash")
                    }

                    NavigationLink {
                        ModulesView()
                    } label: {
                        HStack {
                            Label("模块管理（去广告 / 脚本）", systemImage: "puzzlepiece.extension")
                            Spacer()
                            let en = vpn.config.modules.filter(\.enabled).count
                            Text(vpn.config.modules.isEmpty ? "未安装" : "已启用 \(en)/\(vpn.config.modules.count)")
                                .font(.caption)
                                .foregroundStyle(en > 0 ? Color.purple : Color.secondary)
                        }
                    }

                    NavigationLink {
                        MitmRewriteView()
                    } label: {
                        HStack {
                            Label("HTTPS 解密与 URL 重写", systemImage: "lock.rotation")
                            Spacer()
                            Text(vpn.config.mitm.enabled ? "已启用" : "未启用")
                                .font(.caption)
                                .foregroundStyle(vpn.config.mitm.enabled ? Color.green : Color.secondary)
                        }
                    }
                } header: {
                    Text("外部规则一键导入（无内置规则）")
                } footer: {
                    Text("当前已导入：规则 \(vpn.config.customRules.count) 条 · 直连网段 \(vpn.config.directCIDRs.count) 个 · 中国 IP 库 \(vpn.config.geoipCNCount) 段。所有分流完全依赖外部导入的规则，不含任何内置域名或 IP 列表。")
                }

                if vpn.config.routingPolicy == .rule {
                    Section {
                        ForEach($vpn.config.customRules) { $rule in
                            let currentIndex = vpn.config.customRules.firstIndex(where: { $0.id == rule.id })
                            HStack(spacing: 10) {
                                if !isReorderingRules {
                                    Toggle("", isOn: Binding(
                                        get: { rule.enabled },
                                        set: { val in
                                            rule.enabled = val
                                            vpn.saveConfigPublic()
                                        }
                                    ))
                                    .labelsHidden()
                                    .fixedSize()
                                }

                                Button {
                                    if !isReorderingRules {
                                        editingRule = rule
                                    }
                                } label: {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(rule.value)
                                            .font(.subheadline.weight(.medium))
                                            .foregroundStyle(rule.enabled ? .primary : .secondary)
                                            .lineLimit(1)
                                        HStack(spacing: 6) {
                                            Text(rule.kind.shortTitle)
                                                .font(.caption2.weight(.semibold))
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 1)
                                                .background(Color(uiColor: .tertiarySystemGroupedBackground))
                                                .clipShape(Capsule())
                                            Text("→ \(actionLabel(rule.action))")
                                                .font(.caption2.weight(.medium))
                                                .foregroundStyle(actionColor(rule.action))
                                            if rule.noResolve {
                                                Text("no-resolve")
                                                    .font(.caption2)
                                                    .foregroundStyle(.secondary)
                                            }
                                        }
                                    }
                                    Spacer()
                                }
                                .buttonStyle(.plain)

                                if isReorderingRules, let idx = currentIndex {
                                    HStack(spacing: 6) {
                                        Button {
                                            moveRuleToTop(id: rule.id)
                                        } label: {
                                            Image(systemName: "arrow.up.to.line")
                                                .font(.caption.weight(.semibold))
                                        }
                                        .buttonStyle(.borderless)
                                        .disabled(idx == 0)

                                        Button {
                                            moveRule(id: rule.id, offset: -1)
                                        } label: {
                                            Image(systemName: "chevron.up")
                                                .font(.caption.weight(.semibold))
                                        }
                                        .buttonStyle(.borderless)
                                        .disabled(idx == 0)

                                        Button {
                                            moveRule(id: rule.id, offset: 1)
                                        } label: {
                                            Image(systemName: "chevron.down")
                                                .font(.caption.weight(.semibold))
                                        }
                                        .buttonStyle(.borderless)
                                        .disabled(idx >= vpn.config.customRules.count - 1)
                                    }
                                    .foregroundStyle(accent)
                                }
                            }
                            .contextMenu {
                                if let idx = currentIndex {
                                    if idx > 0 {
                                        Button {
                                            moveRuleToTop(id: rule.id)
                                        } label: {
                                            Label("移到最顶部", systemImage: "arrow.up.to.line")
                                        }
                                        Button {
                                            moveRule(id: rule.id, offset: -1)
                                        } label: {
                                            Label("上移一位", systemImage: "arrow.up")
                                        }
                                    }
                                    if idx < vpn.config.customRules.count - 1 {
                                        Button {
                                            moveRule(id: rule.id, offset: 1)
                                        } label: {
                                            Label("下移一位", systemImage: "arrow.down")
                                        }
                                        Button {
                                            moveRuleToBottom(id: rule.id)
                                        } label: {
                                            Label("移到最底部", systemImage: "arrow.down.to.line")
                                        }
                                    }
                                }
                            }
                            .swipeActions(edge: .trailing) {
                                Button(role: .destructive) {
                                    let tid = rule.id
                                    vpn.config.customRules.removeAll { $0.id == tid }
                                    vpn.saveConfigPublic()
                                } label: {
                                    Label("删除", systemImage: "trash")
                                }
                            }
                        }
                        .onMove { source, destination in
                            vpn.config.customRules.move(fromOffsets: source, toOffset: destination)
                            vpn.saveConfigPublic()
                        }

                        Button {
                            showingAddRule = true
                        } label: {
                            Label("添加规则（默认置于顶部）", systemImage: "plus.circle")
                        }
                        .buttonStyle(.borderless)
                    } header: {
                        HStack {
                            Text("自定义规则 (\(vpn.config.customRules.count))")
                            Spacer()
                            if vpn.config.customRules.count > 1 {
                                Button {
                                    withAnimation {
                                        isReorderingRules.toggle()
                                    }
                                } label: {
                                    Label(
                                        isReorderingRules ? "完成" : "移动排序",
                                        systemImage: isReorderingRules ? "checkmark" : "arrow.up.arrow.down"
                                    )
                                    .font(.caption.weight(.medium))
                                    .textCase(nil)
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                    } footer: {
                        if isReorderingRules {
                            Text("可拖动右侧手柄或点击箭头调整优先级，排在越上方越先匹配。")
                        }
                    }

                    Section {
                        ForEach(vpn.config.directCIDRs, id: \.self) { cidr in
                            Text(cidr)
                                .font(.subheadline.monospacedDigit())
                                .swipeActions {
                                    Button(role: .destructive) {
                                        vpn.config.directCIDRs.removeAll { $0 == cidr }
                                        vpn.saveConfigPublic()
                                    } label: {
                                        Label("删除", systemImage: "trash")
                                    }
                                }
                        }
                        HStack {
                            TextField("新增直连网段，如 192.168.0.0/16", text: $newDirectCIDR)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .onSubmit { addDirectCIDR() }
                            Button("添加") { addDirectCIDR() }
                                .buttonStyle(.borderless)
                                .disabled(newDirectCIDR.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                    } header: {
                        Text("直连网段 (direct)")
                    }
                }

                Section {
                    if vpn.isConnectedOrConnecting, let st = vpn.namesStats {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("引擎状态：已加载 \(st.rulesCount) 条生效规则")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.green)
                            Text("DNS 请求 \(st.questions) · 直连 \(st.directCount) · 代理 \(st.proxyCount) · 拦截 \(st.blockCount)")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }

                    HStack {
                        TextField("输入域名或 IP 测试分流（如 google.com / 8.8.8.8 / 2001:db8::1）", text: $testDomain)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .submitLabel(.search)
                            .onSubmit { runDomainTest() }
                        Button {
                            runDomainTest()
                        } label: {
                            if testingDomain {
                                ProgressView()
                            } else {
                                Text("测试").fontWeight(.semibold)
                            }
                        }
                        .buttonStyle(.borderless)
                        .disabled(testingDomain || testDomain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    if let res = testResult {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(res.name)
                                    .font(.caption.monospaced().weight(.semibold))
                                Spacer()
                                Text(actionLabel(res.verdict))
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 2)
                                    .background(actionColor(res.verdict).opacity(0.16))
                                    .foregroundStyle(actionColor(res.verdict))
                                    .clipShape(Capsule())
                            }
                            Text(res.matchedBy)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    if vpn.isConnectedOrConnecting {
                        Button {
                            Task { await vpn.refreshNames() }
                        } label: {
                            Label("刷新最近域名决策", systemImage: "arrow.clockwise")
                        }

                        if !filteredNames.isEmpty {
                            TextField("筛选域名", text: $nameSearch)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                            ForEach(Array(filteredNames.prefix(40))) { item in
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(item.name)
                                            .font(.caption.monospaced())
                                            .lineLimit(1)
                                        Text(item.by.isEmpty ? item.addrs.joined(separator: ", ") : item.by)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                    Menu {
                                        Button("直连 (direct)") { addQuickRule(domain: item.name, action: "direct") }
                                        Button("代理 (proxy)") { addQuickRule(domain: item.name, action: "proxy") }
                                        Button("拦截 (block)") { addQuickRule(domain: item.name, action: "block") }
                                    } label: {
                                        Text(actionLabel(item.verdict))
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 3)
                                            .background(actionColor(item.verdict).opacity(0.15))
                                            .foregroundStyle(actionColor(item.verdict))
                                            .clipShape(Capsule())
                                    }
                                }
                            }
                        }
                    }
                } header: {
                    Text("域名 / IP 分流诊断")
                }
            }
            .environment(\.editMode, .constant(isReorderingRules ? .active : .inactive))
            .navigationTitle("规则")
            .toolbar {
                if vpn.isConnectedOrConnecting {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("应用并重连") {
                            Task { await vpn.reconnect() }
                        }
                        .font(.subheadline)
                    }
                }
            }
            .sheet(isPresented: $showingAddRule) {
                RuleEditorSheet(existing: nil) { rule, insertAtTop in
                    if insertAtTop {
                        vpn.config.customRules.insert(rule, at: 0)
                    } else {
                        vpn.config.customRules.append(rule)
                    }
                    vpn.saveConfigPublic()
                }
            }
            .sheet(item: $editingRule) { rule in
                RuleEditorSheet(existing: rule) { updated, _ in
                    if let idx = vpn.config.customRules.firstIndex(where: { $0.id == updated.id }) {
                        vpn.config.customRules[idx] = updated
                        vpn.saveConfigPublic()
                    }
                }
            }
            .alert("从 URL 导入规则集", isPresented: $showingRuleImportSheet) {
                TextField("https://example.com/rules.json", text: $ruleImportURL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("取消", role: .cancel) {}
                Button("导入") {
                    let target = ruleImportURL
                    Task { await vpn.importRulePackFromURL(target) }
                }
            } message: {
                Text("支持 Yamabiko JSON 规则文件或 Clash YAML 规则配置。")
            }
            .task(id: vpn.isConnectedOrConnecting) {
                if vpn.isConnectedOrConnecting {
                    await vpn.refreshNames()
                }
            }
        }
    }

    private func runDomainTest() {
        let target = testDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else { return }
        testingDomain = true
        Task {
            testResult = await vpn.tryName(target)
            testingDomain = false
        }
    }

    private func addDirectCIDR() {
        let c = newDirectCIDR.trimmingCharacters(in: .whitespacesAndNewlines)
        if !c.isEmpty && !vpn.config.directCIDRs.contains(c) {
            vpn.config.directCIDRs.append(c)
            newDirectCIDR = ""
            vpn.saveConfigPublic()
        }
    }

    private func moveRule(id: UUID, offset: Int) {
        guard let idx = vpn.config.customRules.firstIndex(where: { $0.id == id }) else { return }
        let target = idx + offset
        guard target >= 0 && target < vpn.config.customRules.count else { return }
        withAnimation {
            let item = vpn.config.customRules.remove(at: idx)
            vpn.config.customRules.insert(item, at: target)
        }
        vpn.saveConfigPublic()
    }

    private func moveRuleToTop(id: UUID) {
        guard let idx = vpn.config.customRules.firstIndex(where: { $0.id == id }), idx > 0 else { return }
        withAnimation {
            let item = vpn.config.customRules.remove(at: idx)
            vpn.config.customRules.insert(item, at: 0)
        }
        vpn.saveConfigPublic()
    }

    private func moveRuleToBottom(id: UUID) {
        guard let idx = vpn.config.customRules.firstIndex(where: { $0.id == id }),
              idx < vpn.config.customRules.count - 1 else { return }
        withAnimation {
            let item = vpn.config.customRules.remove(at: idx)
            vpn.config.customRules.append(item)
        }
        vpn.saveConfigPublic()
    }

    private func addQuickRule(domain: String, action: String) {
        let clean = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return }
        vpn.config.customRules.insert(RoutingRule(kind: .suffix, value: clean, action: action), at: 0)
        vpn.saveConfigPublic()
        vpn.showToast("已添加到顶部：\(clean) → \(actionLabel(action))")
    }

    private func actionLabel(_ action: String) -> String {
        switch action.lowercased() {
        case "direct", "domestic": return "直连"
        case "proxy", "foreign": return "代理"
        case "block", "reject": return "拦截"
        case "tailscale", "ts": return "Tailscale"
        case "auto": return "自动探测"
        case "invalid": return "无效"
        default: return action
        }
    }

    private func actionColor(_ action: String) -> Color {
        switch action.lowercased() {
        case "direct", "domestic": return .green
        case "proxy", "foreign": return accent
        case "tailscale", "ts": return .purple
        case "block", "reject", "invalid": return .red
        default: return .orange
        }
    }
}

private struct RuleEditorSheet: View {
    let existing: RoutingRule?
    let onSave: (RoutingRule, Bool) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var kind: RuleKind = .suffix
    @State private var value = ""
    @State private var action = "direct"
    @State private var noResolve = false
    @State private var insertAtTop = true

    var body: some View {
        NavigationStack {
            Form {
                Picker("规则类型", selection: $kind) {
                    ForEach(RuleKind.allCases) { k in
                        Text(k.title).tag(k)
                    }
                }
                TextField(kind.placeholder, text: $value)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Picker("动作", selection: $action) {
                    Text("直连 (direct)").tag("direct")
                    Text("代理 (proxy)").tag("proxy")
                    Text("拦截 (block)").tag("block")
                    Text("Tailscale 组网").tag("tailscale")
                }
                if kind == .cidr || kind == .cidr6 || kind == .geoip {
                    Toggle("no-resolve（不主动解析域名）", isOn: $noResolve)
                }
                if existing == nil {
                    Toggle("添加到列表最顶部（优先匹配）", isOn: $insertAtTop)
                }
            }
            .navigationTitle(existing == nil ? "添加规则" : "编辑规则")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        let clean = value.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !clean.isEmpty else { return }
                        onSave(RoutingRule(
                            id: existing?.id ?? UUID(),
                            enabled: existing?.enabled ?? true,
                            kind: kind,
                            value: clean,
                            action: action,
                            noResolve: (kind == .cidr || kind == .cidr6 || kind == .geoip) ? noResolve : false
                        ), insertAtTop)
                        dismiss()
                    }
                    .disabled(value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .onAppear {
                if let existing {
                    kind = existing.kind
                    value = existing.value
                    action = existing.action
                    noResolve = existing.noResolve
                }
            }
        }
    }
}
