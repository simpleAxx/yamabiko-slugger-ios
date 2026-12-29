import SwiftUI
import TsubasaCore
import UIKit
import YamabikoShared

struct RulesView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme
    @State private var testDomain = ""
    @State private var testResult: NameTryResult?
    @State private var testingDomain = false
    @State private var nameSearch = ""
    @State private var showRecentNames = false

    private var accent: Color {
        vpn.currentLine.accentColor(for: colorScheme)
    }

    private var ruleBreakdown: String {
        let rules = vpn.config.customRules
        let proxyCount = rules.filter { $0.action.lowercased() == "proxy" }.count
        let directCount = rules.filter { $0.action.lowercased() == "direct" }.count
        let blockCount = rules.filter { $0.action.lowercased() == "block" }.count
        return "代理 \(proxyCount) · 直连 \(directCount) · 拦截 \(blockCount)"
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
                    NavigationLink {
                        ModulesView()
                    } label: {
                        HStack {
                            Label("模块管理（去广告 / 脚本）", systemImage: "puzzlepiece.extension")
                            Spacer()
                            let en = vpn.config.modules.filter(\.enabled).count
                            Text(vpn.config.modules.isEmpty ? "未安装" : "\(en)/\(vpn.config.modules.count) 已启用")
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

                    Toggle("启用 FakeIP (198.18.0.0/16)", isOn: $vpn.config.fakeIPEnabled)
                        .onChange(of: vpn.config.fakeIPEnabled) { _, _ in vpn.saveConfigPublic() }
                } header: {
                    Text("去广告与增强")
                } footer: {
                    Text("分流模式（规则 / 全局 / 直连）请在「运行」首页切换。开启 FakeIP 可在规则或直连模式下先执行 HTTPS 去广告与重写。")
                }

                Section {
                    TextField("https://.../rules.json", text: $vpn.config.rulePackURL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.done)
                        .onSubmit { vpn.saveConfigPublic() }

                    HStack(spacing: 12) {
                        Button {
                            vpn.saveConfigPublic()
                            let target = vpn.config.rulePackURL
                            Task { await vpn.importRulePackFromURL(target) }
                        } label: {
                            HStack(spacing: 6) {
                                if vpn.isUpdatingRules { ProgressView() } else { Image(systemName: "square.and.arrow.down") }
                                Text(vpn.isUpdatingRules ? "同步中…" : "同步规则")
                            }
                        }
                        .disabled(vpn.isUpdatingRules || vpn.config.rulePackURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                        Spacer()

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
                            Label("剪贴板导入", systemImage: "doc.on.clipboard")
                        }
                    }
                    .buttonStyle(.borderless)

                    HStack(spacing: 12) {
                        Button {
                            Task { await vpn.refreshCustomRuleLists(silent: false) }
                        } label: {
                            Label("刷新远程列表", systemImage: "arrow.clockwise")
                        }

                        Spacer()

                        Button(role: .destructive) {
                            vpn.clearAllImportedRules()
                        } label: {
                            Label("清空全部", systemImage: "trash")
                        }
                    }
                    .buttonStyle(.borderless)
                } header: {
                    Text("规则订阅与导入")
                } footer: {
                    Text("当前已导入：\(vpn.config.customRules.count) 条规则 · \(vpn.config.directCIDRs.count) 个直连网段 · \(vpn.config.geoipCNCount) 段中国 IP。")
                }

                Section("规则明细") {
                    NavigationLink {
                        CustomRulesListView()
                    } label: {
                        HStack {
                            Label("自定义规则", systemImage: "list.bullet.indent")
                            Spacer()
                            VStack(alignment: .trailing, spacing: 2) {
                                Text("\(vpn.config.customRules.count) 条")
                                    .font(.subheadline.monospacedDigit())
                                    .foregroundStyle(.primary)
                                if !vpn.config.customRules.isEmpty {
                                    Text(ruleBreakdown)
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                    }

                    NavigationLink {
                        DirectCIDRsView()
                    } label: {
                        HStack {
                            Label("直连网段", systemImage: "network")
                            Spacer()
                            Text("\(vpn.config.directCIDRs.count) 个")
                                .font(.subheadline.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                Section {
                    if vpn.isConnectedOrConnecting, let st = vpn.namesStats {
                        HStack {
                            Text("生效规则 \(st.rulesCount) 条")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.green)
                            Spacer()
                            Text("直连 \(st.directCount) · 代理 \(st.proxyCount) · 拦截 \(st.blockCount)")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }

                    HStack {
                        TextField("输入域名或 IP 测试（如 google.com / 8.8.8.8）", text: $testDomain)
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
                                Text(ruleActionLabel(res.verdict))
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 2)
                                    .background(ruleActionColor(res.verdict, accent: accent).opacity(0.16))
                                    .foregroundStyle(ruleActionColor(res.verdict, accent: accent))
                                    .clipShape(Capsule())
                            }
                            Text(res.matchedBy)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    if vpn.isConnectedOrConnecting {
                        DisclosureGroup("最近域名决策（\(vpn.recentNames.count)）", isExpanded: $showRecentNames) {
                            HStack {
                                TextField("筛选域名", text: $nameSearch)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                Button {
                                    Task { await vpn.refreshNames() }
                                } label: {
                                    Image(systemName: "arrow.clockwise")
                                }
                                .buttonStyle(.borderless)
                            }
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
                                        Text(ruleActionLabel(item.verdict))
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 3)
                                            .background(ruleActionColor(item.verdict, accent: accent).opacity(0.15))
                                            .foregroundStyle(ruleActionColor(item.verdict, accent: accent))
                                            .clipShape(Capsule())
                                    }
                                }
                            }
                        }
                    }
                } header: {
                    Text("分流诊断")
                }
            }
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

    private func addQuickRule(domain: String, action: String) {
        let clean = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return }
        vpn.config.customRules.insert(RoutingRule(kind: .suffix, value: clean, action: action), at: 0)
        vpn.saveConfigPublic()
        vpn.showToast("已添加到顶部：\(clean) → \(ruleActionLabel(action))")
    }
}

// MARK: - Secondary Page: Custom Rules List (Searchable & Filterable)

private struct CustomRulesListView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme
    @State private var searchText = ""
    @State private var actionFilter = "all"
    @State private var showingAddRule = false
    @State private var editingRule: RoutingRule?
    @State private var isReordering = false

    private var accent: Color {
        vpn.currentLine.accentColor(for: colorScheme)
    }

    private var filteredRules: [RoutingRule] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return vpn.config.customRules.filter { rule in
            let matchFilter: Bool
            switch actionFilter {
            case "proxy": matchFilter = rule.action.lowercased() == "proxy"
            case "direct": matchFilter = rule.action.lowercased() == "direct"
            case "block": matchFilter = rule.action.lowercased() == "block"
            case "list": matchFilter = rule.kind == .list
            default: matchFilter = true
            }
            if !matchFilter { return false }
            if q.isEmpty { return true }
            return rule.value.lowercased().contains(q) || rule.kind.shortTitle.lowercased().contains(q)
        }
    }

    var body: some View {
        List {
            Section {
                Picker("筛选", selection: $actionFilter) {
                    Text("全部").tag("all")
                    Text("代理").tag("proxy")
                    Text("直连").tag("direct")
                    Text("拦截").tag("block")
                    Text("列表").tag("list")
                }
                .pickerStyle(.segmented)
            }

            Section {
                if filteredRules.isEmpty {
                    ContentUnavailableView(
                        "无匹配规则",
                        systemImage: "line.3.horizontal.decrease.circle",
                        description: Text("点击右上角 + 添加规则，或切换筛选条件。")
                    )
                } else {
                    ForEach(filteredRules) { rule in
                        let fullIdx = vpn.config.customRules.firstIndex(where: { $0.id == rule.id })
                        HStack(spacing: 10) {
                            if !isReordering {
                                Toggle("", isOn: Binding(
                                    get: { rule.enabled },
                                    set: { val in
                                        if let idx = fullIdx {
                                            vpn.config.customRules[idx].enabled = val
                                            vpn.saveConfigPublic()
                                        }
                                    }
                                ))
                                .labelsHidden()
                                .fixedSize()
                            }

                            Button {
                                if !isReordering {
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
                                        Text("→ \(ruleActionLabel(rule.action))")
                                            .font(.caption2.weight(.medium))
                                            .foregroundStyle(ruleActionColor(rule.action, accent: accent))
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

                            if isReordering, let idx = fullIdx, searchText.isEmpty, actionFilter == "all" {
                                HStack(spacing: 6) {
                                    Button {
                                        moveRuleToTop(id: rule.id)
                                    } label: {
                                        Image(systemName: "arrow.up.to.line").font(.caption.weight(.semibold))
                                    }
                                    .buttonStyle(.borderless)
                                    .disabled(idx == 0)

                                    Button {
                                        moveRule(id: rule.id, offset: -1)
                                    } label: {
                                        Image(systemName: "chevron.up").font(.caption.weight(.semibold))
                                    }
                                    .buttonStyle(.borderless)
                                    .disabled(idx == 0)

                                    Button {
                                        moveRule(id: rule.id, offset: 1)
                                    } label: {
                                        Image(systemName: "chevron.down").font(.caption.weight(.semibold))
                                    }
                                    .buttonStyle(.borderless)
                                    .disabled(idx >= vpn.config.customRules.count - 1)
                                }
                                .foregroundStyle(accent)
                            }
                        }
                        .contextMenu {
                            if let idx = fullIdx {
                                if idx > 0 {
                                    Button { moveRuleToTop(id: rule.id) } label: {
                                        Label("移到最顶部", systemImage: "arrow.up.to.line")
                                    }
                                    Button { moveRule(id: rule.id, offset: -1) } label: {
                                        Label("上移一位", systemImage: "arrow.up")
                                    }
                                }
                                if idx < vpn.config.customRules.count - 1 {
                                    Button { moveRule(id: rule.id, offset: 1) } label: {
                                        Label("下移一位", systemImage: "arrow.down")
                                    }
                                    Button { moveRuleToBottom(id: rule.id) } label: {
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
                        guard searchText.isEmpty && actionFilter == "all" else { return }
                        vpn.config.customRules.move(fromOffsets: source, toOffset: destination)
                        vpn.saveConfigPublic()
                    }
                }
            } header: {
                Text("共 \(filteredRules.count) / \(vpn.config.customRules.count) 条")
            }
        }
        .searchable(text: $searchText, prompt: "搜索域名、IP 或规则类型")
        .environment(\.editMode, .constant(isReordering && searchText.isEmpty && actionFilter == "all" ? .active : .inactive))
        .navigationTitle("自定义规则")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                if vpn.config.customRules.count > 1 && searchText.isEmpty && actionFilter == "all" {
                    Button {
                        withAnimation { isReordering.toggle() }
                    } label: {
                        Text(isReordering ? "完成" : "排序")
                    }
                }
                Button {
                    showingAddRule = true
                } label: {
                    Image(systemName: "plus")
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
}

// MARK: - Secondary Page: Direct CIDRs

private struct DirectCIDRsView: View {
    @Environment(VPNManager.self) private var vpn
    @State private var searchText = ""
    @State private var newDirectCIDR = ""

    private var filteredCIDRs: [String] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return vpn.config.directCIDRs }
        return vpn.config.directCIDRs.filter { $0.lowercased().contains(q) }
    }

    var body: some View {
        List {
            Section {
                HStack {
                    TextField("新增直连网段，如 192.168.0.0/16", text: $newDirectCIDR)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .onSubmit { addDirectCIDR() }
                    Button("添加") { addDirectCIDR() }
                        .buttonStyle(.borderless)
                        .disabled(newDirectCIDR.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }

            Section("已配置网段（\(filteredCIDRs.count)）") {
                ForEach(filteredCIDRs, id: \.self) { cidr in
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
            }
        }
        .searchable(text: $searchText, prompt: "搜索网段")
        .navigationTitle("直连网段")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func addDirectCIDR() {
        let c = newDirectCIDR.trimmingCharacters(in: .whitespacesAndNewlines)
        if !c.isEmpty && !vpn.config.directCIDRs.contains(c) {
            vpn.config.directCIDRs.append(c)
            newDirectCIDR = ""
            vpn.saveConfigPublic()
        }
    }
}

private func ruleActionLabel(_ action: String) -> String {
    switch action.lowercased() {
    case "direct", "domestic": return "直连"
    case "proxy", "foreign": return "代理"
    case "block", "reject": return "拦截"
    case "auto": return "自动探测"
    case "invalid": return "无效"
    default: return action
    }
}

private func ruleActionColor(_ action: String, accent: Color) -> Color {
    switch action.lowercased() {
    case "direct", "domestic": return .green
    case "proxy", "foreign": return accent
    case "block", "reject", "invalid": return .red
    default: return .orange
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
