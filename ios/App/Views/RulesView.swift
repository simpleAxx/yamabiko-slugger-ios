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
        let laneCount = rules.filter { $0.action.lowercased().hasPrefix("lane:") }.count
        let base = "代理 \(proxyCount) · 直连 \(directCount) · 拦截 \(blockCount)"
        return laneCount > 0 ? base + " · 指定出口 \(laneCount)" : base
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
            List {
                // Ad-block & Enhancement
                Section {
                    NavigationLink {
                        ModulesView()
                    } label: {
                        let en = vpn.config.modules.filter(\.enabled).count
                        HIGRow(
                            icon: "puzzlepiece.extension",
                            iconColor: .ybViolet,
                            title: "模块管理",
                            subtitle: "去广告、重写与脚本增强"
                        ) {
                            Text(vpn.config.modules.isEmpty ? "未安装" : "\(en)/\(vpn.config.modules.count) 已启用")
                                .font(.subheadline.monospacedDigit())
                                .foregroundStyle(en > 0 ? Color.ybViolet : Color.secondary)
                        }
                    }

                    NavigationLink {
                        MitmRewriteView()
                    } label: {
                        HIGRow(
                            icon: "lock.rotation",
                            iconColor: .ybSuccess,
                            title: "HTTPS 解密与重写"
                        ) {
                            Text(vpn.config.mitm.enabled ? "已启用" : "未启用")
                                .font(.subheadline)
                                .foregroundStyle(vpn.config.mitm.enabled ? Color.ybSuccess : Color.secondary)
                        }
                    }

                    HStack(spacing: 12) {
                        HIGIconBadge(systemName: "network.badge.shield.half.filled", color: .ybInfo)
                        Toggle(isOn: $vpn.config.fakeIPEnabled) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("启用 FakeIP")
                                    .font(.body)
                                Text("198.18.0.0/16")
                                    .font(.footnote.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .onChange(of: vpn.config.fakeIPEnabled) { _, _ in vpn.saveConfigPublic() }
                        .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }
                    }
                    .frame(minHeight: 30)
                } header: {
                    Text("去广告与增强")
                } footer: {
                    Text("分流模式（规则 / 全局 / 直连）请在「运行」首页切换。开启 FakeIP 可在规则或直连模式下先执行 HTTPS 去广告与重写。")
                }
                .listRowBackground(Color.ybCard)

                // Rule Subscription & Import (URL hidden in secondary page for privacy)
                Section {
                    NavigationLink {
                        RuleSubscriptionView()
                    } label: {
                        HIGRow(
                            icon: "square.and.arrow.down",
                            iconColor: accent,
                            title: "规则订阅与导入",
                            subtitle: "导入远程规则集、剪贴板规则或刷新列表"
                        ) {
                            Text(vpn.config.customRules.isEmpty ? "未导入" : "\(vpn.config.customRules.count) 条")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    Text("规则源")
                } footer: {
                    Text("当前已导入：\(vpn.config.customRules.count) 条规则 · \(vpn.config.directCIDRs.count) 个直连网段 · \(vpn.config.geoipCNCount) 段中国 IP。")
                }
                .listRowBackground(Color.ybCard)

                // Rule Details
                Section("规则明细") {
                    NavigationLink {
                        CustomRulesListView()
                    } label: {
                        HIGRow(
                            icon: "list.bullet.indent",
                            iconColor: .ybViolet,
                            title: "自定义规则",
                            subtitle: vpn.config.customRules.isEmpty ? nil : ruleBreakdown
                        ) {
                            Text("\(vpn.config.customRules.count) 条")
                                .font(.subheadline.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }

                    NavigationLink {
                        DirectCIDRsView()
                    } label: {
                        HIGRow(
                            icon: "network",
                            iconColor: .ybTeal,
                            title: "直连网段"
                        ) {
                            Text("\(vpn.config.directCIDRs.count) 个")
                                .font(.subheadline.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .listRowBackground(Color.ybCard)

                // Routing Diagnostics
                Section {
                    if vpn.isConnectedOrConnecting, let st = vpn.namesStats {
                        HIGRow(
                            icon: "checkmark.seal.fill",
                            iconColor: .ybSuccess,
                            title: "生效规则 \(st.rulesCount) 条",
                            subtitle: "直连 \(st.directCount) · 代理 \(st.proxyCount) · 拦截 \(st.blockCount)" + (st.laneCount > 0 ? " · 指定出口 \(st.laneCount)" : "")
                        )
                    }

                    HIGTextFieldRow(icon: "magnifyingglass", iconColor: .ybWarning) {
                        HStack(spacing: 8) {
                            TextField("输入域名或 IP 测试", text: $testDomain)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .submitLabel(.search)
                                .onSubmit { runDomainTest() }
                            Button {
                                runDomainTest()
                            } label: {
                                Group {
                                    if testingDomain {
                                        ProgressView()
                                            .scaleEffect(0.85)
                                    } else {
                                        Text("测试")
                                            .fontWeight(.semibold)
                                            .foregroundStyle(accent)
                                    }
                                }
                                .frame(minWidth: YBLayout.minHitHeight, minHeight: YBLayout.minHitHeight)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.borderless)
                            .disabled(testingDomain || testDomain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                    }

                    if let res = testResult {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(res.name)
                                    .font(.subheadline.monospaced().weight(.semibold))
                                    .lineLimit(1)
                                Spacer()
                                HIGPill(
                                    text: ruleActionLabel(res.verdict),
                                    color: ruleActionColor(res.verdict, accent: accent)
                                )
                            }
                            Text(res.matchedBy)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 2)
                    }

                    if vpn.isConnectedOrConnecting {
                        HIGCollapsibleHeaderRow(
                            icon: "clock.arrow.circlepath",
                            iconColor: .ybSlate,
                            title: "最近域名决策",
                            badgeText: "\(vpn.recentNames.count)",
                            isExpanded: showRecentNames
                        ) {
                            withAnimation(.easeInOut(duration: 0.22)) {
                                showRecentNames.toggle()
                            }
                        }

                        if showRecentNames {
                            HIGTextFieldRow(icon: "line.3.horizontal.decrease.circle", iconColor: .ybSlate) {
                                HStack(spacing: 8) {
                                    TextField("筛选域名", text: $nameSearch)
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                    HIGTrailingIconButton(systemName: "arrow.clockwise", accessibilityLabel: "刷新域名决策") {
                                        Task { await vpn.refreshNames() }
                                    }
                                }
                            }

                            ForEach(Array(filteredNames.prefix(40))) { item in
                                HStack(spacing: 10) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(item.name)
                                            .font(.subheadline.monospacedDigit())
                                            .lineLimit(1)
                                        Text(item.by.isEmpty ? item.addrs.joined(separator: ", ") : item.by)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    Spacer(minLength: 6)
                                    Menu {
                                        Button("直连 (direct)") { addQuickRule(domain: item.name, action: "direct") }
                                        Button("代理 (proxy)") { addQuickRule(domain: item.name, action: "proxy") }
                                        Button("拦截 (block)") { addQuickRule(domain: item.name, action: "block") }
                                        if !laneExitCandidates(vpn: vpn).isEmpty {
                                            Menu("指定出口 (lane)") {
                                                ForEach(laneExitCandidates(vpn: vpn).prefix(12), id: \.self) { name in
                                                    Button(name) { addQuickRule(domain: item.name, action: "lane:\(name)") }
                                                }
                                            }
                                        }
                                    } label: {
                                        HIGPill(
                                            text: ruleActionLabel(item.verdict),
                                            color: ruleActionColor(item.verdict, accent: accent)
                                        )
                                    }
                                }
                                .padding(.vertical, 2)
                            }
                        }
                    }
                } header: {
                    Text("分流诊断")
                }
                .listRowBackground(Color.ybCard)
            }
            .yamabikoCompactList()
            .navigationTitle("规则")
            .navigationBarTitleDisplayMode(.large)
            .toolbar {
                if vpn.isConnectedOrConnecting {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("应用并重连") {
                            Task { await vpn.reconnect() }
                        }
                        .font(.subheadline)
                        .disabled(!vpn.hasPendingRuleChanges || vpn.isBusy)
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
        vpn.showToast("已添加到顶部：\(clean) → \(ruleActionLabel(action))", kind: .success)
    }
}

// MARK: - Secondary Page: Rule Subscription & Import

private struct RuleSubscriptionView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme

    private var accent: Color {
        vpn.currentLine.accentColor(for: colorScheme)
    }

    var body: some View {
        @Bindable var vpn = vpn
        // Compact layout unified with the custom-rules list: 32pt rows,
        // 3/12 row insets, single-line subheadline titles with caption2
        // status, and each geo database's download/delete paired as
        // trailing text buttons on one row instead of separate tall rows.
        List {
            Section {
                HIGTextFieldRow(icon: "link", iconColor: .ybInfo) {
                    TextField("https://.../rules.json", text: $vpn.config.rulePackURL)
                        .font(.subheadline)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.done)
                        .onSubmit { vpn.saveConfigPublic() }
                }
                .yamabikoCompactRow()

                HIGActionRow(
                    title: vpn.isUpdatingRules ? "同步中…" : "同步规则",
                    icon: "square.and.arrow.down",
                    iconColor: accent,
                    isLoading: vpn.isUpdatingRules
                ) {
                    vpn.saveConfigPublic()
                    Task { await vpn.syncSubscriptionResources() }
                }
                .disabled(vpn.isUpdatingRules
                          || (vpn.config.rulePackURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                              && vpn.config.subscriptionURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty))
                .yamabikoCompactRow()

                HIGActionRow(
                    title: "从剪贴板导入",
                    icon: "doc.on.clipboard",
                    iconColor: .ybInfo
                ) {
                    if let text = UIPasteboard.general.string, !text.isEmpty {
                        Task { await vpn.importFromClipboard(text, context: .rules) }
                    } else {
                        vpn.showToast("剪贴板为空", kind: .warning)
                    }
                }
                .yamabikoCompactRow()

                HIGActionRow(
                    title: "刷新远程列表",
                    icon: "arrow.clockwise",
                    iconColor: .ybTeal
                ) {
                    Task { await vpn.refreshCustomRuleLists(silent: false) }
                }
                .yamabikoCompactRow()
            } header: {
                Text("规则源")
            } footer: {
                Text("地址留空自动跟随订阅（同面板 rules.json），填写外部地址则以外部为准。已导入 \(vpn.config.customRules.count) 条规则 · \(vpn.config.directCIDRs.count) 个直连网段。")
            }
            .listRowBackground(Color.ybCard)

            Section {
                HStack(spacing: 10) {
                    HIGIconBadge(systemName: "globe.asia.australia.fill", color: .ybViolet)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("启用 Geosite 分类数据")
                            .font(.subheadline)
                            .lineLimit(1)
                        Text("可选下载，只下载规则引用的分类")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }
                    Spacer(minLength: 6)
                    Toggle("", isOn: Binding(
                        get: { vpn.config.geositeDownloadEnabled },
                        set: { vpn.setGeositeDownloadEnabled($0) }
                    ))
                    .labelsHidden()
                    .controlSize(.small)
                    .fixedSize()
                }
                .frame(minHeight: 24)
                .yamabikoCompactRow()

                // Download is never disabled: with no GEOSITE rule the tap
                // fetches the common categories (cn, category-ads-all).
                // Delete only shows when local data actually exists.
                geoDatabaseRow(
                    icon: "arrow.down.circle",
                    iconColor: .ybViolet,
                    title: "Geosite 分类",
                    status: vpn.geositeStatusSummary,
                    hasLocalData: vpn.hasGeositeLocalData,
                    download: { Task { await vpn.downloadGeositeData() } },
                    delete: { vpn.clearGeositeData() }
                )
                .yamabikoCompactRow()

                geoDatabaseRow(
                    icon: "arrow.down.circle",
                    iconColor: .ybWarning,
                    title: "GeoIP 中国 IP 库",
                    status: vpn.geoipStatusSummary,
                    hasLocalData: vpn.config.geoipCNCount > 0,
                    download: { Task { await vpn.downloadGeoIPData() } },
                    delete: { vpn.clearGeoIPData() }
                )
                .yamabikoCompactRow()
            } header: {
                Text("Geo 数据库")
            } footer: {
                Text("不用的人不下载，只用自己的规则不受影响。")
            }
            .listRowBackground(Color.ybCard)

            Section {
                HIGActionRow(
                    title: "清空全部规则",
                    icon: "trash",
                    iconColor: .ybDanger,
                    role: .destructive
                ) {
                    vpn.clearAllImportedRules()
                }
                .yamabikoCompactRow()
            }
            .listRowBackground(Color.ybCard)
        }
        .yamabikoCompactList()
        .environment(\.defaultMinListRowHeight, 44)
        .navigationTitle("规则订阅与导入")
        .navigationBarTitleDisplayMode(.inline)
    }

    /// One compact row per geo database: status as caption2 subtitle,
    /// download/delete as paired trailing text buttons (same density as
    /// the custom-rules rows' trailing captions).
    private func geoDatabaseRow(
        icon: String,
        iconColor: Color,
        title: String,
        status: String,
        hasLocalData: Bool,
        download: @escaping () -> Void,
        delete: @escaping () -> Void
    ) -> some View {
        HIGRow(icon: icon, iconColor: iconColor, title: title, subtitle: status) {
            HStack(spacing: 12) {
                Button("下载", action: download)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(accent)
                    .buttonStyle(.borderless)
                    .accessibilityLabel("下载或更新\(title)")
                if hasLocalData {
                    Button("删除", role: .destructive, action: delete)
                        .font(.caption.weight(.semibold))
                        .buttonStyle(.borderless)
                        .accessibilityLabel("删除\(title)本地数据")
                }
            }
            .fixedSize()
        }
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
            case "lane": matchFilter = rule.action.lowercased().hasPrefix("lane:")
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
                    Text("出口").tag("lane")
                    Text("列表").tag("list")
                }
                .pickerStyle(.segmented)
            }
            .listRowBackground(Color.ybCard)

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
                        // Compact single-line row: mini enable switch, value,
                        // then kind/action as trailing caption. Tap (or the
                        // leading swipe / context menu) edits the rule.
                        HStack(spacing: 8) {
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
                                .controlSize(.mini)
                                .fixedSize()
                            }

                            Button {
                                if !isReordering {
                                    editingRule = rule
                                }
                            } label: {
                                HStack(spacing: 6) {
                                    Text(rule.value)
                                        .font(.subheadline.monospaced())
                                        .foregroundStyle(rule.enabled ? .primary : .secondary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Spacer(minLength: 4)
                                    Text(rule.kind.shortTitle + (rule.noResolve ? " · no-resolve" : ""))
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                        .fixedSize()
                                    Text(ruleActionLabel(rule.action))
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(ruleActionColor(rule.action, accent: accent))
                                        .lineLimit(1)
                                        .fixedSize()
                                    if !isReordering {
                                        Image(systemName: "chevron.right")
                                            .font(.system(size: 10, weight: .semibold))
                                            .foregroundStyle(.tertiary)
                                    }
                                }
                                .contentShape(Rectangle())
                                .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }
                            }
                            .buttonStyle(.plain)

                            if isReordering, let idx = fullIdx, searchText.isEmpty, actionFilter == "all" {
                                HStack(spacing: 4) {
                                    HIGTrailingIconButton(systemName: "arrow.up.to.line", color: accent, accessibilityLabel: "置顶") {
                                        moveRuleToTop(id: rule.id)
                                    }
                                    .disabled(idx == 0)

                                    HIGTrailingIconButton(systemName: "chevron.up", color: accent, accessibilityLabel: "上移") {
                                        moveRule(id: rule.id, offset: -1)
                                    }
                                    .disabled(idx == 0)

                                    HIGTrailingIconButton(systemName: "chevron.down", color: accent, accessibilityLabel: "下移") {
                                        moveRule(id: rule.id, offset: 1)
                                    }
                                    .disabled(idx >= vpn.config.customRules.count - 1)
                                }
                            }
                        }
                        .frame(minHeight: 26)
                        .yamabikoCompactRow()
                        .contextMenu {
                            Button { editingRule = rule } label: {
                                Label("编辑规则", systemImage: "pencil")
                            }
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
                        .swipeActions(edge: .leading) {
                            Button {
                                editingRule = rule
                            } label: {
                                Label("编辑", systemImage: "pencil")
                            }
                            .tint(accent)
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
            } footer: {
                Text("点按规则行（或右滑、长按）可修改类型、内容与动作；修改保存后点「应用并重连」生效。")
            }
            .listRowBackground(Color.ybCard)
        }
        .yamabikoCompactList()
        .environment(\.defaultMinListRowHeight, 44)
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
                HIGTextFieldRow(icon: "plus.circle.fill", iconColor: .ybTeal) {
                    HStack(spacing: 8) {
                        TextField("新增直连网段，如 192.168.0.0/16", text: $newDirectCIDR)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .onSubmit { addDirectCIDR() }
                        Button("添加") { addDirectCIDR() }
                            .buttonStyle(.borderless)
                            .fontWeight(.semibold)
                            .disabled(newDirectCIDR.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
            .listRowBackground(Color.ybCard)

            Section("已配置网段（\(filteredCIDRs.count)）") {
                ForEach(filteredCIDRs, id: \.self) { cidr in
                    HIGRow(
                        icon: "network",
                        iconColor: .ybTeal,
                        title: cidr
                    )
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
            .listRowBackground(Color.ybCard)
        }
        .yamabikoCompactList()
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

/// Mesh exit candidates for lane rules: live exit-capable peers first,
/// configured node names as offline fallback (node names match Mesh names).
@MainActor
private func laneExitCandidates(vpn: VPNManager) -> [String] {
    var out: [String] = []
    if let peers = vpn.telemetry?.meshPeers {
        for entry in peers {
            let parts = entry.split(separator: "|").map(String.init)
            guard parts.count > 2, parts[2].lowercased() == "exit" else { continue }
            let rawLabel = parts.first ?? ""
            let name: String = {
                if let r = rawLabel.range(of: " ("), rawLabel.hasSuffix(")") {
                    return String(rawLabel[..<r.lowerBound])
                }
                return rawLabel
            }()
            if !name.isEmpty && !out.contains(name) { out.append(name) }
        }
    }
    if out.isEmpty {
        for node in vpn.config.nodes where node.nodeType == .tsubasa {
            let name = node.name.replacingOccurrences(of: "-v6", with: "", options: .caseInsensitive)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if !name.isEmpty && !out.contains(name) { out.append(name) }
        }
    }
    return out
}

private func ruleActionLabel(_ action: String) -> String {
    if action.lowercased().hasPrefix("lane:") {
        return "出口:\(String(action.dropFirst(5)))"
    }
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
    if action.lowercased().hasPrefix("lane:") { return .ybTeal }
    switch action.lowercased() {
    case "direct", "domestic": return .ybSuccess
    case "proxy", "foreign": return accent
    case "block", "reject", "invalid": return .ybDanger
    default: return .ybWarning
    }
}

private struct RuleEditorSheet: View {
    let existing: RoutingRule?
    let onSave: (RoutingRule, Bool) -> Void

    @Environment(VPNManager.self) private var vpn
    @Environment(\.dismiss) private var dismiss
    @State private var kind: RuleKind = .suffix
    @State private var value = ""
    @State private var action = "direct"
    @State private var laneNode = ""
    @State private var noResolve = false
    @State private var enabled = true
    @State private var insertAtTop = true

    private var isLane: Bool { action == "lane" }
    private var laneCandidates: [String] {
        var names = laneExitCandidates(vpn: vpn)
        if !laneNode.isEmpty && !names.contains(where: { $0.lowercased() == laneNode.lowercased() }) {
            names.insert(laneNode, at: 0)
        }
        return names
    }
    /// Inline validation for kinds with a strict syntax; nil = saveable.
    private var valueError: String? {
        let clean = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.isEmpty { return nil }
        switch kind {
        case .cidr:
            return CustomRuleEngine.parseCIDR(clean) == nil ? "IPv4 网段格式无效，如 203.0.113.0/24" : nil
        case .cidr6:
            return IPv6CIDR.parse(clean) == nil ? "IPv6 网段格式无效，如 2001:db8::/32" : nil
        case .list:
            let url = URL(string: clean)
            return (url?.scheme == "https" || url?.scheme == "http") && url?.host != nil
                ? nil : "规则列表需要 http(s) URL"
        case .suffix, .domain:
            return clean.contains(" ") || clean.contains("/") ? "域名不能包含空格或 /" : nil
        case .keyword, .geoip, .geosite, .match:
            return nil
        }
    }

    private var effectiveAction: String {
        isLane ? "lane:\(laneNode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())" : action
    }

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
                if let valueError {
                    Text(valueError)
                        .font(.caption)
                        .foregroundStyle(.ybDanger)
                }
                Picker("动作", selection: $action) {
                    Text("直连 (direct)").tag("direct")
                    Text("代理 (proxy)").tag("proxy")
                    Text("拦截 (block)").tag("block")
                    Text("指定出口 (lane)").tag("lane")
                }
                if isLane {
                    if laneCandidates.isEmpty {
                        TextField("出口节点名，如 osaka", text: $laneNode)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    } else {
                        Picker("出口节点", selection: $laneNode) {
                            ForEach(laneCandidates, id: \.self) { name in
                                Text(name).tag(name)
                            }
                        }
                    }
                    Text("命中流量经当前入口节点 relay 到所选 Mesh 出口，与默认出口并行；出口不可用时该流量直接失败，不会改走默认出口。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                if kind == .cidr || kind == .cidr6 || kind == .geoip {
                    Toggle("no-resolve（不主动解析域名）", isOn: $noResolve)
                }
                if kind == .geosite {
                    Text("填社区分类名，如 netflix、cn、geolocation-!cn（非国内）。分类数据可选下载（不下载不生效），规则顺序决定优先：国外分类放前面走代理，cn 放后面直连。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    if vpn.isGeositeCategoryDownloaded(value) {
                        Label("该分类已下载", systemImage: "checkmark.circle.fill")
                            .font(.footnote)
                            .foregroundStyle(.ybSuccess)
                    } else {
                        Button {
                            Task { await vpn.downloadGeositeData(category: value) }
                        } label: {
                            Label("下载该 Geosite 分类", systemImage: "arrow.down.circle")
                        }
                        .disabled(value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
                if kind == .list {
                    Text("填规则列表 URL（Clash classical / 域名集 / IP 集均可），每日自动刷新并展开为后缀/CIDR 规则，动作以本条为准。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Toggle("启用此规则", isOn: $enabled)
                if existing == nil {
                    Toggle("添加到列表最顶部（优先匹配）", isOn: $insertAtTop)
                }
            }
            .yamabikoCompactList()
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
                            enabled: enabled,
                            kind: kind,
                            value: clean,
                            action: effectiveAction,
                            noResolve: (kind == .cidr || kind == .cidr6 || kind == .geoip) ? noResolve : false
                        ), insertAtTop)
                        dismiss()
                    }
                    .disabled(value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                              || valueError != nil
                              || (isLane && CustomRuleEngine.canonicalLaneSpec(laneNode) == nil))
                }
            }
            .onAppear {
                if let existing {
                    kind = existing.kind
                    value = existing.value
                    if let spec = CustomRuleEngine.laneSpec(of: existing.action) {
                        action = "lane"
                        laneNode = spec
                    } else {
                        // Imported packs may carry alias actions the picker
                        // has no tag for; normalise so editing never shows
                        // a blank selection or rewrites the action silently
                        // to something else on save.
                        switch existing.action.lowercased() {
                        case "direct", "domestic": action = "direct"
                        case "proxy", "foreign": action = "proxy"
                        case "block", "reject": action = "block"
                        default: action = "direct"
                        }
                    }
                    noResolve = existing.noResolve
                    enabled = existing.enabled
                }
                if laneNode.isEmpty {
                    laneNode = laneExitCandidates(vpn: vpn).first ?? ""
                }
            }
        }
    }
}
