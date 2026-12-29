import SwiftUI
import UIKit
import YamabikoShared

struct NodesView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme

    @AppStorage("nodes.meshExpanded") private var meshExpanded = false
    @AppStorage("nodes.subExpanded") private var subExpanded = false
    @AppStorage("nodes.manualExpanded") private var manualExpanded = false

    @State private var showImportSheet = false
    @State private var editingNode: NodeConfig?
    @State private var showNewNodeSheet = false
    @State private var searchText = ""
    @State private var reconnectingMesh = false

    private var trimmedSearch: String {
        searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    private var isSearching: Bool {
        !trimmedSearch.isEmpty
    }

    private var subNodes: [NodeConfig] {
        filtered(vpn.config.nodes.filter { $0.source == .subscription })
    }

    private var manualNodes: [NodeConfig] {
        filtered(vpn.config.nodes.filter { $0.source == .manual })
    }

    private var allMeshPeers: [MeshPeerItem] {
        guard let peers = vpn.telemetry?.meshPeers else { return [] }
        return peers.map(parseMeshPeer)
    }

    private var filteredMeshPeers: [MeshPeerItem] {
        guard isSearching else { return allMeshPeers }
        return allMeshPeers.filter {
            $0.name.lowercased().contains(trimmedSearch)
                || $0.ip.lowercased().contains(trimmedSearch)
                || $0.meta.lowercased().contains(trimmedSearch)
        }
    }

    private var accent: Color {
        vpn.currentLine.accentColor(for: colorScheme)
    }

    private func filtered(_ list: [NodeConfig]) -> [NodeConfig] {
        guard isSearching else { return list }
        return list.filter {
            $0.name.lowercased().contains(trimmedSearch) || $0.server.lowercased().contains(trimmedSearch)
        }
    }

    var body: some View {
        NavigationStack {
            nodeListView
                .navigationTitle("节点")
                .navigationBarTitleDisplayMode(.large)
                .searchable(text: $searchText, prompt: "搜索节点名、地址或组网设备")
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) {
                        Menu {
                            Button {
                                if let clip = UIPasteboard.general.string, !clip.isEmpty {
                                    vpn.importLinks(from: clip)
                                } else {
                                    vpn.showToast("剪贴板为空")
                                }
                            } label: {
                                Label("从剪贴板批量导入", systemImage: "doc.on.clipboard")
                            }
                            Button {
                                showImportSheet = true
                            } label: {
                                Label("导入 tsubasa:// 链接", systemImage: "link.badge.plus")
                            }
                            Button {
                                showNewNodeSheet = true
                            } label: {
                                Label("手动添加节点", systemImage: "plus")
                            }
                        } label: {
                            Image(systemName: "plus")
                                .font(.body.weight(.semibold))
                        }
                        .accessibilityLabel("添加节点")
                    }
                }
                .sheet(isPresented: $showImportSheet) {
                    ImportNodeSheet()
                }
                .sheet(isPresented: $showNewNodeSheet) {
                    NodeEditorSheet(initialNode: nil)
                }
                .sheet(item: $editingNode) { node in
                    NodeEditorSheet(initialNode: node)
                }
        }
    }

    private var nodeListView: some View {
        @Bindable var vpn = vpn
        let subActiveName = subNodes.first(where: { $0.id == vpn.activeNode?.id })?.name
        let manualActiveName = manualNodes.first(where: { $0.id == vpn.activeNode?.id })?.name
        let meshIsExpanded = meshExpanded || isSearching
        let subIsExpanded = subExpanded || isSearching
        let manualIsExpanded = manualExpanded || isSearching

        return List {
            // Subscription
            Section {
                HIGTextFieldRow(icon: "link", iconColor: .blue) {
                    TextField("https://.../nodes.txt", text: $vpn.config.subscriptionURL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.done)
                        .onSubmit { vpn.saveConfigPublic() }
                }

                HIGActionRow(
                    title: vpn.refreshingSub ? "拉取中…" : "更新订阅",
                    icon: "arrow.clockwise",
                    iconColor: accent,
                    isLoading: vpn.refreshingSub
                ) {
                    vpn.saveConfigPublic()
                    Task { await vpn.refreshSubscription(silent: false) }
                }
                .disabled(vpn.refreshingSub || vpn.config.subscriptionURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                HIGActionRow(
                    title: vpn.probingNodes ? "测速中…" : "全部测延迟",
                    icon: "speedometer",
                    iconColor: .orange,
                    isLoading: vpn.probingNodes
                ) {
                    Task { await vpn.probeAllNodes() }
                }
                .disabled(vpn.probingNodes || vpn.config.nodes.isEmpty)
            } header: {
                Text("订阅")
            } footer: {
                if !vpn.config.lastSubscriptionUpdate.isEmpty {
                    Text("上次更新：\(vpn.config.lastSubscriptionUpdate) · 检查周期：每 \(vpn.config.checkIntervalHours) 小时")
                } else {
                    Text("填入专属订阅地址后自动上报本机 X-Device-Id 与版本信息；重新拉取保留手动节点。")
                }
            }

            // Tsubasa Mesh (Collapsible)
            Section {
                HStack(spacing: 12) {
                    HIGIconBadge(systemName: "network", color: .cyan)
                    Toggle(isOn: Binding(
                        get: { vpn.config.meshEnabled },
                        set: { val in
                            Task { await vpn.setMeshEnabled(val) }
                        }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("启用 Mesh 组网")
                                .font(.body)
                                .foregroundStyle(.primary)
                            Text(meshStatusSubtitle)
                                .font(.footnote)
                                .foregroundStyle(meshStatusColor)
                                .lineLimit(2)
                        }
                    }
                    .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }
                }
                .frame(minHeight: 30)
                .disabled(vpn.isBusy)

                if vpn.config.meshEnabled && vpn.isConnectedOrConnecting {
                    HIGActionRow(
                        title: reconnectingMesh ? "正在重连组网…" : "重连组网",
                        icon: "arrow.triangle.2.circlepath",
                        iconColor: .cyan,
                        isLoading: reconnectingMesh
                    ) {
                        reconnectingMesh = true
                        Task {
                            await vpn.reconnectMesh()
                            reconnectingMesh = false
                        }
                    }
                    .disabled(reconnectingMesh || vpn.isBusy)
                }

                if vpn.config.meshEnabled, !filteredMeshPeers.isEmpty {
                    HIGCollapsibleHeaderRow(
                        icon: "macbook.and.iphone",
                        iconColor: .cyan,
                        title: "组网设备",
                        subtitle: meshIsExpanded ? "点击设备可复制内网 IP" : "点击展开查看内网地址与延迟",
                        badgeText: "\(filteredMeshPeers.count) 台",
                        isExpanded: meshIsExpanded
                    ) {
                        withAnimation(.easeInOut(duration: 0.22)) {
                            meshExpanded.toggle()
                        }
                    }

                    if meshIsExpanded {
                        ForEach(filteredMeshPeers) { peer in
                            meshPeerRow(peer)
                        }
                    }
                }
            } header: {
                Text("Tsubasa Mesh 组网")
            } footer: {
                Text("由 serve-hub 按用户权限控制（默认仅管理员开启）。点击设备可一键复制 Mesh 内网 IP 用于远程直连。")
            }

            // Subscription Nodes (Collapsible)
            if !subNodes.isEmpty {
                Section {
                    HIGCollapsibleHeaderRow(
                        icon: "globe.asia.australia.fill",
                        iconColor: .indigo,
                        title: "订阅节点",
                        subtitle: subActiveName.map { "当前：\($0)" },
                        badgeText: "\(subNodes.count)",
                        isExpanded: subIsExpanded
                    ) {
                        withAnimation(.easeInOut(duration: 0.22)) {
                            subExpanded.toggle()
                        }
                    }

                    if subIsExpanded {
                        ForEach(subNodes) { node in
                            nodeRow(node)
                        }
                        .onDelete { offsets in
                            for idx in offsets {
                                vpn.deleteNode(subNodes[idx])
                            }
                        }
                    }
                } header: {
                    Text("订阅节点")
                }
            }

            // Manual Nodes (Collapsible)
            if !manualNodes.isEmpty {
                Section {
                    HIGCollapsibleHeaderRow(
                        icon: "server.rack",
                        iconColor: .teal,
                        title: "手动节点",
                        subtitle: manualActiveName.map { "当前：\($0)" },
                        badgeText: "\(manualNodes.count)",
                        isExpanded: manualIsExpanded
                    ) {
                        withAnimation(.easeInOut(duration: 0.22)) {
                            manualExpanded.toggle()
                        }
                    }

                    if manualIsExpanded {
                        ForEach(manualNodes) { node in
                            nodeRow(node)
                        }
                        .onDelete { offsets in
                            for idx in offsets {
                                vpn.deleteNode(manualNodes[idx])
                            }
                        }
                    }
                } header: {
                    Text("手动节点")
                }
            }

            if subNodes.isEmpty && manualNodes.isEmpty && filteredMeshPeers.isEmpty {
                Section {
                    ContentUnavailableView {
                        Label(isSearching ? "无匹配结果" : "还没有节点", systemImage: isSearching ? "magnifyingglass" : "point.3.connected.trianglepath.dotted")
                    } description: {
                        Text(isSearching ? "换个关键词试试。" : "填写上方订阅地址拉取，或点击右上角 + 导入节点链接。")
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
    }

    private var meshStatusSubtitle: String {
        if !vpn.config.meshEnabled {
            return "已关闭（0 MB 内存）"
        }
        if let status = vpn.telemetry?.meshStatus, !status.isEmpty {
            return status
        }
        return vpn.isConnectedOrConnecting ? "正在同步 Mesh 状态…" : "连接 VPN 后按面板权限自动入网"
    }

    private var meshStatusColor: Color {
        guard vpn.config.meshEnabled, let status = vpn.telemetry?.meshStatus else { return .secondary }
        if status.hasPrefix("已入网") { return .green }
        if status.contains("403") || status.contains("失败") { return .orange }
        return .secondary
    }

    private func meshPeerRow(_ peer: MeshPeerItem) -> some View {
        let isDirect = peer.meta.contains("直连")
        let badgeColor: Color = isDirect ? .green : .orange

        return Button {
            if !peer.ip.isEmpty {
                UIPasteboard.general.string = peer.ip
                vpn.showToast("已复制 \(peer.name) 内网 IP: \(peer.ip)")
            }
        } label: {
            HIGRow(
                icon: meshPeerIcon(for: peer.name),
                iconColor: badgeColor,
                title: peer.name,
                subtitle: "\(peer.name).internal"
            ) {
                HStack(spacing: 8) {
                    VStack(alignment: .trailing, spacing: 3) {
                        if !peer.meta.isEmpty {
                            HIGPill(text: peer.meta, color: badgeColor)
                        }
                        if !peer.ip.isEmpty {
                            Text(peer.ip)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                        }
                    }
                    if !peer.ip.isEmpty {
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 13, weight: .regular))
                            .foregroundStyle(.tertiary)
                    }
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func meshPeerIcon(for name: String) -> String {
        let lower = name.lowercased()
        if lower.contains("iphone") || lower.contains("ipad") || lower.contains("ios") {
            return "iphone"
        }
        if lower.contains("win") || lower.contains("mac") || lower.contains("pc") {
            return "desktopcomputer"
        }
        return "server.rack"
    }

    private func nodeRow(_ node: NodeConfig) -> some View {
        let isSelected = vpn.activeNode?.id == node.id
        let probe = vpn.probeResults[node.id]

        return HStack(spacing: 12) {
            Button {
                Task { await vpn.switchNode(node) }
            } label: {
                HStack(spacing: 12) {
                    Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                        .font(.system(size: 20, weight: .medium))
                        .foregroundStyle(isSelected ? accent : .secondary.opacity(0.45))
                        .frame(width: 29, height: 29)

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(node.name)
                                .font(.body.weight(isSelected ? .semibold : .regular))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            HIGPill(text: node.obfsShortName, color: accent)
                            if node.pqEnabled {
                                HIGPill(text: "PQ", color: .secondary)
                            }
                        }
                        Text(node.server)
                            .font(.footnote.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Spacer(minLength: 4)

            if let probe {
                Button {
                    Task { await vpn.probeSingleNode(node) }
                } label: {
                    Text(probe.ok ? "\(probe.rttMs)ms" : probe.message)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(probe.ok ? (probe.rttMs < 150 ? Color.green : Color.orange) : Color.red)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("重新测试延迟")
            }

            HIGTrailingIconButton(systemName: "doc.on.doc", accessibilityLabel: "复制节点链接") {
                UIPasteboard.general.string = node.shareURI
                vpn.showToast("已复制「\(node.name)」链接")
            }

            HIGTrailingIconButton(systemName: "slider.horizontal.3", accessibilityLabel: "编辑节点") {
                editingNode = node
            }
        }
        .frame(minHeight: 30)
        .contextMenu {
            Button {
                Task { await vpn.probeSingleNode(node) }
            } label: {
                Label("测试延迟", systemImage: "speedometer")
            }
            Button {
                UIPasteboard.general.string = node.shareURI
                vpn.showToast("已复制「\(node.name)」链接")
            } label: {
                Label("复制节点链接", systemImage: "doc.on.doc")
            }
            Button {
                editingNode = node
            } label: {
                Label("编辑节点", systemImage: "slider.horizontal.3")
            }
        }
    }

    private struct MeshPeerItem: Identifiable {
        let id: String
        let name: String
        let meta: String
        let ip: String
    }

    private func parseMeshPeer(_ entry: String) -> MeshPeerItem {
        let parts = entry.split(separator: "|", maxSplits: 1).map(String.init)
        let rawLabel = parts.first ?? entry
        let peerIP = parts.count > 1 ? parts[1] : ""
        let (peerName, peerMeta): (String, String) = {
            if let openRange = rawLabel.range(of: " ("), rawLabel.hasSuffix(")") {
                let name = String(rawLabel[..<openRange.lowerBound])
                let meta = String(rawLabel[openRange.upperBound..<rawLabel.index(before: rawLabel.endIndex)])
                return (name, meta)
            }
            return (rawLabel, "")
        }()
        return MeshPeerItem(id: entry, name: peerName, meta: peerMeta, ip: peerIP)
    }
}

// MARK: - Import tsubasa:// Sheet

private struct ImportNodeSheet: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.dismiss) private var dismiss

    @State private var inputText = ""
    @State private var customName = ""
    @State private var errorMsg: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextEditor(text: $inputText)
                        .font(.footnote.monospaced())
                        .frame(minHeight: 110)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } header: {
                    HStack {
                        Text("节点链接")
                        Spacer()
                        Button("从剪贴板粘贴") {
                            if let clip = UIPasteboard.general.string {
                                inputText = clip.trimmingCharacters(in: .whitespacesAndNewlines)
                                errorMsg = nil
                            }
                        }
                        .font(.caption.weight(.semibold))
                    }
                } footer: {
                    Text("支持 tsubasa://密钥@主机:端口?look=quic&sni=域名 或 obfs=quic&hop=15000-15999#名称")
                }

                Section("备注名称（可选）") {
                    TextField("留空自动读取链接中的名称", text: $customName)
                }

                if let errorMsg {
                    Section {
                        Text(errorMsg)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("导入节点")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        do {
                            _ = try vpn.importNode(input: inputText, customName: customName)
                            dismiss()
                        } catch {
                            errorMsg = error.localizedDescription
                        }
                    }
                    .fontWeight(.semibold)
                    .disabled(inputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}

// MARK: - Add / Edit Node Sheet

private struct NodeEditorSheet: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.dismiss) private var dismiss

    let initialNode: NodeConfig?

    @State private var draft: NodeConfig
    @State private var showPassword = false
    @State private var showAdvanced = false
    @State private var errorMsg: String?

    init(initialNode: NodeConfig?) {
        self.initialNode = initialNode
        _draft = State(initialValue: initialNode ?? NodeConfig.emptyTemplate())
    }

    private var disguiseSelection: Binding<String> {
        Binding(
            get: {
                let lk = draft.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if lk == "quic" { return "look:quic" }
                if lk == "tls" { return "look:tls" }
                return draft.obfsPrefix.isEmpty ? "quic" : draft.obfsPrefix.lowercased()
            },
            set: { val in
                if val == "look:quic" {
                    draft.look = "quic"
                    draft.obfsEnabled = false
                    if draft.lookName.isEmpty && !draft.tcpSNI.isEmpty {
                        draft.lookName = draft.tcpSNI
                    }
                } else if val == "look:tls" {
                    draft.look = "tls"
                    draft.obfsEnabled = false
                    if draft.lookName.isEmpty && !draft.tcpSNI.isEmpty {
                        draft.lookName = draft.tcpSNI
                    }
                } else {
                    draft.look = ""
                    draft.obfsEnabled = true
                    draft.obfsPrefix = val
                }
            }
        )
    }

    private var isMimicSelected: Bool {
        let lk = draft.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lk == "quic" || lk == "tls"
    }

    private var coverDomainBinding: Binding<String> {
        Binding(
            get: { draft.lookName.isEmpty ? draft.tcpSNI : draft.lookName },
            set: { newVal in
                draft.lookName = newVal
                draft.tcpSNI = newVal
            }
        )
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("基本配置") {
                    TextField("节点名称（如 香港节点）", text: $draft.name)
                    TextField("服务器地址（主机或 IP:端口）", text: $draft.server)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    HStack {
                        Group {
                            if showPassword {
                                TextField("连接密钥", text: $draft.password)
                            } else {
                                SecureField("连接密钥", text: $draft.password)
                            }
                        }
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                        HIGTrailingIconButton(
                            systemName: showPassword ? "eye.slash" : "eye",
                            accessibilityLabel: showPassword ? "隐藏密钥" : "显示密钥"
                        ) {
                            showPassword.toggle()
                        }
                    }
                }

                Section {
                    DisclosureGroup("高级网络选项", isExpanded: $showAdvanced) {
                        Picker("伪装协议", selection: disguiseSelection) {
                            Text("QUIC 浏览器拟态 (Chrome)").tag("look:quic")
                            Text("TLS 浏览器拟态 (Chrome)").tag("look:tls")
                            Text("QUIC 伪装（兼容）").tag("quic")
                            Text("DTLS 1.2").tag("dtls")
                            Text("随机流").tag("none")
                            Text("TLS").tag("tls")
                        }

                        if isMimicSelected {
                            HStack {
                                Text("伪装域名 (SNI)")
                                Spacer()
                                TextField("必填，如 www.cloudflare.com", text: coverDomainBinding)
                                    .multilineTextAlignment(.trailing)
                                    .keyboardType(.URL)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                            }
                        }

                        Toggle("抗量子加密 (ML-KEM-768)", isOn: $draft.pqEnabled)

                        Picker("传输策略", selection: $draft.transport) {
                            Text("自动（UDP 优先）").tag("auto")
                            Text("仅 UDP").tag("udp")
                            Text("仅 TCP (TLS)").tag("tcp")
                        }

                        Stepper("多路径并发：\(draft.paths) 路", value: $draft.paths, in: 1...8)

                        HStack {
                            Text("端口跳跃")
                            Spacer()
                            TextField("15000-15999", text: $draft.portHop)
                                .multilineTextAlignment(.trailing)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }

                        if !isMimicSelected {
                            HStack {
                                Text("TLS 域名 (SNI)")
                                Spacer()
                                TextField("可选，TCP 回落校验", text: $draft.tcpSNI)
                                    .multilineTextAlignment(.trailing)
                                    .keyboardType(.URL)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                            }
                        }

                        HStack {
                            Text("内网地址")
                            Spacer()
                            TextField("留空自动分配", text: $draft.tunAddr)
                                .multilineTextAlignment(.trailing)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }
                    }
                }

                if let errorMsg {
                    Section {
                        Text(errorMsg)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle(initialNode == nil ? "添加节点" : "编辑节点")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        do {
                            try vpn.saveNode(draft)
                            dismiss()
                        } catch {
                            errorMsg = error.localizedDescription
                        }
                    }
                    .fontWeight(.semibold)
                }
            }
        }
    }
}
