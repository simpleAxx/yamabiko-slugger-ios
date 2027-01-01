import SwiftUI
import TsubasaCore
import UIKit
import YamabikoShared

struct NodesView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme

    @AppStorage("nodes.meshExpanded") private var meshExpanded = true
    @AppStorage("nodes.subExpanded") private var subExpanded = true
    @AppStorage("nodes.manualExpanded") private var manualExpanded = true

    @State private var showImportSheet = false
    @State private var showSubSheet = false
    @State private var showNewNodeSheet = false
    @State private var showNewProxySheet = false
    @State private var editingNode: NodeConfig?
    @State private var exitPickerNode: NodeConfig?
    @State private var searchText = ""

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
            $0.name.lowercased().contains(trimmedSearch)
                || $0.server.lowercased().contains(trimmedSearch)
                || $0.obfsShortName.lowercased().contains(trimmedSearch)
        }
    }

    var body: some View {
        NavigationStack {
            nodeListView
                .navigationTitle("节点")
                .navigationBarTitleDisplayMode(.large)
                .searchable(text: $searchText, prompt: "搜索节点名、代理或组网设备")
                .toolbar {
                    ToolbarItemGroup(placement: .topBarTrailing) {
                        Button {
                            Task { await vpn.probeAllNodes() }
                        } label: {
                            if vpn.probingNodes {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Image(systemName: "speedometer")
                            }
                        }
                        .disabled(vpn.probingNodes || vpn.config.nodes.isEmpty)
                        .accessibilityLabel("全部测延迟")

                        Menu {
                            Button {
                                showSubSheet = true
                            } label: {
                                Label("订阅管理", systemImage: "arrow.triangle.2.circlepath")
                            }
                            Button {
                                showNewProxySheet = true
                            } label: {
                                Label("添加自定义代理 (SOCKS5 / HTTP)", systemImage: "network.badge.shield.half.filled")
                            }
                            Divider()
                            Button {
                                if let clip = UIPasteboard.general.string, !clip.isEmpty {
                                    Task { await vpn.importFromClipboard(clip, context: .nodes) }
                                } else {
                                    vpn.showToast("剪贴板为空", kind: .warning)
                                }
                            } label: {
                                Label("从剪贴板批量导入", systemImage: "doc.on.clipboard")
                            }
                            Button {
                                showImportSheet = true
                            } label: {
                                Label("导入节点链接", systemImage: "link.badge.plus")
                            }
                            Button {
                                showNewNodeSheet = true
                            } label: {
                                Label("手动添加 Tsubasa 节点", systemImage: "plus")
                            }
                        } label: {
                            Image(systemName: "plus")
                                .font(.body.weight(.semibold))
                        }
                        .accessibilityLabel("添加节点与订阅")
                    }
                }
                .sheet(isPresented: $showSubSheet) {
                    SubscriptionManageSheet()
                }
                .sheet(isPresented: $showImportSheet) {
                    ImportNodeSheet()
                }
                .sheet(isPresented: $showNewNodeSheet) {
                    NodeEditorSheet(initialNode: nil)
                }
                .sheet(isPresented: $showNewProxySheet) {
                    ProxyEditorSheet(initialNode: nil)
                }
                .sheet(item: $editingNode) { node in
                    if node.nodeType == .socks5 || node.nodeType == .http {
                        ProxyEditorSheet(initialNode: node)
                    } else {
                        NodeEditorSheet(initialNode: node)
                    }
                }
                .sheet(item: $exitPickerNode) { node in
                    NodeExitPickerSheet(node: node, meshPeers: allMeshPeers)
                }
        }
    }

    private var nodeListView: some View {
        let subActiveName = subNodes.first(where: { $0.id == vpn.activeNode?.id })?.name
        let manualActiveName = manualNodes.first(where: { $0.id == vpn.activeNode?.id })?.name
        let meshIsExpanded = meshExpanded || isSearching
        let subIsExpanded = subExpanded || isSearching
        let manualIsExpanded = manualExpanded || isSearching
        let hasSubURL = !vpn.config.subscriptionURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty

        return List {
            // Tsubasa Mesh (Shadowrocket-style collapsible group; no reconnect button)
            Section {
                CompactGroupHeader(
                    title: "Mesh 组网",
                    subtitle: meshStatusSubtitle,
                    countText: vpn.config.meshEnabled && !filteredMeshPeers.isEmpty ? "\(filteredMeshPeers.count)" : (vpn.config.meshEnabled ? "开" : "关"),
                    isExpanded: meshIsExpanded
                ) {
                    withAnimation(.easeInOut(duration: 0.18)) {
                        meshExpanded.toggle()
                    }
                } trailing: {
                    Toggle("", isOn: Binding(
                        get: { vpn.config.meshEnabled },
                        set: { val in Task { await vpn.setMeshEnabled(val) } }
                    ))
                    .labelsHidden()
                    .disabled(vpn.isBusy)
                }
                .listRowInsets(EdgeInsets(top: 3, leading: 14, bottom: 3, trailing: 14))

                if vpn.config.meshEnabled && meshIsExpanded {
                    if filteredMeshPeers.isEmpty {
                        Text(vpn.isConnectedOrConnecting ? "同步组网设备中…" : "连接 VPN 后自动入网并显示设备")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .listRowInsets(EdgeInsets(top: 3, leading: 34, bottom: 3, trailing: 14))
                    } else {
                        ForEach(filteredMeshPeers) { peer in
                            meshPeerRow(peer)
                                .listRowInsets(EdgeInsets(top: 3, leading: 26, bottom: 3, trailing: 14))
                        }
                    }
                }
            }
            .listRowBackground(Color.ybCard)

            // Subscription Nodes (Shadowrocket-style collapsible group)
            if !subNodes.isEmpty || hasSubURL {
                Section {
                    CompactGroupHeader(
                        title: "订阅节点",
                        subtitle: subActiveName.map { "当前：\($0)" },
                        countText: "\(subNodes.count)",
                        isExpanded: subIsExpanded
                    ) {
                        withAnimation(.easeInOut(duration: 0.18)) {
                            subExpanded.toggle()
                        }
                    } trailing: {
                        if hasSubURL {
                            Button {
                                Task { await vpn.refreshSubscription(silent: false) }
                            } label: {
                                if vpn.refreshingSub {
                                    ProgressView()
                                        .controlSize(.mini)
                                        .frame(width: YBLayout.compactRowHeight, height: YBLayout.compactRowHeight)
                                } else {
                                    Image(systemName: "arrow.clockwise")
                                        .font(.system(size: 13, weight: .semibold))
                                        .foregroundStyle(.secondary)
                                        .frame(width: YBLayout.compactRowHeight, height: YBLayout.compactRowHeight)
                                }
                            }
                            .buttonStyle(.borderless)
                            .disabled(vpn.refreshingSub)
                            .accessibilityLabel("更新订阅")
                        }
                    }
                    .listRowInsets(EdgeInsets(top: 3, leading: 14, bottom: 3, trailing: 14))

                    if subIsExpanded {
                        ForEach(subNodes) { node in
                            nodeRow(node)
                                .listRowInsets(EdgeInsets(top: 3, leading: 20, bottom: 3, trailing: 14))
                        }
                        .onDelete { offsets in
                            for idx in offsets {
                                vpn.deleteNode(subNodes[idx])
                            }
                        }
                    }
                }
                .listRowBackground(Color.ybCard)
            }

            // Manual & Custom Proxy Nodes (Shadowrocket-style collapsible group)
            if !manualNodes.isEmpty {
                Section {
                    CompactGroupHeader(
                        title: "手动与自定义代理",
                        subtitle: manualActiveName.map { "当前：\($0)" },
                        countText: "\(manualNodes.count)",
                        isExpanded: manualIsExpanded
                    ) {
                        withAnimation(.easeInOut(duration: 0.18)) {
                            manualExpanded.toggle()
                        }
                    }
                    .listRowInsets(EdgeInsets(top: 3, leading: 14, bottom: 3, trailing: 14))

                    if manualIsExpanded {
                        ForEach(manualNodes) { node in
                            nodeRow(node)
                                .listRowInsets(EdgeInsets(top: 3, leading: 20, bottom: 3, trailing: 14))
                        }
                        .onDelete { offsets in
                            for idx in offsets {
                                vpn.deleteNode(manualNodes[idx])
                            }
                        }
                    }
                }
                .listRowBackground(Color.ybCard)
            }

            if subNodes.isEmpty && manualNodes.isEmpty && filteredMeshPeers.isEmpty {
                Section {
                    ContentUnavailableView {
                        Label(isSearching ? "无匹配结果" : "还没有节点", systemImage: isSearching ? "magnifyingglass" : "point.3.connected.trianglepath.dotted")
                    } description: {
                        Text(isSearching ? "换个关键词试试。" : "点击右上角 + 添加订阅、自定义代理或导入节点链接。")
                    }
                }
                .listRowBackground(Color.ybCard)
            }
        }
        .yamabikoCompactList()
    }

    private var meshStatusSubtitle: String {
        if !vpn.config.meshEnabled {
            return "已关闭"
        }
        if let status = vpn.telemetry?.meshStatus, !status.isEmpty {
            return status
        }
        return vpn.isConnectedOrConnecting ? "正在同步状态…" : "连接 VPN 后自动入网"
    }

    private func meshPeerRow(_ peer: MeshPeerItem) -> some View {
        let isDirect = peer.meta.contains("直连")
        let badgeColor: Color = peer.meta.contains("离线") ? .secondary : (isDirect ? .ybSuccess : .ybWarning)

        return Button {
            if !peer.ip.isEmpty {
                UIPasteboard.general.string = peer.ip
                vpn.showToast("已复制 \(peer.name) 内网 IP: \(peer.ip)", kind: .success)
            }
        } label: {
            HStack(spacing: 10) {
                HIGIconBadge(systemName: meshPeerIcon(for: peer.name), color: badgeColor)

                VStack(alignment: .leading, spacing: 1) {
                    Text(peer.name)
                        .font(.subheadline)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    if !peer.ip.isEmpty {
                        Text(peer.ip)
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }

                Spacer(minLength: 6)

                if !peer.meta.isEmpty {
                    HIGPill(text: peer.meta, color: badgeColor)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .contextMenu {
            if !peer.ip.isEmpty {
                Button {
                    UIPasteboard.general.string = peer.ip
                    vpn.showToast("已复制 \(peer.name) 内网 IP", kind: .success)
                } label: {
                    Label("复制内网 IP", systemImage: "doc.on.doc")
                }
            }
            Button {
                UIPasteboard.general.string = "\(peer.name).internal"
                vpn.showToast("已复制 \(peer.name).internal", kind: .success)
            } label: {
                Label("复制内网域名", systemImage: "network")
            }
        }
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
        let nodeHost = ServerEndpoint.parse(node.server)?.host ?? node.server
        let exitIP = vpn.exitDisplayIP(for: node)
        let addressLine = (exitIP != nil && !exitIP!.isEmpty) ? "\(nodeHost) → \(exitIP!)" : nodeHost

        return HStack(spacing: 10) {
            Button {
                Task { await vpn.switchNode(node) }
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                        .font(.system(size: 18, weight: .medium))
                        .foregroundStyle(isSelected ? accent : .secondary.opacity(0.45))
                        .frame(width: 22, height: 22)

                    VStack(alignment: .leading, spacing: 2) {
                        Text(node.name)
                            .font(.subheadline.weight(isSelected ? .semibold : .regular))
                            .foregroundStyle(.primary)
                            .lineLimit(2)
                            .fixedSize(horizontal: false, vertical: true)

                        Text(addressLine)
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }

                    Spacer(minLength: 4)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            // Explicit exit entry (Direction A prototype): small badge
            // capsule matching the panel .badge spec (11pt semibold,
            // 2x7 padding, violet semantic tint), always showing the
            // current exit state; chevron marks it tappable. Visual
            // height stays badge-sized, hit area via outer frame.
            if node.nodeType == .tsubasa {
                let exitLabel = vpn.exitDisplayLabel(for: node)
                Button {
                    exitPickerNode = node
                } label: {
                    HStack(spacing: 3) {
                        Text(exitLabel ?? "出口:直连")
                            .font(.system(size: 11, weight: .semibold))
                            .lineLimit(1)
                            .truncationMode(.tail)
                        Image(systemName: "chevron.down")
                            .font(.system(size: 8, weight: .bold))
                    }
                    .foregroundStyle(exitLabel == nil ? Color.secondary : Color.ybViolet)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .frame(maxWidth: 118)
                    .background(
                        Capsule().fill(exitLabel == nil ? Color.secondary.opacity(0.08) : Color.ybViolet.opacity(0.15))
                    )
                    .overlay(
                        Capsule().strokeBorder(
                            exitLabel == nil ? Color.ybBorder : Color.ybViolet.opacity(0.34),
                            lineWidth: 0.5
                        )
                    )
                    .frame(minHeight: YBLayout.compactRowHeight)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(exitLabel.map { "设置出口，当前\($0)" } ?? "设置出口，当前直连")
            }

            // Fixed-width latency column, always reserved (placeholder
            // when untested) so the exit capsule's right edge stays
            // aligned across rows whether or not latency is shown,
            // and regardless of digit count (e.g. 58ms vs 1024ms).
            Button {
                Task { await vpn.probeSingleNode(node) }
            } label: {
                Text(probe.map { $0.ok ? "\($0.rttMs)ms" : $0.message } ?? "—")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(probe.map { $0.ok ? ($0.rttMs < 150 ? Color.ybSuccess : Color.ybWarning) : Color.ybDanger } ?? Color.secondary.opacity(0.5))
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
                    .frame(width: 56, alignment: .trailing)
                    .frame(minHeight: YBLayout.compactRowHeight)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
            .accessibilityLabel(probe == nil ? "测试延迟" : "重新测试延迟")
        }
        .frame(minHeight: YBLayout.compactRowHeight)
        .contextMenu {
            Button {
                Task { await vpn.probeSingleNode(node) }
            } label: {
                Label("测试延迟", systemImage: "speedometer")
            }
            if node.nodeType == .tsubasa {
                Button {
                    exitPickerNode = node
                } label: {
                    Label("设置出口 (Mesh / 代理)", systemImage: "arrow.triangle.branch")
                }
            }
            Button {
                UIPasteboard.general.string = node.shareURI
                vpn.showToast("已复制「\(node.name)」链接", kind: .success)
            } label: {
                Label("复制节点链接", systemImage: "doc.on.doc")
            }
            Button {
                editingNode = node
            } label: {
                Label("编辑节点", systemImage: "slider.horizontal.3")
            }
            Divider()
            Button(role: .destructive) {
                vpn.deleteNode(node)
            } label: {
                Label("删除节点", systemImage: "trash")
            }
        }
    }

    struct MeshPeerItem: Identifiable {
        let id: String // Stable peerName so RTT changes never recreate rows or reset scroll position!
        let name: String
        let meta: String
        let ip: String
        let canExit: Bool
    }

    private func parseMeshPeer(_ entry: String) -> MeshPeerItem {
        let parts = entry.split(separator: "|").map(String.init)
        let rawLabel = parts.first ?? entry
        let peerIP = parts.count > 1 ? parts[1] : ""
        let canExit = parts.count > 2 && parts[2].lowercased() == "exit"
        let (peerName, peerMeta): (String, String) = {
            if let openRange = rawLabel.range(of: " ("), rawLabel.hasSuffix(")") {
                let name = String(rawLabel[..<openRange.lowerBound])
                let meta = String(rawLabel[openRange.upperBound..<rawLabel.index(before: rawLabel.endIndex)])
                return (name, meta)
            }
            return (rawLabel, "")
        }()
        return MeshPeerItem(id: peerName, name: peerName, meta: peerMeta, ip: peerIP, canExit: canExit)
    }
}

// MARK: - Subscription Management Sheet (Moved into + menu for privacy & cleanliness)

private struct SubscriptionManageSheet: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    private var accent: Color {
        vpn.currentLine.accentColor(for: colorScheme)
    }

    var body: some View {
        @Bindable var vpn = vpn
        NavigationStack {
            Form {
                Section {
                    HIGTextFieldRow(icon: "link", iconColor: .ybInfo) {
                        TextField("https://.../nodes.txt", text: $vpn.config.subscriptionURL)
                            .font(.subheadline)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .submitLabel(.done)
                            .onSubmit { vpn.saveConfigPublic() }
                    }

                    HIGActionRow(
                        title: vpn.refreshingSub ? "拉取中…" : "立即更新订阅",
                        icon: "arrow.clockwise",
                        iconColor: accent,
                        isLoading: vpn.refreshingSub
                    ) {
                        vpn.saveConfigPublic()
                        Task {
                            await vpn.refreshSubscription(silent: false)
                            if vpn.problem == nil {
                                dismiss()
                            }
                        }
                    }
                    .disabled(vpn.refreshingSub || vpn.config.subscriptionURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                } footer: {
                    if !vpn.config.lastSubscriptionUpdate.isEmpty {
                        Text("上次更新：\(vpn.config.lastSubscriptionUpdate) · 检查周期：每 \(vpn.config.checkIntervalHours) 小时")
                    } else {
                        Text("填入专属订阅地址后自动同步；重新拉取保留手动节点与自定义代理。")
                    }
                }
                .listRowBackground(Color.ybCard)
            }
            .yamabikoCompactList()
            .navigationTitle("订阅管理")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") {
                        vpn.saveConfigPublic()
                        dismiss()
                    }
                    .fontWeight(.semibold)
                }
            }
        }
    }
}

// MARK: - Node Exit Picker Sheet (Mesh / Custom Proxy Chaining)

private struct NodeExitPickerSheet: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.dismiss) private var dismiss

    let node: NodeConfig
    let meshPeers: [NodesView.MeshPeerItem]

    private var customProxyNodes: [NodeConfig] {
        vpn.config.nodes.filter { $0.nodeType == .socks5 || $0.nodeType == .http }
    }

    var body: some View {
        NavigationStack {
            List {
                Section("当前节点") {
                    Text(node.name)
                        .font(.subheadline.weight(.semibold))
                }
                .listRowBackground(Color.ybCard)

                Section("出口模式") {
                    exitRow(title: "直连出口（默认）", subtitle: "直接由当前节点出网", spec: "", icon: "arrow.up.right.circle", color: .ybSuccess)
                }
                .listRowBackground(Color.ybCard)

                Section {
                    let exitPeers = meshPeers.filter(\.canExit)
                    if exitPeers.isEmpty {
                        Text("连接 VPN 并启用 Mesh 组网后可选择具备 exit 权限的组网节点")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(exitPeers) { peer in
                            exitRow(
                                title: peer.name,
                                subtitle: peer.ip.isEmpty ? "\(peer.name).internal" : peer.ip,
                                spec: "mesh:\(peer.name)",
                                icon: "network",
                                color: .ybTeal
                            )
                        }
                    }
                } header: {
                    Text("Mesh 组网出口")
                }
                .listRowBackground(Color.ybCard)

                Section {
                    if customProxyNodes.isEmpty {
                        Text("可在「节点」右上角 + 添加 SOCKS5 / HTTP 自定义代理")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(customProxyNodes) { pNode in
                            exitRow(
                                title: pNode.name,
                                subtitle: "\(pNode.obfsShortName) · \(pNode.server)",
                                spec: "proxy:\(pNode.id)",
                                icon: "arrow.triangle.branch",
                                color: .ybViolet
                            )
                        }
                    }
                } header: {
                    Text("自定义代理出口（链式）")
                }
                .listRowBackground(Color.ybCard)
            }
            .yamabikoCompactList()
            .navigationTitle("设置出口")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
            }
        }
    }

    private func exitRow(title: String, subtitle: String, spec: String, icon: String, color: Color) -> some View {
        let selected = node.exitSpec == spec
        return Button {
            Task {
                await vpn.setNodeExit(node, exitSpec: spec)
                dismiss()
            }
        } label: {
            HIGRow(icon: icon, iconColor: color, title: title, subtitle: subtitle) {
                if selected {
                    Image(systemName: "checkmark")
                        .font(.subheadline.weight(.bold))
                        .foregroundStyle(.tint)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Custom Proxy (SOCKS5 / HTTP) Editor Sheet

private struct ProxyEditorSheet: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.dismiss) private var dismiss

    let initialNode: NodeConfig?

    @State private var name: String
    @State private var nodeType: NodeType
    @State private var server: String
    @State private var username: String
    @State private var password: String
    @State private var showPassword = false
    @State private var errorMsg: String?

    init(initialNode: NodeConfig?) {
        self.initialNode = initialNode
        _name = State(initialValue: initialNode?.name ?? "")
        let initialType = (initialNode?.nodeType == .http) ? NodeType.http : NodeType.socks5
        _nodeType = State(initialValue: initialType)
        _server = State(initialValue: initialNode?.server ?? "")
        _username = State(initialValue: initialNode?.proxyUsername ?? "")
        _password = State(initialValue: initialNode?.password ?? "")
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("代理信息") {
                    Picker("协议", selection: $nodeType) {
                        Text("SOCKS5").tag(NodeType.socks5)
                        Text("HTTP CONNECT").tag(NodeType.http)
                    }
                    TextField("名称（如 落地 SOCKS5）", text: $name)
                    TextField("地址（主机或 IP:端口）", text: $server)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                .listRowBackground(Color.ybCard)

                Section("认证（可选）") {
                    TextField("用户名", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    HStack {
                        Group {
                            if showPassword {
                                TextField("密码", text: $password)
                            } else {
                                SecureField("密码", text: $password)
                            }
                        }
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                        HIGTrailingIconButton(
                            systemName: showPassword ? "eye.slash" : "eye",
                            accessibilityLabel: showPassword ? "隐藏密码" : "显示密码"
                        ) {
                            showPassword.toggle()
                        }
                    }
                }
                .listRowBackground(Color.ybCard)

                if let errorMsg {
                    Section {
                        Text(errorMsg)
                            .font(.footnote)
                            .foregroundStyle(.ybDanger)
                    }
                    .listRowBackground(Color.ybCard)
                }
            }
            .yamabikoCompactList()
            .navigationTitle(initialNode == nil ? "添加自定义代理" : "编辑自定义代理")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        var draft = initialNode ?? NodeConfig.emptyTemplate(source: .manual)
                        draft.nodeType = nodeType
                        draft.name = name
                        draft.server = server
                        draft.proxyUsername = username
                        draft.password = password
                        draft.pqEnabled = false
                        draft.obfsEnabled = false
                        draft.look = ""
                        draft.hello = ""
                        draft.exitSpec = ""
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

// MARK: - Import Link Sheet (tsubasa://, socks5://, http://)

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
                    Text("支持 tsubasa://、socks5://、http:// 链接导入为节点；vmess/vless/ss/trojan 等链接可识别但当前引擎暂不支持。订阅/规则/模块 URL 与 Clash/sing-box/Surge 配置请用「从剪贴板批量导入」，自动识别。")
                }
                .listRowBackground(Color.ybCard)

                Section("备注名称（可选）") {
                    TextField("留空自动读取链接中的名称", text: $customName)
                }
                .listRowBackground(Color.ybCard)

                if let errorMsg {
                    Section {
                        Text(errorMsg)
                            .font(.footnote)
                            .foregroundStyle(.ybDanger)
                    }
                    .listRowBackground(Color.ybCard)
                }
            }
            .yamabikoCompactList()
            .navigationTitle("导入节点")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        if customName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            // URL / config content / multiple links /
                            // vmess-vless-ss-trojan recognition all route
                            // through the unified clipboard importer.
                            let text = inputText
                            Task { await vpn.importFromClipboard(text, context: .nodes) }
                            dismiss()
                        } else {
                            do {
                                _ = try vpn.importNode(input: inputText, customName: customName)
                                dismiss()
                            } catch {
                                errorMsg = error.localizedDescription
                            }
                        }
                    }
                    .fontWeight(.semibold)
                    .disabled(inputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}

// MARK: - Add / Edit Tsubasa Node Sheet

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
                if val == "look:quic" || val == "look:tls" {
                    draft.look = val == "look:quic" ? "quic" : "tls"
                    draft.obfsEnabled = false
                    // Explicitly picking browser mimicry opts into the
                    // upstream-recommended browser hello (hello=browser),
                    // matching the new-node template default.
                    draft.hello = "browser"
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
                .listRowBackground(Color.ybCard)

                Section {
                    DisclosureGroup("高级网络选项", isExpanded: $showAdvanced) {
                        Picker("伪装协议", selection: disguiseSelection) {
                            Text("QUIC 浏览器拟态 (Chrome)（推荐）").tag("look:quic")
                            Text("TLS 浏览器拟态 (Chrome)").tag("look:tls")
                            Text("QUIC 伪装（兼容）").tag("quic")
                            Text("DTLS 1.2").tag("dtls")
                            Text("随机流").tag("none")
                            Text("TLS").tag("tls")
                        }

                        // SNI row stays in this fixed slot for every disguise
                        // choice; only the placeholder changes. Previously the
                        // mimic row sat here while the legacy row sat below
                        // 端口跳跃， so switching protocols made the row jump.
                        // One shared binding keeps the typed value across switches.
                        HStack {
                            Text("SNI 域名")
                            Spacer()
                            TextField(
                                isMimicSelected ? "可选，留空自动轮换" : "可选，TCP 回落校验",
                                text: coverDomainBinding
                            )
                            .multilineTextAlignment(.trailing)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        }

                        Toggle("抗量子加密 (ML-KEM-768)", isOn: $draft.pqEnabled)

                        Picker("传输策略", selection: $draft.transport) {
                            Text("自动（UDP 优先）").tag("auto")
                            Text("仅 UDP").tag("udp")
                            Text("仅 TCP (TLS)").tag("tcp")
                        }

                        Stepper("多路径并发：\(draft.paths) 路", value: $draft.paths, in: 1...8)

                        HStack {
                            Text("多端口 ports")
                            Spacer()
                            TextField("如 443,16100，留空不用", text: $draft.serverPorts)
                                .multilineTextAlignment(.trailing)
                                .keyboardType(.numbersAndPunctuation)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }
                        if !draft.serverPorts.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            Text("已设置 ports：客户端只按 ports 连接，服务器地址里的主端口失效（仅协议格式必填、旧客户端回落用）。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }

                        HStack {
                            Text("端口跳跃")
                            Spacer()
                            TextField("留空锚定基础端口", text: $draft.portHop)
                                .multilineTextAlignment(.trailing)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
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
                .listRowBackground(Color.ybCard)

                if let errorMsg {
                    Section {
                        Text(errorMsg)
                            .font(.footnote)
                            .foregroundStyle(.ybDanger)
                    }
                    .listRowBackground(Color.ybCard)
                }
            }
            .yamabikoCompactList()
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
