import SwiftUI
import UIKit
import YamabikoShared

struct NodesView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme

    @State private var showImportSheet = false
    @State private var editingNode: NodeConfig?
    @State private var showNewNodeSheet = false
    @State private var searchText = ""

    private var subNodes: [NodeConfig] {
        filtered(vpn.config.nodes.filter { $0.source == .subscription })
    }

    private var manualNodes: [NodeConfig] {
        filtered(vpn.config.nodes.filter { $0.source == .manual })
    }

    private func filtered(_ list: [NodeConfig]) -> [NodeConfig] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return list }
        return list.filter {
            $0.name.lowercased().contains(q) || $0.server.lowercased().contains(q)
        }
    }

    private var accent: Color {
        vpn.currentLine.accentColor(for: colorScheme)
    }

    var body: some View {
        NavigationStack {
            nodeListView
            .navigationTitle("节点")
            .navigationBarTitleDisplayMode(.large)
            .searchable(text: $searchText, prompt: "搜索节点名或地址")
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
        return List {
            Section {
                TextField("https://.../nodes.txt", text: $vpn.config.subscriptionURL)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
                    .onSubmit { vpn.saveConfigPublic() }

                HStack {
                    Button {
                        vpn.saveConfigPublic()
                        Task { await vpn.refreshSubscription(silent: false) }
                    } label: {
                        HStack(spacing: 6) {
                            if vpn.refreshingSub { ProgressView() } else { Image(systemName: "arrow.clockwise") }
                            Text(vpn.refreshingSub ? "拉取中…" : "更新订阅")
                        }
                    }
                    .disabled(vpn.refreshingSub || vpn.config.subscriptionURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                    Spacer()

                    Button {
                        Task { await vpn.probeAllNodes() }
                    } label: {
                        HStack(spacing: 6) {
                            if vpn.probingNodes { ProgressView() } else { Image(systemName: "speedometer") }
                            Text(vpn.probingNodes ? "测速中…" : "全部测延迟")
                        }
                    }
                    .disabled(vpn.probingNodes || vpn.config.nodes.isEmpty)
                }
                .buttonStyle(.borderless)
            } header: {
                Text("订阅（支持设备绑定与密码自动轮换）")
            } footer: {
                if !vpn.config.lastSubscriptionUpdate.isEmpty {
                    Text("上次更新：\(vpn.config.lastSubscriptionUpdate) · 检查周期：每 \(vpn.config.checkIntervalHours) 小时")
                } else {
                    Text("填入专属订阅地址后自动上报本机 X-Device-Id 与版本信息；重新拉取保留手动节点。")
                }
            }

            Section {
                Toggle(isOn: Binding(
                    get: { vpn.config.meshEnabled },
                    set: { val in
                        Task { await vpn.setMeshEnabled(val) }
                    }
                )) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text("Tsubasa Mesh 组网")
                                .font(.body.weight(.semibold))
                            Text("v313.05")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.cyan)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(Color.cyan.opacity(0.14)))
                        }
                        if !vpn.config.meshEnabled {
                            Text("已关闭（0 MB 内存）")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        } else if let status = vpn.telemetry?.meshStatus, !status.isEmpty {
                            Text(status)
                                .font(.caption2)
                                .foregroundStyle(status.hasPrefix("已入网") ? .green : (status.contains("403") || status.contains("失败") ? .orange : .secondary))
                        } else {
                            Text(vpn.isConnectedOrConnecting ? "正在同步 Mesh 状态…" : "连接 VPN 后按面板权限自动入网")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .disabled(vpn.isBusy)

                if vpn.config.meshEnabled, let peers = vpn.telemetry?.meshPeers, !peers.isEmpty {
                    ForEach(peers, id: \.self) { entry in
                        let parts = entry.split(separator: "|", maxSplits: 1).map(String.init)
                        let peerName = parts.first ?? entry
                        let peerIP = parts.count > 1 ? parts[1] : ""
                        Button {
                            if !peerIP.isEmpty {
                                UIPasteboard.general.string = peerIP
                                vpn.showToast("已复制 \(peerName) 内网 IP: \(peerIP)")
                            }
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(peerName)
                                        .font(.subheadline.weight(.medium))
                                        .foregroundStyle(.primary)
                                    Text("\(peerName).internal")
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if !peerIP.isEmpty {
                                    Text(peerIP)
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.cyan)
                                    Image(systemName: "doc.on.doc")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }
            } header: {
                Text("Tsubasa Mesh 组网")
            } footer: {
                Text("由 serve-hub 按用户权限控制（默认仅管理员开启）。点击节点可一键复制 Mesh 内网 IP 用于 RustDesk 直连。")
            }

            if !vpn.config.tailscaleNodes.isEmpty {
                Section {
                    Picker("运行模式", selection: Binding(
                        get: { vpn.config.tailscaleMode },
                        set: { newMode in
                            Task { await vpn.setTailscaleMode(newMode) }
                        }
                    )) {
                        ForEach(TailscaleMode.allCases, id: \.self) { m in
                            Text(m.title).tag(m)
                        }
                    }
                    .pickerStyle(.segmented)
                    .disabled(vpn.isBusy)

                    ForEach($vpn.config.tailscaleNodes) { $ts in
                        HStack(spacing: 10) {
                            Toggle("", isOn: Binding(
                                get: { ts.enabled },
                                set: { val in
                                    ts.enabled = val
                                    if val { vpn.config.activeTailscaleID = ts.id }
                                    vpn.saveConfigPublic()
                                }
                            ))
                            .labelsHidden()
                            .fixedSize()
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(ts.name)
                                        .font(.body.weight(.semibold))
                                    Text(ts.source.title)
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(.purple)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Capsule().fill(Color.purple.opacity(0.14)))
                                }
                                Text(ts.tailnetDomain.isEmpty ? ts.routes.joined(separator: ", ") : "\(ts.tailnetDomain) · \(ts.routes.joined(separator: ", "))")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                if vpn.config.tailscaleMode == .off {
                                    Text("已关闭（0 MB 内存）")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                } else if let live = vpn.telemetry?.tailscaleStatus, !live.isEmpty, vpn.config.activeTailscaleNode?.id == ts.id {
                                    Text(live)
                                        .font(.caption2)
                                        .foregroundStyle(live.hasPrefix("已入网") ? .green : (live.hasPrefix("待命") ? .secondary : .orange))
                                }
                            }
                        }
                        .swipeActions(edge: .trailing) {
                            Button(role: .destructive) {
                                let tid = ts.id
                                vpn.config.tailscaleNodes.removeAll { $0.id == tid }
                                vpn.saveConfigPublic()
                            } label: {
                                Label("删除", systemImage: "trash")
                            }
                        }
                    }
                } header: {
                    Text("Tailscale 组网（\(vpn.config.tailscaleNodes.count)）")
                } footer: {
                    Text(vpn.config.tailscaleMode.subtitle)
                }
            }

            if !subNodes.isEmpty {
                Section("订阅节点（\(subNodes.count)）") {
                    ForEach(subNodes) { node in
                        nodeRow(node)
                    }
                    .onDelete { offsets in
                        for idx in offsets {
                            vpn.deleteNode(subNodes[idx])
                        }
                    }
                }
            }

            if !manualNodes.isEmpty {
                Section("手动节点（\(manualNodes.count)）") {
                    ForEach(manualNodes) { node in
                        nodeRow(node)
                    }
                    .onDelete { offsets in
                        for idx in offsets {
                            vpn.deleteNode(manualNodes[idx])
                        }
                    }
                }
            }

            if subNodes.isEmpty && manualNodes.isEmpty {
                Section {
                    ContentUnavailableView {
                        Label("还没有节点", systemImage: "point.3.connected.trianglepath.dotted")
                    } description: {
                        Text("填写上方订阅地址拉取，或点击右上角 + 导入节点链接。")
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
    }

    private func nodeRow(_ node: NodeConfig) -> some View {
        let isSelected = vpn.activeNode?.id == node.id
        let probe = vpn.probeResults[node.id]

        return HStack(spacing: 12) {
            Button {
                Task { await vpn.switchNode(node) }
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                        .font(.title3)
                        .foregroundStyle(isSelected ? accent : .secondary.opacity(0.45))

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(node.name)
                                .font(.body.weight(.semibold))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            Text(node.obfsShortName)
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(accent)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(accent.opacity(0.13)))
                            if node.pqEnabled {
                                Text("PQ")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 2)
                                    .background(Capsule().fill(Color.primary.opacity(colorScheme == .dark ? 0.08 : 0.06)))
                            }
                        }
                        Text(node.server)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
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
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(probe.ok ? (probe.rttMs < 150 ? Color.green : Color.orange) : Color.red)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("重新测试延迟")
            }

            Button {
                UIPasteboard.general.string = node.shareURI
                vpn.showToast("已复制「\(node.name)」链接")
            } label: {
                Image(systemName: "doc.on.doc")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .padding(6)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("复制节点链接")

            Button {
                editingNode = node
            } label: {
                Image(systemName: "slider.horizontal.3")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .padding(6)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("编辑节点")
        }
        .padding(.vertical, 2)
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
        }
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

                        Button {
                            showPassword.toggle()
                        } label: {
                            Image(systemName: showPassword ? "eye.slash" : "eye")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(showPassword ? "隐藏密钥" : "显示密钥")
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
