import SwiftUI
import UIKit
import YamabikoShared

struct SettingsView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme
    @State private var themeHaptic = 0
    @State private var uploadResult: String?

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
                                .frame(minHeight: 36)
                                .background(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .fill(selected ? lineColor.opacity(0.14) : Color(uiColor: .tertiarySystemGroupedBackground))
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .strokeBorder(selected ? lineColor : Color.clear, lineWidth: 1.2)
                                )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.vertical, 2)
                }

                // Logs & Diagnostics
                Section {
                    NavigationLink {
                        LogsDetailView()
                    } label: {
                        HIGRow(
                            icon: "doc.text.magnifyingglass",
                            iconColor: .teal,
                            title: "运行日志"
                        ) {
                            Text("\(vpn.logs.count) 行")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }

                    HIGActionRow(
                        title: vpn.uploadingLogs ? "正在上传…" : "上传脱敏错误日志",
                        icon: "icloud.and.arrow.up",
                        iconColor: .blue,
                        isLoading: vpn.uploadingLogs
                    ) {
                        Task { uploadResult = await vpn.uploadErrorLogs() }
                    }
                    .disabled(vpn.uploadingLogs || vpn.effectiveErrorUploadURL == nil)

                    if let reportURL = vpn.buildDiagnosticReportURL() {
                        ShareLink(item: reportURL) {
                            HIGRow(
                                icon: "square.and.arrow.up",
                                iconColor: .indigo,
                                title: "导出诊断报告 (.txt)"
                            ) {
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(.tertiary)
                            }
                        }
                    }

                    NavigationLink {
                        DiagnosticUploadConfigView()
                    } label: {
                        HIGRow(
                            icon: "gearshape.2",
                            iconColor: .orange,
                            title: "诊断上传配置",
                            subtitle: vpn.config.errorUploadURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? (vpn.effectiveErrorUploadURL == nil ? "未配置订阅" : "自动使用当前面板") : "已配置手动上传地址"
                        )
                    }
                } header: {
                    Text("日志与诊断")
                } footer: {
                    Text("上传或导出前会自动脱敏所有密码与私钥。错误发生时会自动上传到当前订阅的面板服务器（节流去重，可在诊断上传配置中关闭）。")
                }

                // Device Identity
                Section("设备信息") {
                    HIGActionRow(
                        title: "设备指纹",
                        icon: "iphone",
                        iconColor: .gray,
                        trailingText: String(DeviceIdentity.deviceID.prefix(14)) + "…",
                        trailingIcon: "doc.on.doc"
                    ) {
                        UIPasteboard.general.string = DeviceIdentity.deviceID
                        vpn.showToast("已复制设备指纹 X-Device-Id")
                    }
                }

                Section {
                    EmptyView()
                } footer: {
                    Text("Yamabiko v\(appVersion)")
                        .frame(maxWidth: .infinity, alignment: .center)
                        .font(.footnote)
                        .foregroundStyle(.tertiary)
                        .padding(.top, 6)
                }
            }
            .yamabikoCompactList()
            .alert("日志上传", isPresented: Binding(get: { uploadResult != nil }, set: { if !$0 { uploadResult = nil } })) {
                Button("好", role: .cancel) { uploadResult = nil }
            } message: {
                Text(uploadResult ?? "")
            }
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
                HIGTextFieldRow(icon: "icloud.and.arrow.up", iconColor: .blue) {
                    TextField("错误日志上传 URL（可选）", text: Binding(
                        get: { vpn.config.errorUploadURL },
                        set: { vpn.config.errorUploadURL = $0; vpn.saveConfigPublic() }
                    ))
                    .font(.subheadline)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                }

                HIGTextFieldRow(icon: "key.fill", iconColor: .orange) {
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

            Section {
                Toggle("错误时自动上传日志", isOn: Binding(
                    get: { vpn.config.errorUploadAutoEnabled },
                    set: { vpn.config.errorUploadAutoEnabled = $0; vpn.saveConfigPublic() }
                ))
            } footer: {
                Text("开启后，记录到错误时会自动向当前面板服务器发送脱敏诊断信息：15 秒防抖合并、30 分钟内最多一次、相同报告 6 小时内不重复发送。手动上传不受节流限制。")
            }
        }
        .yamabikoCompactList()
        .navigationTitle("诊断上传配置")
        .navigationBarTitleDisplayMode(.inline)
    }
}
