import SwiftUI
import YamabikoShared

enum AppTab: Hashable {
    case dashboard
    case nodes
    case rules
    case activity
    case settings
}

struct ContentView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme
    @State private var selectedTab: AppTab = .dashboard

    private var accent: Color {
        vpn.currentLine.accentColor(for: colorScheme)
    }

    var body: some View {
        TabView(selection: $selectedTab) {
            DashboardView(switchToNodes: { selectedTab = .nodes })
                .tabItem {
                    Label("运行", systemImage: "speedometer")
                }
                .tag(AppTab.dashboard)

            NodesView()
                .tabItem {
                    Label("节点", systemImage: "point.3.connected.trianglepath.dotted")
                }
                .tag(AppTab.nodes)

            RulesView()
                .tabItem {
                    Label("规则", systemImage: "arrow.triangle.branch")
                }
                .tag(AppTab.rules)

            ActivityView()
                .tabItem {
                    Label("连接", systemImage: "list.bullet.rectangle")
                }
                .tag(AppTab.activity)

            SettingsView()
                .tabItem {
                    Label("设置", systemImage: "gearshape")
                }
                .tag(AppTab.settings)
        }
        .tint(accent)
        // Tapping outside an input (or dragging a list) closes the keyboard,
        // including inputs inside sheets. See KeyboardDismiss.swift.
        .dismissKeyboardOnTapOutside()
        // Interaction results (success / warning / error) float in from the
        // top over whichever tab is showing — no fixed dashboard card, no
        // modal alert. See ToastView.swift.
        .globalToast(vpn.toast) { vpn.dismissToast(id: $0) }
    }
}
