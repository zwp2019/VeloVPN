import SwiftUI
import VeloVPNProtocol

public struct ContentView: View {
    @ObservedObject var profileStore: ProfileStore
    @ObservedObject var tunnelManager: TunnelManager

    @State private var selectedProfileID: UUID?
    @State private var draftProfile = UniVPNProfile()
    @State private var activeTab = 0      // 0=连接, 1=高级, 2=日志
    @State private var logFilter = 0      // 0=全部, 1=WARN+, 2=ERROR
    @State private var showHelperPrompt = false
    @State private var toastMessage: String?
    @State private var isHoveringCore = false
    @State private var pulseWave = false
    @State private var spinAngle: Double = 0

    public init(profileStore: ProfileStore, tunnelManager: TunnelManager) {
        self.profileStore = profileStore
        self.tunnelManager = tunnelManager
    }

    private var stateAccent: Color { CyberTheme.stateAccent(tunnelManager.state) }
    private var stateSecondary: Color { CyberTheme.stateSecondary(tunnelManager.state) }

    private var coreSymbol: String {
        switch tunnelManager.state {
        case .connected: return "lock.shield.fill"
        case .failed: return "exclamationmark.shield.fill"
        case .connecting, .authenticating, .requestingVIP, .openingDataChannel, .disconnecting:
            return "wave.3.right"
        case .disconnected: return "power"
        }
    }

    private var filteredLogs: [LogEntry] {
        switch logFilter {
        case 1: return tunnelManager.logs.filter { $0.level == "WARN" || $0.level == "ERROR" }
        case 2: return tunnelManager.logs.filter { $0.level == "ERROR" }
        default: return tunnelManager.logs
        }
    }

    public var body: some View {
        ZStack {
            ambientBackground

            VStack(spacing: 0) {
                topBar
                    .padding(.horizontal, 18)
                    .padding(.top, 28) // space for macOS traffic lights under hiddenTitleBar
                    .padding(.bottom, 6)

                orbitalHeroSection
                    .padding(.horizontal, 18)
                    .padding(.bottom, 12)

                if !tunnelManager.isHelperInstalled && !draftProfile.testOnly && !tunnelManager.state.isActive {
                    helperStrip
                        .padding(.horizontal, 18)
                        .padding(.bottom, 10)
                }

                if case .failed(let msg) = tunnelManager.state {
                    errorStrip(msg)
                        .padding(.horizontal, 18)
                        .padding(.bottom, 10)
                }

                // Sliding Navigation Tabs
                NeonSegmentedControl(
                    selection: $activeTab,
                    items: [
                        NeonSegmentItem(id: 0, title: "连接", icon: "bolt.shield"),
                        NeonSegmentItem(id: 1, title: "高级", icon: "slider.horizontal.3"),
                        NeonSegmentItem(id: 2, title: "日志 (\(tunnelManager.logs.count))", icon: "terminal")
                    ],
                    activeGradient: tunnelManager.state == .connected ? CyberTheme.connectedGradient : CyberTheme.primaryGradient
                )
                .padding(.horizontal, 18)
                .padding(.bottom, 12)

                // Active Tab Body
                Group {
                    switch activeTab {
                    case 0:
                        connectTab
                    case 1:
                        advancedTab
                    default:
                        logsTab
                    }
                }
                .transition(.opacity.combined(with: .move(edge: .bottom)))
            }

            // Floating Toast
            if let toast = toastMessage {
                VStack {
                    HStack(spacing: 6) {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundColor(CyberTheme.emerald)
                        Text(toast)
                            .font(.system(size: 11.5, weight: .semibold))
                            .foregroundColor(.white)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(
                        Capsule()
                            .fill(Color(red: 0.05, green: 0.09, blue: 0.16).opacity(0.95))
                            .overlay(Capsule().strokeBorder(CyberTheme.emerald.opacity(0.45), lineWidth: 0.8))
                            .shadow(color: Color.black.opacity(0.4), radius: 10, y: 4)
                    )
                    .padding(.top, 36)
                    Spacer()
                }
                .transition(.move(edge: .top).combined(with: .opacity))
                .allowsHitTesting(false)
            }
        }
        .frame(minWidth: 440, minHeight: 680)
        .preferredColorScheme(.dark)
        .onAppear {
            if let first = profileStore.profiles.first {
                selectedProfileID = first.id
                draftProfile = first
            }
            pulseWave = true
            withAnimation(.linear(duration: 2.2).repeatForever(autoreverses: false)) {
                spinAngle = 360
            }
        }
        .alert("启用免密连接服务", isPresented: $showHelperPrompt) {
            Button("安装后台服务并连接（推荐）") {
                tunnelManager.installHelper(thenConnect: draftProfile)
            }
            Button("仅本次输入密码") {
                tunnelManager.connect(profile: draftProfile, allowOneTimePrompt: true)
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("完整 VPN 模式需要创建 macOS 虚拟网卡 (utun) 并配置内网路由。安装轻量后台服务（仅本次需要输入一次管理员密码）后，以后连接和断开都不再弹窗。")
        }
    }

    // MARK: - Ambient Dynamic Background

    private var ambientBackground: some View {
        ZStack {
            CyberTheme.canvas.ignoresSafeArea()

            Circle()
                .fill(stateAccent.opacity(tunnelManager.state == .connected ? 0.24 : 0.18))
                .frame(width: 340, height: 340)
                .blur(radius: 90)
                .offset(x: -110, y: -230)

            Circle()
                .fill(stateSecondary.opacity(0.20))
                .frame(width: 320, height: 320)
                .blur(radius: 95)
                .offset(x: 140, y: -150)

            Circle()
                .fill(CyberTheme.cobalt.opacity(0.08))
                .frame(width: 380, height: 380)
                .blur(radius: 110)
                .offset(x: 0, y: 280)

            // Subtle vignette border around window
            LinearGradient(
                colors: [Color.white.opacity(0.03), Color.clear, Color.black.opacity(0.22)],
                startPoint: .top,
                endPoint: .bottom
            )
            .ignoresSafeArea()
        }
        .animation(.easeInOut(duration: 0.7), value: tunnelManager.state)
    }

    // MARK: - Minimal Top Bar

    private var topBar: some View {
        HStack(spacing: 8) {
            HStack(spacing: 6) {
                Text("VeloVPN")
                    .font(.system(size: 15, weight: .bold, design: .rounded))
                    .foregroundColor(.white)
                Text("v1.2")
                    .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                    .foregroundColor(.white.opacity(0.5))
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1.5)
                    .background(Color.white.opacity(0.08))
                    .cornerRadius(5)
                if !tunnelManager.protocolGeneration.isEmpty {
                    Text(tunnelManager.protocolGeneration)
                        .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                        .foregroundColor(stateAccent)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(stateAccent.opacity(0.16))
                        .overlay(Capsule().strokeBorder(stateAccent.opacity(0.35), lineWidth: 0.6))
                        .clipShape(Capsule())
                }
            }

            Spacer()

            // Helper Status Pill
            Button {
                withAnimation(.spring(response: 0.3, dampingFraction: 0.8)) {
                    activeTab = 1
                }
            } label: {
                HStack(spacing: 5) {
                    Circle()
                        .fill(tunnelManager.isHelperInstalled ? CyberTheme.emerald : CyberTheme.amber)
                        .frame(width: 6, height: 6)
                        .shadow(color: tunnelManager.isHelperInstalled ? CyberTheme.emerald : CyberTheme.amber, radius: 4)
                    Text(tunnelManager.isHelperInstalled ? "免密已就绪" : "需一次授权")
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundColor(.white.opacity(0.78))
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .glassCard(cornerRadius: 20, fillOpacity: 0.055)
            }
            .buttonStyle(.plain)
            .noSystemFocusRing()
            .help("查看后台免密服务状态")
        }
    }

    // MARK: - Orbital Power Core Hero

    private var orbitalHeroSection: some View {
        VStack(spacing: 12) {
            ZStack {
                // Expanding pulse ring when connecting or connected
                if tunnelManager.state.isTransitioning || tunnelManager.state == .connected {
                    Circle()
                        .stroke(stateAccent.opacity(0.45), lineWidth: 1.5)
                        .frame(width: 112, height: 112)
                        .scaleEffect(pulseWave ? 1.48 : 0.92)
                        .opacity(pulseWave ? 0.0 : 0.72)
                        .animation(.easeOut(duration: 1.9).repeatForever(autoreverses: false), value: pulseWave)
                }

                // Soft aura glow behind orb
                Circle()
                    .fill(
                        RadialGradient(
                            colors: [stateAccent.opacity(tunnelManager.state == .connected ? 0.42 : (isHoveringCore ? 0.34 : 0.22)), Color.clear],
                            center: .center,
                            startRadius: 24,
                            endRadius: 82
                        )
                    )
                    .frame(width: 164, height: 164)

                // Outer decorative dashed orbital track
                Circle()
                    .strokeBorder(
                        style: StrokeStyle(lineWidth: 1, dash: [3, 6])
                    )
                    .foregroundColor(.white.opacity(0.14))
                    .frame(width: 122, height: 122)

                // Rotating neon arc while transitioning
                if tunnelManager.state.isTransitioning || tunnelManager.isInstallingHelper {
                    Circle()
                        .trim(from: 0.0, to: 0.32)
                        .stroke(
                            AngularGradient(
                                colors: [stateAccent.opacity(0), stateAccent],
                                center: .center
                            ),
                            style: StrokeStyle(lineWidth: 2.8, lineCap: .round)
                        )
                        .frame(width: 108, height: 108)
                        .rotationEffect(.degrees(spinAngle))
                } else {
                    Circle()
                        .strokeBorder(
                            LinearGradient(
                                colors: [stateAccent.opacity(0.65), stateSecondary.opacity(0.18)],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            ),
                            lineWidth: 1.6
                        )
                        .frame(width: 108, height: 108)
                }

                // Interactive Core Button
                Button {
                    handleConnectToggle()
                } label: {
                    ZStack {
                        Circle()
                            .fill(
                                LinearGradient(
                                    colors: tunnelManager.state == .connected
                                        ? [Color(red: 0.07, green: 0.56, blue: 0.44), Color(red: 0.08, green: 0.34, blue: 0.32)]
                                        : (tunnelManager.state.isActive
                                            ? [Color(red: 0.24, green: 0.18, blue: 0.10), Color(red: 0.12, green: 0.12, blue: 0.20)]
                                            : [Color(red: 0.10, green: 0.22, blue: 0.44), Color(red: 0.06, green: 0.11, blue: 0.22)])
                                    ,
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                )
                            )
                            .overlay(
                                Circle()
                                    .strokeBorder(
                                        LinearGradient(
                                            colors: [Color.white.opacity(0.38), stateAccent.opacity(0.28), Color.clear],
                                            startPoint: .topLeading,
                                            endPoint: .bottomTrailing
                                        ),
                                        lineWidth: 1.2
                                    )
                            )
                            .shadow(color: stateAccent.opacity(tunnelManager.state == .connected ? 0.55 : 0.25), radius: 18, y: 4)

                        VStack(spacing: 4) {
                            if tunnelManager.isInstallingHelper {
                                ProgressView()
                                    .controlSize(.small)
                                    .tint(.white)
                            } else {
                                Image(systemName: coreSymbol)
                                    .font(.system(size: 27, weight: .semibold))
                                    .foregroundStyle(
                                        LinearGradient(
                                            colors: [.white, stateAccent.opacity(0.92)],
                                            startPoint: .top,
                                            endPoint: .bottom
                                        )
                                    )
                            }
                            Text(coreActionLabel)
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundColor(.white.opacity(0.84))
                        }
                    }
                    .frame(width: 90, height: 90)
                    .scaleEffect(isHoveringCore ? 1.05 : 1.0)
                    .contentShape(Circle())
                }
                .buttonStyle(.plain)
                .noSystemFocusRing()
                .disabled(tunnelManager.state == .disconnecting || tunnelManager.isInstallingHelper)
                .onHover { inside in
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.72)) {
                        isHoveringCore = inside
                    }
                }
                .help(tunnelManager.state.isActive ? "点击断开 VPN 连接" : "点击建立 VPN 连接")
            }
            .frame(height: 142)

            // Status Headline
            VStack(spacing: 3) {
                Text(tunnelManager.state.displayText)
                    .font(.system(size: 16, weight: .bold, design: .rounded))
                    .foregroundColor(.white)
                let endpoint = draftProfile.host.trimmingCharacters(in: .whitespacesAndNewlines)
                Text(endpoint.isEmpty ? "请填写远程网关地址与凭据" : "\(endpoint):\(draftProfile.port)")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(.white.opacity(0.48))
                    .lineLimit(1)
            }

            // Connected Telemetry Grid
            if case .connected = tunnelManager.state {
                HStack(spacing: 8) {
                    telemetryTile(
                        title: "虚拟 IP",
                        value: tunnelManager.assignedVIP.isEmpty ? "-" : tunnelManager.assignedVIP,
                        icon: "network",
                        copiable: !tunnelManager.assignedVIP.isEmpty
                    )
                    telemetryTile(
                        title: "网卡 · 路由",
                        value: tunnelManager.activeRoutes.isEmpty
                            ? (tunnelManager.interfaceName.isEmpty ? "-" : tunnelManager.interfaceName)
                            : "\(tunnelManager.interfaceName) · \(tunnelManager.activeRoutes.count)",
                        icon: "point.topleft.down.to.point.bottomright.curvepath"
                    )
                    telemetryTile(
                        title: "时长",
                        value: TunnelManager.formatDuration(tunnelManager.connectedSeconds),
                        icon: "clock"
                    )
                    telemetryTile(
                        title: "↑ / ↓",
                        value: "\(TunnelManager.formatBytes(tunnelManager.txBytes))/\(TunnelManager.formatBytes(tunnelManager.rxBytes))",
                        icon: "arrow.up.arrow.down"
                    )
                }
                .transition(.opacity.combined(with: .scale(scale: 0.96)))
            }
        }
        .padding(.vertical, 6)
        .animation(.spring(response: 0.35, dampingFraction: 0.82), value: tunnelManager.state)
    }

    private var coreActionLabel: String {
        if tunnelManager.isInstallingHelper { return "安装中" }
        switch tunnelManager.state {
        case .connected: return "断开"
        case .connecting, .authenticating, .requestingVIP, .openingDataChannel: return "取消"
        case .disconnecting: return "断开中"
        case .failed: return "重试"
        case .disconnected: return "点击连接"
        }
    }

    private func telemetryTile(title: String, value: String, icon: String, copiable: Bool = false) -> some View {
        Button {
            if copiable {
                tunnelManager.copyText(value)
                showToast("已复制虚拟 IP")
            }
        } label: {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 4) {
                    Image(systemName: icon)
                        .font(.system(size: 8.5, weight: .semibold))
                        .foregroundColor(CyberTheme.emerald.opacity(0.85))
                    Text(title)
                        .font(.system(size: 9, weight: .medium))
                        .foregroundColor(.white.opacity(0.45))
                }
                Text(value)
                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                    .foregroundColor(.white.opacity(0.95))
                    .lineLimit(1)
                    .minimumScaleFactor(0.72)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .glassCard(cornerRadius: 11, fillOpacity: 0.065)
            .overlay(
                RoundedRectangle(cornerRadius: 11, style: .continuous)
                    .strokeBorder(CyberTheme.emerald.opacity(0.18), lineWidth: 0.6)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .noSystemFocusRing()
        .help(copiable ? "点击复制虚拟 IP" : title)
    }

    // MARK: - Banners

    private var helperStrip: some View {
        HStack(spacing: 10) {
            Image(systemName: "key.slash.fill")
                .font(.system(size: 13))
                .foregroundColor(CyberTheme.amber)
            VStack(alignment: .leading, spacing: 1) {
                Text("启用后台免密服务")
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundColor(.white.opacity(0.94))
                Text("仅授权一次，之后连接不再弹出密码框")
                    .font(.system(size: 10))
                    .foregroundColor(.white.opacity(0.50))
            }
            Spacer()
            Button {
                tunnelManager.installHelper(thenConnect: nil)
            } label: {
                Text(tunnelManager.isInstallingHelper ? "安装中…" : "一键启用")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(.black.opacity(0.88))
                    .padding(.horizontal, 11)
                    .padding(.vertical, 5.5)
                    .background(
                        Capsule()
                            .fill(LinearGradient(colors: [CyberTheme.amber, Color(red: 1.0, green: 0.82, blue: 0.36)], startPoint: .leading, endPoint: .trailing))
                    )
            }
            .buttonStyle(.plain)
            .noSystemFocusRing()
            .disabled(tunnelManager.isInstallingHelper)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .glassCard(cornerRadius: 12, fillOpacity: 0.06)
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(CyberTheme.amber.opacity(0.32), lineWidth: 0.8)
        )
    }

    private func errorStrip(_ message: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 12))
                .foregroundColor(CyberTheme.crimson)
                .padding(.top, 1)
            Text(message)
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(CyberTheme.crimson.opacity(0.95))
                .textSelection(.enabled)
            Spacer()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .glassCard(cornerRadius: 11, fillOpacity: 0.07)
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(CyberTheme.crimson.opacity(0.35), lineWidth: 0.8)
        )
    }

    // MARK: - Tab 0: Connect

    private var connectTab: some View {
        ScrollView(showsIndicators: false) {
            VStack(spacing: 12) {
                // Custom Glass Dropdown + Action Icon Buttons
                HStack(spacing: 8) {
                    GlassDropdown(
                        profiles: profileStore.profiles,
                        selectedID: selectedProfileID,
                        disabled: tunnelManager.state.isActive,
                        onSelect: { profile in
                            selectedProfileID = profile.id
                            draftProfile = profile
                        },
                        onCreateNew: {
                            let p = UniVPNProfile(name: "新网关 \(profileStore.profiles.count + 1)")
                            profileStore.upsert(p)
                            selectedProfileID = p.id
                            draftProfile = p
                            showToast("已新建配置")
                        }
                    )

                    GlassIconButton(icon: "square.and.arrow.down", help: "保存当前配置") {
                        saveDraftProfile()
                        showToast("配置已保存")
                    }
                    .disabled(tunnelManager.state.isActive)

                    GlassIconButton(icon: "trash", help: "删除当前配置", destructive: true) {
                        profileStore.delete(id: draftProfile.id)
                        if let first = profileStore.profiles.first {
                            selectedProfileID = first.id
                            draftProfile = first
                        }
                        showToast("已删除配置")
                    }
                    .disabled(tunnelManager.state.isActive)
                }

                // Glass Credentials Card
                VStack(spacing: 8) {
                    GlassInputField(
                        icon: "tag.fill",
                        label: "配置名称",
                        placeholder: "例如 公司内网",
                        text: $draftProfile.name
                    )

                    HStack(spacing: 8) {
                        GlassInputField(
                            icon: "globe",
                            label: "远程网关地址",
                            placeholder: "vpn.company.com 或 IP",
                            text: $draftProfile.host,
                            monospace: true
                        )
                        GlassInputField(
                            label: "端口",
                            placeholder: "443",
                            text: $draftProfile.port,
                            monospace: true
                        )
                        .frame(width: 88)
                    }

                    GlassInputField(
                        icon: "person.fill",
                        label: "登录账号",
                        placeholder: "请输入用户名",
                        text: $draftProfile.username
                    )

                    GlassPasswordField(
                        label: "密码",
                        placeholder: "请输入密码",
                        text: $draftProfile.password
                    )

                    HStack(spacing: 8) {
                        CyberToggle("记住密码（仅存本机）", isOn: $draftProfile.rememberPassword, tint: CyberTheme.cyan)
                        Text(draftProfile.testOnly ? "诊断模式" : "TUN 隧道")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundColor(draftProfile.testOnly ? CyberTheme.amber : CyberTheme.cyan)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background((draftProfile.testOnly ? CyberTheme.amber : CyberTheme.cyan).opacity(0.14))
                            .clipShape(Capsule())
                    }
                    .padding(.horizontal, 4)
                    .padding(.top, 2)
                }
                .padding(12)
                .glassCard(cornerRadius: 16, fillOpacity: 0.048)
                .disabled(tunnelManager.state.isActive)

                // Live Terminal Ticker (1-line jump to Logs)
                Button {
                    withAnimation(.spring(response: 0.30, dampingFraction: 0.8)) {
                        activeTab = 2
                    }
                } label: {
                    HStack(spacing: 8) {
                        Circle()
                            .fill(tunnelManager.latestLogSummary.isEmpty ? Color.white.opacity(0.25) : stateAccent)
                            .frame(width: 6, height: 6)
                            .shadow(color: tunnelManager.latestLogSummary.isEmpty ? .clear : stateAccent, radius: 4)
                        Text(tunnelManager.latestLogSummary.isEmpty ? "等待连接… 点击打开实时日志控制台" : tunnelManager.latestLogSummary)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundColor(.white.opacity(0.58))
                            .lineLimit(1)
                            .truncationMode(.tail)
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.system(size: 9.5, weight: .bold))
                            .foregroundColor(.white.opacity(0.32))
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9.5)
                    .glassCard(cornerRadius: 11, fillOpacity: 0.038)
                }
                .buttonStyle(.plain)
                .noSystemFocusRing()
            }
            .padding(.horizontal, 18)
            .padding(.bottom, 18)
        }
    }

    // MARK: - Tab 1: Advanced

    private var advancedTab: some View {
        ScrollView(showsIndicators: false) {
            VStack(spacing: 12) {
                // Mode & Routing Card
                VStack(alignment: .leading, spacing: 10) {
                    sectionHeader("运行模式", icon: "cpu")
                    NeonSegmentedControl(
                        selection: Binding(
                            get: { draftProfile.testOnly ? 1 : 0 },
                            set: { draftProfile.testOnly = ($0 == 1) }
                        ),
                        items: [
                            NeonSegmentItem(id: 0, title: "完整 VPN 隧道 (utun)", icon: "network"),
                            NeonSegmentItem(id: 1, title: "仅握手诊断", icon: "stethoscope")
                        ],
                        compact: true
                    )

                    GlassInputField(
                        icon: "building.2.fill",
                        label: "认证域 (Domain，可选)",
                        placeholder: "通常留空，默认使用网关地址",
                        text: $draftProfile.domain
                    )

                    VStack(alignment: .leading, spacing: 4) {
                        Text("附加分流网段（每行一个 IPv4 CIDR）")
                            .font(.system(size: 9.5, weight: .semibold))
                            .foregroundColor(.white.opacity(0.45))
                        TextEditor(text: $draftProfile.splitRoutesText)
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundColor(CyberTheme.cyan.opacity(0.95))
                            .scrollContentBackground(.hidden)
                            .padding(8)
                            .frame(height: 68)
                            .background(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .fill(CyberTheme.terminalBg)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .strokeBorder(Color.white.opacity(0.08), lineWidth: 0.7)
                            )
                    }
                }
                .padding(13)
                .glassCard(cornerRadius: 16, fillOpacity: 0.048)
                .disabled(tunnelManager.state.isActive)

                // Protocol Switches Card
                VStack(alignment: .leading, spacing: 10) {
                    sectionHeader("协议与安全选项", icon: "shield.lefthalf.filled")
                    CyberToggle("自动应用网关下发路由", subtitle: "合并 Legacy REQVIP 下发的内网网段", isOn: $draftProfile.useGatewayRoutes)
                    rowDivider
                    CyberToggle("允许自签名网关证书", subtitle: "数据通道仍强制绑定同一证书指纹", isOn: $draftProfile.allowInsecureTLS)
                    rowDivider
                    CyberToggle("兼容旧版 TLS (TLS 1.0/1.1)", isOn: $draftProfile.allowLegacyTLS)
                    rowDivider
                    CyberToggle("V1 数据包添加 8 字节零前缀", isOn: $draftProfile.useDataZeroPrefix)
                    rowDivider
                    CyberToggle("输出详细协议调试日志", isOn: $draftProfile.verboseProtocolLogs)
                }
                .padding(13)
                .glassCard(cornerRadius: 16, fillOpacity: 0.048)
                .disabled(tunnelManager.state.isActive)

                // LaunchDaemon Management Card
                VStack(alignment: .leading, spacing: 10) {
                    sectionHeader("免密后台服务 (LaunchDaemon)", icon: "gearshape.2.fill")
                    HStack(spacing: 10) {
                        Circle()
                            .fill(tunnelManager.isHelperInstalled ? CyberTheme.emerald : CyberTheme.amber)
                            .frame(width: 8, height: 8)
                            .shadow(color: tunnelManager.isHelperInstalled ? CyberTheme.emerald : CyberTheme.amber, radius: 5)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(tunnelManager.isHelperInstalled
                                 ? "守护进程运行中\(tunnelManager.helperVersion.isEmpty ? "" : " · v\(tunnelManager.helperVersion)")"
                                 : "尚未安装后台服务")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundColor(.white.opacity(0.92))
                            Text(tunnelManager.isHelperInstalled
                                 ? "连接与断开全程静默，无需重复输入密码"
                                 : "安装后可免去每次连接时的管理员密码弹窗")
                                .font(.system(size: 10))
                                .foregroundColor(.white.opacity(0.45))
                        }
                        Spacer()
                    }
                    HStack(spacing: 8) {
                        if tunnelManager.isHelperInstalled {
                            Button {
                                tunnelManager.installHelper(thenConnect: nil)
                            } label: {
                                Text("更新服务")
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .foregroundColor(.white)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 7)
                                    .glassCard(cornerRadius: 9, fillOpacity: 0.09)
                            }
                            .buttonStyle(.plain)
                            .noSystemFocusRing()

                            Button {
                                tunnelManager.uninstallHelper()
                            } label: {
                                Text("卸载")
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .foregroundColor(CyberTheme.crimson)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 7)
                                    .glassCard(cornerRadius: 9, fillOpacity: 0.07)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                                            .strokeBorder(CyberTheme.crimson.opacity(0.32), lineWidth: 0.7)
                                    )
                            }
                            .buttonStyle(.plain)
                            .noSystemFocusRing()
                        } else {
                            Button {
                                tunnelManager.installHelper(thenConnect: nil)
                            } label: {
                                Text(tunnelManager.isInstallingHelper ? "正在安装…" : "一键安装免密服务")
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .foregroundColor(.white)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 8)
                                    .background(
                                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                                            .fill(CyberTheme.primaryGradient)
                                    )
                            }
                            .buttonStyle(.plain)
                            .noSystemFocusRing()
                        }
                    }
                    .disabled(tunnelManager.isInstallingHelper)
                }
                .padding(13)
                .glassCard(cornerRadius: 16, fillOpacity: 0.048)
            }
            .padding(.horizontal, 18)
            .padding(.bottom, 18)
        }
    }

    // MARK: - Tab 2: Logs Console

    private var logsTab: some View {
        VStack(spacing: 10) {
            HStack(spacing: 8) {
                NeonSegmentedControl(
                    selection: $logFilter,
                    items: [
                        NeonSegmentItem(id: 0, title: "全部"),
                        NeonSegmentItem(id: 1, title: "警告+"),
                        NeonSegmentItem(id: 2, title: "错误")
                    ],
                    compact: true
                )
                .frame(width: 190)

                Spacer()

                GlassIconButton(icon: "doc.on.doc", help: "复制全部日志") {
                    tunnelManager.copyAllLogs()
                    showToast("已复制日志")
                }
                .disabled(tunnelManager.logs.isEmpty)

                GlassIconButton(icon: "trash", help: "清空日志", destructive: true) {
                    tunnelManager.clearLogs()
                }
                .disabled(tunnelManager.logs.isEmpty)
            }

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 5) {
                        if filteredLogs.isEmpty {
                            VStack(spacing: 6) {
                                Image(systemName: "terminal")
                                    .font(.system(size: 20))
                                    .foregroundColor(.white.opacity(0.22))
                                Text("暂无日志记录")
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundColor(.white.opacity(0.32))
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 48)
                        } else {
                            ForEach(filteredLogs) { entry in
                                HStack(alignment: .top, spacing: 8) {
                                    Text(entry.formattedTime)
                                        .foregroundColor(.white.opacity(0.32))
                                    Text(entry.level)
                                        .font(.system(size: 8.5, weight: .bold, design: .monospaced))
                                        .foregroundColor(.white)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1.5)
                                        .background(logBadgeColor(entry.level))
                                        .clipShape(RoundedRectangle(cornerRadius: 4, style: .continuous))
                                    Text(entry.message)
                                        .foregroundColor(.white.opacity(0.88))
                                        .textSelection(.enabled)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                }
                                .font(.system(size: 10.5, design: .monospaced))
                                .id(entry.id)
                            }
                        }
                    }
                    .padding(11)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .fill(CyberTheme.terminalBg)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .strokeBorder(Color.white.opacity(0.08), lineWidth: 0.8)
                )
                .onChange(of: filteredLogs.count) { _ in
                    if let last = filteredLogs.last {
                        withAnimation(.easeOut(duration: 0.15)) {
                            proxy.scrollTo(last.id, anchor: .bottom)
                        }
                    }
                }
            }

            if !tunnelManager.certFingerprint.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "checkmark.seal.fill")
                        .font(.system(size: 10))
                        .foregroundColor(CyberTheme.emerald.opacity(0.85))
                    Text("SHA256: \(tunnelManager.certFingerprint)")
                        .font(.system(size: 9.5, design: .monospaced))
                        .foregroundColor(.white.opacity(0.42))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer()
                }
                .padding(.horizontal, 4)
            }
        }
        .padding(.horizontal, 18)
        .padding(.bottom, 16)
    }

    // MARK: - Small Helpers

    private func sectionHeader(_ title: String, icon: String) -> some View {
        HStack(spacing: 6) {
            Image(systemName: icon)
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundColor(CyberTheme.cyan)
            Text(title)
                .font(.system(size: 11, weight: .bold))
                .foregroundColor(.white.opacity(0.75))
            Spacer()
        }
    }

    private var rowDivider: some View {
        Rectangle()
            .fill(Color.white.opacity(0.06))
            .frame(height: 1)
    }

    private func handleConnectToggle() {
        if tunnelManager.state.isActive {
            tunnelManager.disconnect()
            return
        }
        saveDraftProfile()
        if case .failure(let err) = tunnelManager.buildConfig(from: draftProfile) {
            tunnelManager.state = .failed(err.message)
            tunnelManager.appendLog("ERROR", err.message)
            return
        }
        if !draftProfile.testOnly && !tunnelManager.isHelperInstalled {
            showHelperPrompt = true
        } else {
            tunnelManager.connect(profile: draftProfile, allowOneTimePrompt: true)
        }
    }

    private func saveDraftProfile() {
        let label = draftProfile.name.trimmingCharacters(in: .whitespacesAndNewlines)
        if label.isEmpty {
            draftProfile.name = draftProfile.host.isEmpty ? "未命名网关" : draftProfile.host
        }
        profileStore.upsert(draftProfile)
        selectedProfileID = draftProfile.id
    }

    private func showToast(_ text: String) {
        withAnimation(.spring(response: 0.30, dampingFraction: 0.78)) {
            toastMessage = text
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
            withAnimation(.easeOut(duration: 0.25)) {
                if toastMessage == text { toastMessage = nil }
            }
        }
    }

    private func logBadgeColor(_ level: String) -> Color {
        switch level {
        case "ERROR": return CyberTheme.crimson
        case "WARN": return CyberTheme.amber.opacity(0.92)
        case "DEBUG": return Color.white.opacity(0.24)
        default: return CyberTheme.cobalt
        }
    }
}
