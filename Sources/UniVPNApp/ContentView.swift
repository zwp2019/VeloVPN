import SwiftUI
import UniVPNProtocol

public struct ContentView: View {
    @ObservedObject var profileStore: ProfileStore
    @ObservedObject var tunnelManager: TunnelManager

    @State private var selectedProfileID: UUID?
    @State private var draftProfile = UniVPNProfile()
    @State private var activeTab = 0 // 0 = 配置, 1 = 日志
    @State private var showPassword = false
    @State private var showAdvanced = false
    @State private var showHelperPrompt = false
    @State private var toastMessage: String?
    @State private var pulse = false

    public init(profileStore: ProfileStore, tunnelManager: TunnelManager) {
        self.profileStore = profileStore
        self.tunnelManager = tunnelManager
    }

    private var accentColor: Color {
        switch tunnelManager.state {
        case .connected: return Color(red: 0.08, green: 0.72, blue: 0.48)
        case .failed: return Color(red: 0.90, green: 0.28, blue: 0.26)
        case .connecting, .authenticating, .requestingVIP, .openingDataChannel, .disconnecting:
            return Color(red: 0.95, green: 0.62, blue: 0.14)
        case .disconnected: return Color(red: 0.12, green: 0.46, blue: 0.92)
        }
    }

    private var heroGradient: LinearGradient {
        switch tunnelManager.state {
        case .connected:
            return LinearGradient(
                colors: [Color(red: 0.05, green: 0.40, blue: 0.36), Color(red: 0.07, green: 0.62, blue: 0.48)],
                startPoint: .topLeading, endPoint: .bottomTrailing
            )
        case .failed:
            return LinearGradient(
                colors: [Color(red: 0.46, green: 0.12, blue: 0.15), Color(red: 0.78, green: 0.22, blue: 0.24)],
                startPoint: .topLeading, endPoint: .bottomTrailing
            )
        case .connecting, .authenticating, .requestingVIP, .openingDataChannel, .disconnecting:
            return LinearGradient(
                colors: [Color(red: 0.16, green: 0.28, blue: 0.56), Color(red: 0.78, green: 0.48, blue: 0.12)],
                startPoint: .topLeading, endPoint: .bottomTrailing
            )
        case .disconnected:
            return LinearGradient(
                colors: [Color(red: 0.06, green: 0.16, blue: 0.36), Color(red: 0.07, green: 0.42, blue: 0.66)],
                startPoint: .topLeading, endPoint: .bottomTrailing
            )
        }
    }

    private var shieldSymbol: String {
        switch tunnelManager.state {
        case .connected: return "lock.shield.fill"
        case .failed: return "exclamationmark.shield.fill"
        case .connecting, .authenticating, .requestingVIP, .openingDataChannel, .disconnecting:
            return "shield.lefthalf.filled"
        case .disconnected: return "shield.fill"
        }
    }

    public var body: some View {
        VStack(spacing: 0) {
            heroCard
                .padding(.horizontal, 16)
                .padding(.top, 14)
                .padding(.bottom, 10)

            if !tunnelManager.isHelperInstalled && !draftProfile.testOnly && !tunnelManager.state.isActive {
                helperSetupBanner
                    .padding(.horizontal, 16)
                    .padding(.bottom, 10)
            }

            if case .failed(let msg) = tunnelManager.state {
                errorBanner(msg)
                    .padding(.horizontal, 16)
                    .padding(.bottom, 10)
            }

            // Tab Switcher
            HStack(spacing: 10) {
                Picker("", selection: $activeTab) {
                    Text("连接配置").tag(0)
                    Text("运行日志 (\(tunnelManager.logs.count))").tag(1)
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                if let toast = toastMessage {
                    Text(toast)
                        .font(.caption.weight(.medium))
                        .foregroundColor(.green)
                        .transition(.opacity)
                }
            }
            .padding(.horizontal, 16)
            .padding(.bottom, 10)

            if activeTab == 0 {
                configTabView
            } else {
                logsTabView
            }
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .frame(minWidth: 460, minHeight: 650)
        .onAppear {
            if let first = profileStore.profiles.first {
                selectedProfileID = first.id
                draftProfile = first
            }
            pulse = true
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

    // MARK: - Hero Status Card

    private var heroCard: some View {
        VStack(spacing: 12) {
            HStack(spacing: 14) {
                // Shield Emblem with subtle pulse while connecting / connected
                ZStack {
                    if tunnelManager.state.isTransitioning || tunnelManager.state == .connected {
                        Circle()
                            .stroke(Color.white.opacity(0.32), lineWidth: 2)
                            .frame(width: 56, height: 56)
                            .scaleEffect(pulse ? 1.18 : 0.94)
                            .opacity(pulse ? 0.0 : 0.75)
                            .animation(
                                .easeInOut(duration: 1.4).repeatForever(autoreverses: false),
                                value: pulse
                            )
                    }
                    Circle()
                        .fill(Color.white.opacity(0.16))
                        .frame(width: 52, height: 52)
                    Image(systemName: shieldSymbol)
                        .font(.system(size: 26, weight: .semibold))
                        .foregroundColor(.white)
                }

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text("UniVPN 客户端")
                            .font(.system(size: 17, weight: .bold))
                            .foregroundColor(.white)
                        if !tunnelManager.protocolGeneration.isEmpty {
                            Text(tunnelManager.protocolGeneration)
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundColor(.white)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.white.opacity(0.22))
                                .cornerRadius(6)
                        }
                    }

                    HStack(spacing: 6) {
                        Circle()
                            .fill(tunnelManager.state == .connected ? Color.green : (tunnelManager.state == .disconnected ? Color.white.opacity(0.6) : accentColor))
                            .frame(width: 7, height: 7)
                        Text(tunnelManager.state.displayText)
                            .font(.caption.weight(.medium))
                            .foregroundColor(.white.opacity(0.92))
                        if tunnelManager.isHelperInstalled {
                            Text("· 免密已就绪")
                                .font(.caption2)
                                .foregroundColor(.white.opacity(0.78))
                        }
                    }

                    if !draftProfile.host.trimmingCharacters(in: .whitespaces).isEmpty {
                        Text("\(draftProfile.host):\(draftProfile.port)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(.white.opacity(0.72))
                            .lineLimit(1)
                    }
                }

                Spacer()

                // Primary Connect / Disconnect Button
                Button {
                    handleConnectToggle()
                } label: {
                    HStack(spacing: 6) {
                        if tunnelManager.state.isTransitioning || tunnelManager.isInstallingHelper {
                            ProgressView()
                                .controlSize(.small)
                                .tint(tunnelManager.state.isActive ? .red : Color(red: 0.06, green: 0.25, blue: 0.56))
                        } else {
                            Image(systemName: tunnelManager.state.isActive ? "stop.fill" : "bolt.fill")
                                .font(.system(size: 12, weight: .bold))
                        }
                        Text(tunnelManager.state.isActive ? "断开" : "连接")
                            .font(.system(size: 13, weight: .semibold))
                    }
                    .padding(.horizontal, 18)
                    .padding(.vertical, 9)
                    .foregroundColor(tunnelManager.state.isActive ? Color(red: 0.78, green: 0.16, blue: 0.18) : Color(red: 0.05, green: 0.22, blue: 0.52))
                    .background(Color.white.opacity(0.96))
                    .cornerRadius(10)
                    .shadow(color: Color.black.opacity(0.18), radius: 4, y: 2)
                }
                .buttonStyle(.plain)
                .disabled(tunnelManager.state == .disconnecting || tunnelManager.isInstallingHelper)
            }

            if case .connected = tunnelManager.state {
                HStack(spacing: 8) {
                    telemetryPill(
                        title: "虚拟 IP",
                        value: tunnelManager.assignedVIP.isEmpty ? "-" : tunnelManager.assignedVIP,
                        copiable: !tunnelManager.assignedVIP.isEmpty
                    )
                    telemetryPill(
                        title: "网卡 · 路由",
                        value: tunnelManager.activeRoutes.isEmpty
                            ? (tunnelManager.interfaceName.isEmpty ? "-" : tunnelManager.interfaceName)
                            : "\(tunnelManager.interfaceName) · \(tunnelManager.activeRoutes.count)条"
                    )
                    telemetryPill(
                        title: "在线时长",
                        value: TunnelManager.formatDuration(tunnelManager.connectedSeconds)
                    )
                    telemetryPill(
                        title: "↑/↓ 流量",
                        value: "\(TunnelManager.formatBytes(tunnelManager.txBytes)) / \(TunnelManager.formatBytes(tunnelManager.rxBytes))"
                    )
                }
            }
        }
        .padding(16)
        .background(heroGradient)
        .cornerRadius(16)
        .shadow(color: Color.black.opacity(0.16), radius: 10, y: 4)
        .overlay(
            RoundedRectangle(cornerRadius: 16)
                .stroke(Color.white.opacity(0.18), lineWidth: 0.8)
        )
    }

    private func telemetryPill(title: String, value: String, copiable: Bool = false) -> some View {
        Button {
            if copiable {
                tunnelManager.copyText(value)
                showToast("已复制 IP")
            }
        } label: {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 10))
                    .foregroundColor(.white.opacity(0.72))
                Text(value)
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .foregroundColor(.white)
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 7)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.white.opacity(0.14))
            .cornerRadius(9)
        }
        .buttonStyle(.plain)
        .help(copiable ? "点击复制虚拟 IP" : title)
    }

    // MARK: - Helper Setup Banner

    private var helperSetupBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: "key.slash.fill")
                .font(.system(size: 15))
                .foregroundColor(.orange)
            VStack(alignment: .leading, spacing: 1) {
                Text("不想每次连接都输管理员密码？")
                    .font(.caption.weight(.semibold))
                Text("一键安装后台服务（仅授权一次），之后静默连接。")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
            Spacer()
            Button {
                tunnelManager.installHelper(thenConnect: nil)
            } label: {
                if tunnelManager.isInstallingHelper {
                    ProgressView().controlSize(.small)
                } else {
                    Text("一键启用")
                        .font(.caption.weight(.semibold))
                }
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .disabled(tunnelManager.isInstallingHelper)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(Color.orange.opacity(0.10))
        .cornerRadius(11)
        .overlay(
            RoundedRectangle(cornerRadius: 11)
                .stroke(Color.orange.opacity(0.28), lineWidth: 0.7)
        )
    }

    private func errorBanner(_ message: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundColor(.red)
                .padding(.top, 1)
            Text(message)
                .font(.caption)
                .foregroundColor(.red)
                .textSelection(.enabled)
            Spacer()
        }
        .padding(10)
        .background(Color.red.opacity(0.08))
        .cornerRadius(10)
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(Color.red.opacity(0.22), lineWidth: 0.6)
        )
    }

    // MARK: - Config Tab

    private var configTabView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                profileBar
                credentialsCard
                advancedCard
                liveLogTicker
            }
            .padding(.horizontal, 16)
            .padding(.bottom, 16)
        }
    }

    private var profileBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "folder.fill")
                .font(.caption)
                .foregroundColor(.secondary)
            Picker("", selection: Binding(
                get: { selectedProfileID ?? profileStore.profiles.first?.id ?? draftProfile.id },
                set: { newID in
                    selectedProfileID = newID
                    if let found = profileStore.profiles.first(where: { $0.id == newID }) {
                        draftProfile = found
                    }
                }
            )) {
                ForEach(profileStore.profiles) { p in
                    Text(p.name.isEmpty ? "未命名网关" : p.name).tag(p.id)
                }
            }
            .labelsHidden()
            .frame(maxWidth: .infinity)

            Button {
                let p = UniVPNProfile(name: "新网关 \(profileStore.profiles.count + 1)")
                profileStore.upsert(p)
                selectedProfileID = p.id
                draftProfile = p
                showToast("已新建")
            } label: {
                Image(systemName: "plus")
            }
            .help("新建配置")

            Button {
                saveDraftProfile()
                showToast("已保存")
            } label: {
                Image(systemName: "square.and.arrow.down")
            }
            .help("保存当前配置")

            Button {
                profileStore.delete(id: draftProfile.id)
                if let first = profileStore.profiles.first {
                    selectedProfileID = first.id
                    draftProfile = first
                }
                showToast("已删除")
            } label: {
                Image(systemName: "trash")
            }
            .help("删除当前配置")
        }
        .controlSize(.small)
    }

    private var credentialsCard: some View {
        let disabled = tunnelManager.state.isActive
        return VStack(spacing: 0) {
            labeledInputRow(icon: "tag.fill", label: "配置名称") {
                TextField("例如 公司内网", text: $draftProfile.name)
                    .textFieldStyle(.plain)
            }
            Divider().padding(.leading, 38)
            HStack(spacing: 0) {
                labeledInputRow(icon: "globe", label: "远程网关地址") {
                    TextField("vpn.company.com 或 IP", text: $draftProfile.host)
                        .textFieldStyle(.plain)
                }
                Divider().frame(height: 30)
                VStack(alignment: .leading, spacing: 2) {
                    Text("端口")
                        .font(.system(size: 10, weight: .medium))
                        .foregroundColor(.secondary)
                    TextField("443", text: $draftProfile.port)
                        .textFieldStyle(.plain)
                        .font(.system(.body, design: .monospaced))
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
                .frame(width: 92)
            }
            Divider().padding(.leading, 38)
            labeledInputRow(icon: "person.fill", label: "登录账号") {
                TextField("请输入用户名", text: $draftProfile.username)
                    .textFieldStyle(.plain)
            }
            Divider().padding(.leading, 38)
            labeledInputRow(icon: "lock.fill", label: "密码") {
                HStack(spacing: 6) {
                    if showPassword {
                        TextField("请输入密码", text: $draftProfile.password)
                            .textFieldStyle(.plain)
                    } else {
                        SecureField("请输入密码", text: $draftProfile.password)
                            .textFieldStyle(.plain)
                    }
                    Button {
                        showPassword.toggle()
                    } label: {
                        Image(systemName: showPassword ? "eye.slash" : "eye")
                            .foregroundColor(.secondary)
                            .font(.caption)
                    }
                    .buttonStyle(.borderless)
                    .help(showPassword ? "隐藏密码" : "显示密码")
                }
            }
            Divider()
            HStack {
                Toggle("记住密码（0600 权限仅存本机）", isOn: $draftProfile.rememberPassword)
                    .font(.caption)
                    .toggleStyle(.checkbox)
                Spacer()
                Text(draftProfile.testOnly ? "诊断模式" : "TUN 隧道模式")
                    .font(.caption2.weight(.medium))
                    .foregroundColor(draftProfile.testOnly ? .orange : accentColor)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background((draftProfile.testOnly ? Color.orange : accentColor).opacity(0.12))
                    .cornerRadius(6)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 9)
        }
        .disabled(disabled)
        .background(Color(nsColor: .controlBackgroundColor))
        .cornerRadius(13)
        .overlay(
            RoundedRectangle(cornerRadius: 13)
                .stroke(Color(nsColor: .separatorColor).opacity(0.55), lineWidth: 0.6)
        )
    }

    private func labeledInputRow<Content: View>(icon: String, label: String, @ViewBuilder content: () -> Content) -> some View {
        HStack(spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 13))
                .foregroundColor(.accentColor.opacity(0.85))
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(.system(size: 10, weight: .medium))
                    .foregroundColor(.secondary)
                content()
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
    }

    private var advancedCard: some View {
        DisclosureGroup(isExpanded: $showAdvanced) {
            VStack(alignment: .leading, spacing: 10) {
                Divider()
                VStack(alignment: .leading, spacing: 4) {
                    Text("运行模式")
                        .font(.caption2.weight(.medium))
                        .foregroundColor(.secondary)
                    Picker("", selection: $draftProfile.testOnly) {
                        Text("完整 VPN 隧道 (utun)").tag(false)
                        Text("仅握手诊断 (免权限)").tag(true)
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text("认证域 (Domain，可选)")
                        .font(.caption2.weight(.medium))
                        .foregroundColor(.secondary)
                    TextField("通常留空，默认使用网关地址", text: $draftProfile.domain)
                        .textFieldStyle(.roundedBorder)
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text("附加分流网段 (每行一个 IPv4 CIDR)")
                        .font(.caption2.weight(.medium))
                        .foregroundColor(.secondary)
                    TextEditor(text: $draftProfile.splitRoutesText)
                        .font(.system(.caption, design: .monospaced))
                        .frame(height: 64)
                        .padding(4)
                        .background(Color(nsColor: .textBackgroundColor))
                        .cornerRadius(6)
                        .overlay(
                            RoundedRectangle(cornerRadius: 6)
                                .stroke(Color(nsColor: .separatorColor), lineWidth: 0.5)
                        )
                }
                VStack(alignment: .leading, spacing: 6) {
                    Toggle("自动应用网关下发路由", isOn: $draftProfile.useGatewayRoutes)
                    Toggle("允许自签名网关证书", isOn: $draftProfile.allowInsecureTLS)
                    Toggle("兼容旧版 TLS (TLS 1.0/1.1)", isOn: $draftProfile.allowLegacyTLS)
                    Toggle("V1 数据包添加 8 字节零前缀", isOn: $draftProfile.useDataZeroPrefix)
                    Toggle("输出详细协议调试日志", isOn: $draftProfile.verboseProtocolLogs)
                }
                .font(.caption)

                Divider()
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("免密后台服务 (LaunchDaemon)")
                            .font(.caption.weight(.semibold))
                        Text(tunnelManager.isHelperInstalled
                             ? "运行中\(tunnelManager.helperVersion.isEmpty ? "" : " · v\(tunnelManager.helperVersion)")"
                             : "未安装（每次连接需输入管理员密码）")
                            .font(.caption2)
                            .foregroundColor(tunnelManager.isHelperInstalled ? .green : .secondary)
                    }
                    Spacer()
                    if tunnelManager.isHelperInstalled {
                        Button("更新") {
                            tunnelManager.installHelper(thenConnect: nil)
                        }
                        .controlSize(.small)
                        Button("卸载", role: .destructive) {
                            tunnelManager.uninstallHelper()
                        }
                        .controlSize(.small)
                    } else {
                        Button("安装") {
                            tunnelManager.installHelper(thenConnect: nil)
                        }
                        .controlSize(.small)
                        .buttonStyle(.borderedProminent)
                    }
                }
                .disabled(tunnelManager.isInstallingHelper)
            }
            .padding(.top, 6)
            .disabled(tunnelManager.state.isActive)
        } label: {
            HStack(spacing: 8) {
                Image(systemName: "slider.horizontal.3")
                    .foregroundColor(.secondary)
                Text("高级设置与后台服务")
                    .font(.subheadline.weight(.medium))
                Spacer()
            }
        }
        .padding(12)
        .background(Color(nsColor: .controlBackgroundColor))
        .cornerRadius(13)
        .overlay(
            RoundedRectangle(cornerRadius: 13)
                .stroke(Color(nsColor: .separatorColor).opacity(0.55), lineWidth: 0.6)
        )
    }

    private var liveLogTicker: some View {
        Button {
            activeTab = 1
        } label: {
            HStack(spacing: 8) {
                Image(systemName: "terminal")
                    .font(.caption)
                    .foregroundColor(.secondary)
                Text(tunnelManager.latestLogSummary.isEmpty ? "暂无运行日志，点击查看日志控制台" : tunnelManager.latestLogSummary)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(Color(nsColor: .controlBackgroundColor))
            .cornerRadius(10)
            .overlay(
                RoundedRectangle(cornerRadius: 10)
                    .stroke(Color(nsColor: .separatorColor).opacity(0.55), lineWidth: 0.6)
            )
        }
        .buttonStyle(.plain)
    }

    // MARK: - Logs Tab

    private var logsTabView: some View {
        VStack(spacing: 8) {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 4) {
                        if tunnelManager.logs.isEmpty {
                            Text("暂无日志")
                                .font(.caption.monospaced())
                                .foregroundColor(.secondary)
                                .padding(12)
                        } else {
                            ForEach(tunnelManager.logs) { entry in
                                HStack(alignment: .top, spacing: 8) {
                                    Text(entry.formattedTime)
                                        .foregroundColor(.secondary)
                                    Text(entry.level)
                                        .font(.system(size: 9, weight: .bold, design: .monospaced))
                                        .foregroundColor(.white)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1.5)
                                        .background(logColor(for: entry.level))
                                        .cornerRadius(4)
                                    Text(entry.message)
                                        .textSelection(.enabled)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                }
                                .font(.system(size: 11, design: .monospaced))
                                .id(entry.id)
                            }
                        }
                    }
                    .padding(10)
                }
                .background(Color(nsColor: .textBackgroundColor))
                .cornerRadius(12)
                .overlay(
                    RoundedRectangle(cornerRadius: 12)
                        .stroke(Color(nsColor: .separatorColor).opacity(0.6), lineWidth: 0.6)
                )
                .onChange(of: tunnelManager.logs.count) { _ in
                    if let last = tunnelManager.logs.last {
                        withAnimation(.easeOut(duration: 0.15)) {
                            proxy.scrollTo(last.id, anchor: .bottom)
                        }
                    }
                }
            }

            HStack {
                if !tunnelManager.certFingerprint.isEmpty {
                    Text("证书: \(tunnelManager.certFingerprint.prefix(23))…")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundColor(.secondary)
                }
                Spacer()
                Button("复制全部") {
                    tunnelManager.copyAllLogs()
                    showToast("已复制日志")
                }
                .controlSize(.small)
                .disabled(tunnelManager.logs.isEmpty)
                Button("清空日志") {
                    tunnelManager.clearLogs()
                }
                .controlSize(.small)
                .disabled(tunnelManager.logs.isEmpty)
            }
        }
        .padding(.horizontal, 16)
        .padding(.bottom, 16)
    }

    // MARK: - Helpers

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
        withAnimation { toastMessage = text }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
            withAnimation {
                if toastMessage == text { toastMessage = nil }
            }
        }
    }

    private func logColor(for level: String) -> Color {
        switch level {
        case "ERROR": return Color(red: 0.85, green: 0.24, blue: 0.24)
        case "WARN": return Color(red: 0.88, green: 0.54, blue: 0.12)
        case "DEBUG": return Color.gray
        default: return Color(red: 0.14, green: 0.48, blue: 0.90)
        }
    }
}
