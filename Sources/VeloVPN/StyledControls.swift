import SwiftUI
import VeloVPNProtocol

public enum CyberTheme {
    public static let canvas = Color(red: 0.027, green: 0.043, blue: 0.078)           // #070B14
    public static let terminalBg = Color(red: 0.020, green: 0.031, blue: 0.059)       // #05080F
    public static let cardFill = Color.white.opacity(0.048)
    public static let elevatedFill = Color.white.opacity(0.085)
    public static let hairlineTop = Color.white.opacity(0.18)
    public static let hairlineBottom = Color.white.opacity(0.04)

    public static let cyan = Color(red: 0.16, green: 0.80, blue: 0.96)                // #29CCF5
    public static let cobalt = Color(red: 0.22, green: 0.45, blue: 0.98)              // #3873FA
    public static let emerald = Color(red: 0.12, green: 0.86, blue: 0.58)             // #1FDB94
    public static let teal = Color(red: 0.06, green: 0.68, blue: 0.72)                // #0FAD B8
    public static let amber = Color(red: 0.98, green: 0.68, blue: 0.20)               // #FAAE33
    public static let crimson = Color(red: 0.96, green: 0.30, blue: 0.35)             // #F54D59

    public static let primaryGradient = LinearGradient(
        colors: [cobalt, cyan],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
    )

    public static let connectedGradient = LinearGradient(
        colors: [teal, emerald],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
    )

    public static func stateAccent(_ state: ConnectionState) -> Color {
        switch state {
        case .connected: return emerald
        case .failed: return crimson
        case .connecting, .authenticating, .requestingVIP, .openingDataChannel, .disconnecting:
            return amber
        case .disconnected: return cyan
        }
    }

    public static func stateSecondary(_ state: ConnectionState) -> Color {
        switch state {
        case .connected: return teal
        case .failed: return Color(red: 0.72, green: 0.12, blue: 0.24)
        case .connecting, .authenticating, .requestingVIP, .openingDataChannel, .disconnecting:
            return cobalt
        case .disconnected: return cobalt
        }
    }
}

public struct GlassCardModifier: ViewModifier {
    var cornerRadius: CGFloat = 14
    var fillOpacity: Double = 0.048
    var borderOpacity: Double = 1.0

    public func body(content: Content) -> some View {
        content
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(Color.white.opacity(fillOpacity))
                    .background(
                        RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                            .fill(.ultraThinMaterial)
                            .opacity(0.32)
                    )
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(
                        LinearGradient(
                            colors: [
                                CyberTheme.hairlineTop.opacity(borderOpacity),
                                CyberTheme.hairlineBottom.opacity(borderOpacity)
                            ],
                            startPoint: .top,
                            endPoint: .bottom
                        ),
                        lineWidth: 0.85
                    )
            )
    }
}

public extension View {
    func glassCard(cornerRadius: CGFloat = 14, fillOpacity: Double = 0.048, borderOpacity: Double = 1.0) -> some View {
        modifier(GlassCardModifier(cornerRadius: cornerRadius, fillOpacity: fillOpacity, borderOpacity: borderOpacity))
    }

    @ViewBuilder
    func noSystemFocusRing() -> some View {
        if #available(macOS 14.0, *) {
            self.focusEffectDisabled(true)
        } else {
            self
        }
    }
}

// MARK: - Custom Animated Pill Segmented Control

public struct NeonSegmentItem: Identifiable, Equatable {
    public let id: Int
    public let title: String
    public let icon: String?

    public init(id: Int, title: String, icon: String? = nil) {
        self.id = id
        self.title = title
        self.icon = icon
    }
}

public struct NeonSegmentedControl: View {
    @Binding var selection: Int
    let items: [NeonSegmentItem]
    var activeGradient: LinearGradient = CyberTheme.primaryGradient
    var compact: Bool = false

    @Namespace private var namespace
    @State private var hoveredID: Int?

    public init(
        selection: Binding<Int>,
        items: [NeonSegmentItem],
        activeGradient: LinearGradient = CyberTheme.primaryGradient,
        compact: Bool = false
    ) {
        self._selection = selection
        self.items = items
        self.activeGradient = activeGradient
        self.compact = compact
    }

    public var body: some View {
        HStack(spacing: 3) {
            ForEach(items) { item in
                let isSelected = selection == item.id
                let isHovered = hoveredID == item.id
                Button {
                    withAnimation(.spring(response: 0.30, dampingFraction: 0.78)) {
                        selection = item.id
                    }
                } label: {
                    HStack(spacing: 5) {
                        if let icon = item.icon {
                            Image(systemName: icon)
                                .font(.system(size: compact ? 10 : 11, weight: .semibold))
                        }
                        Text(item.title)
                            .font(.system(size: compact ? 11 : 12, weight: isSelected ? .semibold : .medium))
                            .lineLimit(1)
                    }
                    .foregroundColor(isSelected ? .white : (isHovered ? .white.opacity(0.9) : .white.opacity(0.58)))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, compact ? 6 : 7.5)
                    .background {
                        if isSelected {
                            RoundedRectangle(cornerRadius: compact ? 7 : 9, style: .continuous)
                                .fill(activeGradient)
                                .shadow(color: CyberTheme.cyan.opacity(0.32), radius: 7, y: 2)
                                .matchedGeometryEffect(id: "activeSegment", in: namespace)
                        } else if isHovered {
                            RoundedRectangle(cornerRadius: compact ? 7 : 9, style: .continuous)
                                .fill(Color.white.opacity(0.06))
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .noSystemFocusRing()
                .onHover { inside in
                    withAnimation(.easeOut(duration: 0.14)) {
                        hoveredID = inside ? item.id : (hoveredID == item.id ? nil : hoveredID)
                    }
                }
            }
        }
        .padding(3)
        .glassCard(cornerRadius: compact ? 10 : 12, fillOpacity: 0.04)
    }
}

// MARK: - Custom Glass Dropdown for Gateway Profiles

public struct GlassDropdown: View {
    let profiles: [UniVPNProfile]
    let selectedID: UUID?
    let disabled: Bool
    let onSelect: (UniVPNProfile) -> Void
    let onCreateNew: () -> Void

    @State private var isOpen = false
    @State private var isHoveringTrigger = false
    @State private var hoveredRowID: UUID?

    private var selectedProfile: UniVPNProfile? {
        if let id = selectedID, let found = profiles.first(where: { $0.id == id }) {
            return found
        }
        return profiles.first
    }

    public var body: some View {
        Button {
            guard !disabled else { return }
            isOpen.toggle()
        } label: {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .fill(CyberTheme.primaryGradient.opacity(0.22))
                        .frame(width: 26, height: 26)
                    Image(systemName: "server.rack")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(CyberTheme.cyan)
                }

                VStack(alignment: .leading, spacing: 1) {
                    Text(selectedProfile?.name.isEmpty == false ? selectedProfile!.name : "未命名网关")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundColor(.white.opacity(disabled ? 0.55 : 0.96))
                        .lineLimit(1)
                    Text(endpointText(selectedProfile))
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundColor(.white.opacity(0.45))
                        .lineLimit(1)
                }

                Spacer(minLength: 4)

                Image(systemName: "chevron.down")
                    .font(.system(size: 10, weight: .bold))
                    .foregroundColor(.white.opacity(0.55))
                    .rotationEffect(.degrees(isOpen ? 180 : 0))
                    .animation(.spring(response: 0.28, dampingFraction: 0.78), value: isOpen)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .glassCard(
                cornerRadius: 12,
                fillOpacity: isOpen ? 0.09 : (isHoveringTrigger ? 0.075 : 0.048),
                borderOpacity: isOpen ? 1.6 : 1.0
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(CyberTheme.cyan.opacity(isOpen ? 0.55 : (isHoveringTrigger ? 0.22 : 0.0)), lineWidth: 1)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .noSystemFocusRing()
        .disabled(disabled)
        .onHover { inside in
            withAnimation(.easeOut(duration: 0.14)) {
                isHoveringTrigger = inside
            }
        }
        .popover(isPresented: $isOpen, arrowEdge: .bottom) {
            VStack(spacing: 4) {
                HStack {
                    Text("已保存的网关")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(.white.opacity(0.45))
                    Spacer()
                    Text("\(profiles.count)")
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundColor(CyberTheme.cyan.opacity(0.85))
                }
                .padding(.horizontal, 10)
                .padding(.top, 6)
                .padding(.bottom, 2)

                ScrollView {
                    VStack(spacing: 3) {
                        ForEach(profiles) { profile in
                            let isSelected = profile.id == selectedProfile?.id
                            let isHovered = hoveredRowID == profile.id
                            Button {
                                onSelect(profile)
                                isOpen = false
                            } label: {
                                HStack(spacing: 10) {
                                    Circle()
                                        .fill(isSelected ? CyberTheme.cyan : Color.white.opacity(0.18))
                                        .frame(width: 6, height: 6)
                                        .shadow(color: isSelected ? CyberTheme.cyan : .clear, radius: 4)
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(profile.name.isEmpty ? "未命名网关" : profile.name)
                                            .font(.system(size: 12, weight: isSelected ? .semibold : .medium))
                                            .foregroundColor(.white.opacity(isSelected ? 1.0 : 0.86))
                                            .lineLimit(1)
                                        Text(endpointText(profile))
                                            .font(.system(size: 10, design: .monospaced))
                                            .foregroundColor(.white.opacity(0.45))
                                            .lineLimit(1)
                                    }
                                    Spacer(minLength: 8)
                                    if isSelected {
                                        Image(systemName: "checkmark")
                                            .font(.system(size: 10, weight: .bold))
                                            .foregroundColor(CyberTheme.cyan)
                                    }
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 7)
                                .background(
                                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        .fill(isSelected ? CyberTheme.cyan.opacity(0.14) : (isHovered ? Color.white.opacity(0.08) : Color.clear))
                                )
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .noSystemFocusRing()
                            .onHover { inside in
                                withAnimation(.easeOut(duration: 0.12)) {
                                    hoveredRowID = inside ? profile.id : (hoveredRowID == profile.id ? nil : hoveredRowID)
                                }
                            }
                        }
                    }
                    .padding(.horizontal, 6)
                }
                .frame(maxHeight: 210)

                Rectangle()
                    .fill(Color.white.opacity(0.08))
                    .frame(height: 1)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)

                Button {
                    isOpen = false
                    onCreateNew()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "plus.circle.fill")
                            .font(.system(size: 12))
                        Text("新建网关配置")
                            .font(.system(size: 12, weight: .semibold))
                        Spacer()
                    }
                    .foregroundColor(CyberTheme.cyan)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(CyberTheme.cyan.opacity(0.08))
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .noSystemFocusRing()
                .padding(.horizontal, 6)
                .padding(.bottom, 6)
            }
            .frame(width: 270)
            .background(
                ZStack {
                    Color(red: 0.047, green: 0.070, blue: 0.125)
                    LinearGradient(
                        colors: [Color.white.opacity(0.04), Color.clear],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                }
            )
            .preferredColorScheme(.dark)
        }
    }

    private func endpointText(_ profile: UniVPNProfile?) -> String {
        guard let p = profile else { return "未配置网关" }
        let h = p.host.trimmingCharacters(in: .whitespacesAndNewlines)
        if h.isEmpty { return "未填写地址" }
        return "\(h):\(p.port)"
    }
}

// MARK: - Custom Glass Inputs

public struct GlassInputField: View {
    let icon: String?
    let label: String
    let placeholder: String
    @Binding var text: String
    var monospace: Bool = false

    @FocusState private var isFocused: Bool

    public init(
        icon: String? = nil,
        label: String,
        placeholder: String,
        text: Binding<String>,
        monospace: Bool = false
    ) {
        self.icon = icon
        self.label = label
        self.placeholder = placeholder
        self._text = text
        self.monospace = monospace
    }

    public var body: some View {
        HStack(spacing: 10) {
            if let icon = icon {
                Image(systemName: icon)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundColor(isFocused ? CyberTheme.cyan : .white.opacity(0.45))
                    .frame(width: 18)
                    .animation(.easeOut(duration: 0.18), value: isFocused)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(.system(size: 9.5, weight: .semibold))
                    .foregroundColor(isFocused ? CyberTheme.cyan.opacity(0.9) : .white.opacity(0.42))
                    .tracking(0.3)
                TextField("", text: $text, prompt: Text(placeholder).foregroundColor(.white.opacity(0.24)))
                    .textFieldStyle(.plain)
                    .font(monospace ? .system(size: 12.5, weight: .medium, design: .monospaced) : .system(size: 12.5, weight: .medium))
                    .foregroundColor(.white.opacity(0.95))
                    .focused($isFocused)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8.5)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(isFocused ? CyberTheme.cyan.opacity(0.065) : Color.black.opacity(0.20))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(isFocused ? CyberTheme.cyan.opacity(0.65) : Color.white.opacity(0.07), lineWidth: isFocused ? 1.1 : 0.7)
        )
        .shadow(color: isFocused ? CyberTheme.cyan.opacity(0.18) : .clear, radius: 6)
        .animation(.easeOut(duration: 0.18), value: isFocused)
    }
}

public struct GlassPasswordField: View {
    let label: String
    let placeholder: String
    @Binding var text: String
    @State private var showPlain = false
    @FocusState private var isFocused: Bool

    public init(label: String, placeholder: String, text: Binding<String>) {
        self.label = label
        self.placeholder = placeholder
        self._text = text
    }

    public var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "lock.fill")
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundColor(isFocused ? CyberTheme.cyan : .white.opacity(0.45))
                .frame(width: 18)
                .animation(.easeOut(duration: 0.18), value: isFocused)

            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(.system(size: 9.5, weight: .semibold))
                    .foregroundColor(isFocused ? CyberTheme.cyan.opacity(0.9) : .white.opacity(0.42))
                    .tracking(0.3)
                Group {
                    if showPlain {
                        TextField("", text: $text, prompt: Text(placeholder).foregroundColor(.white.opacity(0.24)))
                            .focused($isFocused)
                    } else {
                        SecureField("", text: $text, prompt: Text(placeholder).foregroundColor(.white.opacity(0.24)))
                            .focused($isFocused)
                    }
                }
                .textFieldStyle(.plain)
                .font(.system(size: 12.5, weight: .medium))
                .foregroundColor(.white.opacity(0.95))
            }

            Button {
                showPlain.toggle()
            } label: {
                Image(systemName: showPlain ? "eye.slash.fill" : "eye.fill")
                    .font(.system(size: 11.5))
                    .foregroundColor(showPlain ? CyberTheme.cyan : .white.opacity(0.45))
                    .frame(width: 24, height: 24)
                    .background(Color.white.opacity(0.05))
                    .clipShape(Circle())
            }
            .buttonStyle(.plain)
            .noSystemFocusRing()
            .help(showPlain ? "隐藏密码" : "显示密码")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8.5)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(isFocused ? CyberTheme.cyan.opacity(0.065) : Color.black.opacity(0.20))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(isFocused ? CyberTheme.cyan.opacity(0.65) : Color.white.opacity(0.07), lineWidth: isFocused ? 1.1 : 0.7)
        )
        .shadow(color: isFocused ? CyberTheme.cyan.opacity(0.18) : .clear, radius: 6)
        .animation(.easeOut(duration: 0.18), value: isFocused)
    }
}

// MARK: - Custom Animated Toggle Switch

public struct CyberToggle: View {
    let title: String
    var subtitle: String? = nil
    @Binding var isOn: Bool
    var tint: Color = CyberTheme.cyan

    public init(_ title: String, subtitle: String? = nil, isOn: Binding<Bool>, tint: Color = CyberTheme.cyan) {
        self.title = title
        self.subtitle = subtitle
        self._isOn = isOn
        self.tint = tint
    }

    public var body: some View {
        Button {
            withAnimation(.spring(response: 0.28, dampingFraction: 0.74)) {
                isOn.toggle()
            }
        } label: {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 1) {
                    Text(title)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(.white.opacity(0.90))
                    if let subtitle = subtitle {
                        Text(subtitle)
                            .font(.system(size: 10))
                            .foregroundColor(.white.opacity(0.42))
                    }
                }
                Spacer(minLength: 8)
                ZStack(alignment: isOn ? .trailing : .leading) {
                    Capsule()
                        .fill(
                            isOn
                                ? LinearGradient(colors: [tint.opacity(0.85), tint], startPoint: .leading, endPoint: .trailing)
                                : LinearGradient(colors: [Color.white.opacity(0.14), Color.white.opacity(0.10)], startPoint: .leading, endPoint: .trailing)
                        )
                        .frame(width: 34, height: 19)
                        .overlay(
                            Capsule()
                                .strokeBorder(isOn ? tint.opacity(0.6) : Color.white.opacity(0.14), lineWidth: 0.6)
                        )
                        .shadow(color: isOn ? tint.opacity(0.45) : .clear, radius: 5)
                    Circle()
                        .fill(Color.white)
                        .frame(width: 14, height: 14)
                        .padding(2.5)
                        .shadow(color: Color.black.opacity(0.28), radius: 2, y: 1)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .noSystemFocusRing()
    }
}

// MARK: - Glass Icon Button

public struct GlassIconButton: View {
    let icon: String
    var helpText: String = ""
    var tint: Color = .white
    var destructive: Bool = false
    let action: () -> Void

    @State private var isHovering = false

    public init(icon: String, help: String = "", tint: Color = .white, destructive: Bool = false, action: @escaping () -> Void) {
        self.icon = icon
        self.helpText = help
        self.tint = tint
        self.destructive = destructive
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            Image(systemName: icon)
                .font(.system(size: 12, weight: .semibold))
                .foregroundColor(isHovering ? (destructive ? CyberTheme.crimson : CyberTheme.cyan) : tint.opacity(0.75))
                .frame(width: 34, height: 34)
                .glassCard(
                    cornerRadius: 10,
                    fillOpacity: isHovering ? (destructive ? 0.14 : 0.11) : 0.048,
                    borderOpacity: isHovering ? 1.4 : 1.0
                )
                .scaleEffect(isHovering ? 1.03 : 1.0)
        }
        .buttonStyle(.plain)
        .noSystemFocusRing()
        .help(helpText)
        .onHover { inside in
            withAnimation(.easeOut(duration: 0.14)) {
                isHovering = inside
            }
        }
    }
}
