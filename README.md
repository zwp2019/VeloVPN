# VeloVPN

独立的原生 macOS SSL VPN 客户端与核心引擎（`v1.2.0`），兼容 **联软科技（Leagsoft）UniVPN / 华为 SVN** 网关协议（**Legacy & V1 双代际**），使用 Swift 5.9 + SwiftUI + `Network.framework` 构建，**零第三方依赖**。

## 核心特性

- **暗色毛玻璃原生界面与菜单栏**
  - 隐藏原生标题栏与深海曜石黑底色无缝融合，动态环境光随连接状态切换颜色。
  - 中心轨道式能量核心按钮（连接脉冲波纹 + 旋转霓虹弧），已连接后展开 4 格遥测条（虚拟 IP 点击复制 / 网卡与路由数 / 时长 / 上传下载流量）。
  - 全套自定义控件：`GlassDropdown` 自定义下拉框、`NeonSegmentedControl` 滑动胶囊切换、`GlassInputField` 发光输入框、`CyberToggle` 动画开关、无默认直角焦点框。
  - 原生 CoreGraphics 矢量生成的高分辨率 `.icns` 盾牌 `V` 徽章图标（`scripts/generate_icon.swift` + `iconutil`）。
  - 顶部菜单栏快捷查看状态、一键复制虚拟 IP、断开或退出。
- **双代际协议自动识别**
  - **V1 网关**：`FirstConnect`（340B）→ `AUTH (0x01)` → `REQVIP (0x03)` → 独立数据通道 TLS（`DATA_CONNECT 0x64`）→ `0x66` IPv4 数据转发，含 `0x06`/`0x65` 双通道心跳。
  - **Legacy 网关**：自动检测 `FirstConnect` Legacy 响应，切换至 HTTPS `/netextension/netextensionlogin.html` 二进制认证（`0xF0F0F0F0`）→ 单 TLS 通道 `ACL (0x0006)`（兼容小端长度异常）→ `REQVIP (0x0003)`（解析 VIP、掩码、DNS、网关下发路由）→ `DATA (0x0002)`（自动剥离可选 2B 前缀）+ `0x0007` 心跳。
- **免密后台服务（LaunchDaemon）**
  - 一键安装常驻守护进程 `com.local.velovpn.helper`（监听 `/var/run/velovpn-helper.sock`，属组 `staff` 权限 `0660`），只需输入**一次**管理员密码，后续连接/断开全程静默无弹窗。
  - 自动兼容并迁移旧版 `UniVPNClient` 配置及 `com.local.univpn.helper` 后台服务。
  - 同时保留「仅本次输入密码」与「仅握手诊断（免管理员权限）」模式。
- **网络可靠性与安全**
  - **自动备用 DNS 解析**：系统 DNS 不可达或超时（2.5s）时，自动回退到本地默认网关 DNS 及公共 DNS（`223.5.5.5` / `119.29.29.29` / `8.8.8.8`），并保留原始域名作为 TLS SNI。
  - **小包补齐与 MTU 调优**：对 ≤40 字节 IPv4 包（如 40B 纯 TCP ACK）自动补齐 NOP 选项并重算校验和，防止被华为 SVN 网关丢弃；隧道 MTU 设为 `1300`。
  - **路由保护与自动清理**：自动添加网关 `/32` 直连保护路由，忽略全局默认路由 `0.0.0.0/0`；断开连接、UI 断开或退出时自动清理所有已添加的路由与虚拟网卡。
  - **证书指纹绑定与凭据安全**：数据/隧道通道强制校验与探测通道相同的叶证书 SHA-256 指纹；本地配置以 `0600` 权限存储，临时配置文件读取后立即删除，密码绝不出现在命令行或日志中。

## 环境要求

- macOS 13.0+
- Xcode Command Line Tools（Swift 5.9+）

## 快速开始

### 1. 构建并打包 `.app`

```bash
chmod +x scripts/build_app.sh scripts/install_helper.sh scripts/uninstall_helper.sh
./scripts/build_app.sh
```

完成后将在 `build/VeloVPN.app` 生成带签名与图标的独立应用，可直接拖入 `/Applications` 或命令行启动：

```bash
open build/VeloVPN.app
```

### 2. 登录与启用免密服务

1. 填写 **远程网关地址**、**端口**（默认 `443`）、**登录账号**、**密码**。
2. 如目标网关使用自签名证书，在 **高级** Tab 中确认开启 **允许自签名网关证书**（新建配置默认已开启）。
3. 首次连接推荐点击顶部提示条 **一键启用**（或弹窗选择「安装后台服务并连接」），仅本次授权后后续不再弹出管理员密码框。
4. 也可在终端手动安装或卸载后台服务：
   ```bash
   ./scripts/install_helper.sh
   ./scripts/uninstall_helper.sh
   ```

### 3. 运行测试

```bash
swift test
```

测试套件包含：
- `WireCodecTests`：V1/Legacy 帧编解码、340B `FirstConnect`、TLV、凭据转义、MAC 派生、小端 ACL 长度 quirk、REQVIP 固定布局解析、`PacketPadder` 校验和、`DNSResolver` 报文编解码、IPC 序列化。
- `MockGatewayIntegrationTests`：本地自签名 TLS 模拟网关端到端测试（V1 与 Legacy 双代际握手、错误密码拒登、未允许自签名时拒绝证书、小包补齐与双向 IPv4 回环）。

## 目录结构

```text
├── Package.swift
├── Sources/
│   ├── VeloVPNProtocol/    # 协议编解码、TLS 流、DNS 回退、小包补齐、核心引擎
│   ├── velovpn-core/       # utun 虚拟网卡与 --daemon / --config 核心 CLI
│   └── VeloVPN/            # 原生 SwiftUI 暗色毛玻璃界面、自定义控件、菜单栏与守护进程通信
├── Tests/
│   └── VeloVPNProtocolTests/
├── scripts/
│   ├── build_app.sh        # Release 构建、生成图标、打包与 ad-hoc 签名
│   ├── generate_icon.swift # CoreGraphics 原生 V 徽章图标生成器
│   ├── install_helper.sh   # 安装 LaunchDaemon 免密后台服务
│   └── uninstall_helper.sh # 卸载 LaunchDaemon 免密后台服务
└── LICENSE
```

## 致谢与声明

- 协议格式分析参考了开源社区的相关研究项目（如 [UniSpoke](https://github.com/NixaVulpi/UniSpoke)、[univpn-connect](https://github.com/Bruce-lhq/univpn-connect)）。
- **免责声明**：`VeloVPN` 为独立的开源客户端实现，仅用于协议学习、跨平台兼容研究及在你拥有合法授权的企业/校园网关上接入使用；与联软科技（Leagsoft）或华为技术有限公司无任何官方关联。

## License

[MIT License](LICENSE)
