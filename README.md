# ESurfingDialer-Core

ESurfingDialer 跨平台（Android / Windows / OpenWrt）共享上游仓库，面向**中国电信「天翼校园网」**（ESurfing / 天翼客户端 CCTP 认证，及可选的 H3C 网页 Portal 登录），统一维护 CCTP 加解密、协议解析、核心数据模型与跨端测试向量。

> **适用范围**：仅适用于使用天翼校园网（天翼客户端 CCTP 认证）的高校网络；网页 Portal 自动登录目前仅针对五邑大学 H3C Portal 适配。本项目为独立第三方开源实现，与中国电信及任何高校均无隶属或官方合作关系。

## 仓库内容

- `src/crypto/`：9 种 CCTP 加密算法实现（AES-CBC 双 IV、AES-ECB、3DES-CBC/ECB、SM4-CBC/ECB、ZUC-128、ModXTEA、ModXTEA-IV）及密钥表 `key_data.rs`。
- `src/protocol/`：CCTP 常量、状态机字段 `DialerState`、固定/动态 ZSM v2 会话管理 `SessionManager`、XML 报文构造与脱敏摘要、H3C Portal 解析器、链路健康基线 `link_health`（`LinkUnreachable` 判定、退避、Portal 已登录文案、portal 盲区超时）、更换公网 IP 基线 `ip_renew`（DHCP 释放重取后的结果判定与文案、30s 冷却）。
- `src/models/`：跨端共享核心数据模型（`AccountProfile` 与预设、`DialerConfig`、`DialerPhase`、`HeartbeatRecord`、`DiagnosticProbeResult`、`SessionMetadata`、`LogStore`）。
- `spec/`：跨语言单一事实源规范与黄金测试向量（供 Android Kotlin 与 Windows Rust 同步校验）：
  - `spec/protocol.json`：常量、算法 ID 表、预设账号与状态枚举。
  - `spec/test-vectors.json`：MD5、加解密往返、动态 ZSM v2 与 XML 摘要测试向量。

## 下游客户端仓库

- Windows（直接通过 Cargo 依赖 `esurfing-core`）：[ESurfingDialer-Windows](https://github.com/xiongyuanjiu-sudo/ESurfingDialer-Windows) / [Gitee](https://gitee.com/xiong-yuanjiu/ESurfingDialer-Windows)（本地路径 `../ESurfingDialer-Windows`）
- OpenWrt / ImmortalWrt（纯 Rust `musl` 多拨多腿守护进程，直接依赖 `esurfing-core`）：[ESurfingDialer-OpenWrt](https://github.com/xiongyuanjiu-sudo/ESurfingDialer-OpenWrt) / [Gitee](https://gitee.com/xiong-yuanjiu/ESurfingDialer-OpenWrt)（本地路径 `../ESurfingDialer-OpenWrt`）
- Android（当前保留 Kotlin 实现，以 `spec/` 作为协议与测试向量上游）：[ESurfingDialer-Android-HyperOS4](https://github.com/xiongyuanjiu-sudo/ESurfingDialer-Android-HyperOS4) / [Gitee](https://gitee.com/xiong-yuanjiu/esurfing-dialer-android-hyper-os4)（本地路径 `../ESurfingDialer-Android-HyperOS4`）

## 验证

```bash
cargo test
```

## 开源协议

MIT License
