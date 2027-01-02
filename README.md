<div align="center">

# 🚀 Clash Rule-Set

**面向 Mihomo（Clash Meta）的分流与 DNS 防泄露配置**

`完整 / Lite` · `YAML / JS` · `Fake-IP` · `TUN` · `Bettbox`

[![Release](https://img.shields.io/github/v/release/Chunlion/Clash_Rule-Set?label=Release&color=blue)](https://github.com/Chunlion/Clash_Rule-Set/releases/latest)
[![Mihomo](https://img.shields.io/badge/Core-Mihomo-5c7cfa)](https://github.com/MetaCubeX/mihomo)
[![DNS](https://img.shields.io/badge/DNS-Fake--IP-2f9e44)](#-dns-与防泄露)
[![Format](https://img.shields.io/badge/Format-YAML%20%2B%20JS-f08c00)](#-快速导入)

[📥 快速导入](#-快速导入) · [🧭 版本选择](#-版本选择) · [🔀 策略分组](#-策略分组) · [🔒 DNS 机制](#-dns-与防泄露) · [❓ 常见问题](#-常见问题)

</div>

> [!IMPORTANT]
> - **已有机场订阅** → 用 **JS 覆写脚本**（不要把 JS 当独立配置导入）。
> - **需要独立配置** → 用 **YAML 配置**（导入后替换 `订阅链接` 与 `机场名`）。
> - **注意隐私** → 切勿公开已填入订阅或凭据的配置；面板默认密码 `123456`，建议自行修改。

---

## 📥 快速导入

| 类型 | 🚀 完整版（45 组） | ⚡ Lite 版（25 组） |
| :-- | :--: | :--: |
| **YAML 独立配置** | [打开 Raw 链接](https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/Rule-Set_DNS-Leak.yaml) | [打开 Raw 链接](https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/Rule-Set_DNS-Leak_Lite.yaml) |
| **JS 覆写脚本** | [打开 Raw 链接](https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/Rule-Set_DNS-Leak.js) | [打开 Raw 链接](https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/Rule-Set_DNS-Leak_Lite.js) |

<details>
<summary><strong>📋 展开复制四个 Raw URL</strong></summary>

```text
# 完整版 YAML
https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/Rule-Set_DNS-Leak.yaml

# Lite 版 YAML
https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/Rule-Set_DNS-Leak_Lite.yaml

# 完整版 JS
https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/Rule-Set_DNS-Leak.js

# Lite 版 JS
https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/Rule-Set_DNS-Leak_Lite.js
```

</details>

- **Bettbox**：YAML 走 `配置 → 添加配置 → URL`；JS 走 `配置 → 脚本 → 导入 → URL`。
- **Clash Verge Rev**：新建 `Script` 覆写，粘贴 JS 或填入远程脚本链接。
- **OpenWrt / Nikki / FlClash**：下载 YAML，填好订阅信息后导入。

> [!TIP]
> 启用后刷新一次规则提供者与节点延迟即可。冷启动直连 GitHub 困难时，可在 JS 顶部填入 `MIRROR_PREFIX` 作为镜像前缀（留空默认直连）。

---

## 🧭 版本选择

| 对比项 | 🚀 完整版 | ⚡ Lite 版 |
| :-- | :--: | :--: |
| 策略组数量 | **45**（17 服务组） | **25**（13 服务组） |
| 地区分组 | 手动 + 自动 + 故转 | 单一地区选择组 |
| 默认出口 | `默认故转`（港→日→新→台→澳→韩→美→欧→其他） | `全局最优`（全节点测速） |
| 额外全局组 | `全局均衡`（手选才测速） | `稳定备用`（跨区故转） |
| 适合场景 | 需要按服务精细控流 | 节点多或设备资源有限 |

---

## 🔀 策略分组

- **🎬 影音拆分**：`YouTube`（YouTube / Twitch / Spotify，侧重低延迟）与 `Streaming`（Netflix / Disney+ / Apple TV+，侧重解锁）独立分组。
- **✈️ 社交与 Emby**：`Instagram` 归入 `Telegram` 海外通讯/社交组；`Emby` 仅使用公开上游规则源（`emby_domain` / `emby_ip`）。
- **🤖 AI 与金融风控**：`AI Services` 默认锁定 `家宽节点`（防抖动静默换 IP，无家宽时手动切非港澳组）；`PayPal` 与 `VoWiFi` 默认欧洲；`Crypto` 默认台湾并排除港/日/新节点。
- **🌏 国内优先与兜底**：国内域名与 AI / 游戏 / 迪士尼 / 金融上游规则集交集优先 `DIRECT`；剩余未命中流量统一交给 `兜底流量`。

<details>
<summary><strong>🧩 展开查看完整策略组与核心参数</strong></summary>

### 服务策略组

- **完整版（17）**：`一键代理`、`YouTube`、`Streaming`、`GitHub`、`Google`、`AI Services`、`Emby`、`Apple`、`Telegram`、`Twitter`、`TikTok`、`Microsoft`、`PayPal`、`Crypto`、`Games`、`VoWiFi`、`兜底流量`
- **Lite 版（13）**：`一键代理`、`YouTube`、`Streaming`、`Telegram`、`Emby`、`Google`、`AI Services`、`TikTok`、`PayPal`、`Crypto`、`Games`、`VoWiFi`、`兜底流量`
- **地区与节点组**：香港、日本、澳门、台湾、韩国、新加坡、美国、欧洲、`家宽节点`、`其他手动` / `其他节点`

### 关键运行参数

| 参数 | 当前值 | 说明 |
| :-- | :-- | :-- |
| 监听端口 | Mixed `7893` / DNS `7874` | 仅监听本机回环；控制面板 `127.0.0.1:9090`（Zashboard） |
| 网络与保活 | `ipv6: true` / Keep-Alive `600s / 60s` | 开启 `tcp-concurrent` 与 `unified-delay`；NTP 每 30 分钟直连校时 |
| 健康检查 | HTTP `204` / `empty-fallback: REJECT` | Fallback 30s；URL-Test 120s（容差 50ms）；订阅 600s（均为 `lazy`） |
| 规则源 | 走 `一键代理`，格式 `MRS / YAML` | 订阅源走 `DIRECT`；远程规则集单文件上限 8 MiB |

</details>

---

## 🔒 DNS 与防泄露

| 防护层 | 当前配置 | 作用 |
| :-- | :-- | :-- |
| **Fake-IP + 规则优先** | `fake-ip` + `respect-rules: true` | 境外域名经代理纯 IP DoH 解析，降低泄露与污染 |
| **国内加密解析** | 阿里 / 腾讯纯 IP DoH | 直连与国内策略域名加密解析，防 53 端口劫持 |
| **内网本地解析** | `private_domain` → `dhcp://system` | 局域网与路由器域名走本地网络解析 |
| **TUN + 保守嗅探** | `dns-hijack: any:53` + 跳过私网/远控 | 减少系统 DNS 绕行，保护 NAS、远控与 Tailscale |

> [!NOTE]
> DNS、Fake-IP 过滤与规则顺序配套设计，启用时不要叠加其他 DNS 覆写脚本。

<details>
<summary><strong>🔍 展开查看 DNS 上游与 Fake-IP 过滤明细</strong></summary>

- **`default-nameserver`**：`223.5.5.5`、`119.29.29.29`（仅用于引导域名型 DoH）
- **`proxy-server-nameserver`**：`https://dns.alidns.com/dns-query`、`https://doh.pub/dns-query`（JS 覆写自动保留原订阅私有 DNS、节点 `hosts` 别名链及节点 DNS policy）
- **`direct-nameserver`**：`https://223.5.5.5/dns-query`、`https://1.12.12.12/dns-query`
- **`nameserver`**：`https://1.1.1.1/dns-query#一键代理`、`https://8.8.8.8/dns-query#一键代理`
- **`nameserver-policy`**：
  - `private_domain` → `dhcp://system`
  - `add_direct_domain`、`cn_domain`、`apple_cn_domain`、`microsoft_cn_domain`、`games_cn_domain`、`douyin_domain` 及 `+.ntp.org` / `+.msftconnecttest.com` / `+.msftncsi.com` → 国内纯 IP DoH
  - VoWiFi（`+.3gppnetwork.org`、`vowifi`、`vowifi_keyword`）→ `#VoWiFi` 纯 IP DoH
  - Google FCM 与 7 个预配/图标域名 → `#Google` 纯 IP DoH
- **`fake-ip-filter`**：统一使用 8 条 `rule-set:` 引用（`fakeip_filter`、`fakeip_filter_extra`、`google_fcm`、`vowifi`、`vowifi_keyword`、`cn_domain`、`private_domain`、`add_direct_domain`），手工补充项集中在 `rules/fakeip-filter-extra.yaml`；Fake-IP 地址池为 `198.18.0.1/16` 与 `2001:2::/64`。

</details>

---

## ❓ 常见问题

<details>
<summary><strong>🌐 无法联网、超时或 AI 服务直接被拒</strong></summary>

- 检查 `7893` 端口是否被占用，并确认没有叠加其他 DNS 覆写脚本。
- 动态节点组为空时会返回 `REJECT`；若订阅不含家宽节点，请把 `AI Services` 手动切至美/日/新/欧等非港澳组。
- 远程规则集经 `一键代理` 下载，刷新规则前请先确保 `一键代理` 有可用节点。

</details>

<details>
<summary><strong>🧪 怀疑存在 DNS 泄露</strong></summary>

- 关闭浏览器内置“安全 DNS”（DoH）；配置默认拦截境外 UDP 443，国内与私网不受影响。
- 对防泄露要求更高时可启用 `strict-route: true`（Windows 下可能影响 VirtualBox 等虚拟网卡），并在组策略中禁用“智能多宿主名称解析”。

</details>

<details>
<summary><strong>🕒 OpenWrt 系统时间不准</strong></summary>

- 内置 NTP 默认每 30 分钟直连校时但不写系统时间；以 root 运行 Mihomo 时，将 `ntp.write-to-system` 改为 `true` 即可。

</details>

<details>
<summary><strong>🛠️ 开发者维护与规则构建</strong></summary>

- **配置源**：编辑 `Rule-Set_DNS-Leak*.yaml` 后运行 `python scripts/sync_js.py` 同步同名 JS（仅更新 `BEGIN/END GENERATED` 区块）。
- **规则源**：编辑 `rules/*.yaml`（含公开模板与可选细粒度规则集）后运行 `python scripts/build_rules.py --all` 生成 `.mrs` 与古典 YAML 产物（可通过 `--mihomo` 或 `MIHOMO_PATH` 指定内核）。
- **本地校验**：

```bash
python scripts/build_rules.py --all --check
python scripts/sync_js.py --check
python scripts/validate.py --check-mihomo
python -m unittest discover -s tests
```

</details>

---

## 🙏 致谢与合规

本项目基于 [Seven1echo/Yaml](https://github.com/Seven1echo/Yaml) 改造，参考了 [AIsouler/MyClash](https://github.com/AIsouler/MyClash) 与 [HenryChiao/MIHOMO_YAMLS](https://github.com/HenryChiao/MIHOMO_YAMLS) 的设计思路，规则与图标来自 MetaCubeX、DustinWin、666OS、anti-AD、Koolson/Qure、lige47 等公开仓库。请在当地法律法规允许范围内使用。

<div align="center">

[⬆ 返回顶部](#-clash-rule-set)

</div>
