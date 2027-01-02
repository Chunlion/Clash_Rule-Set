# Clash Rule-Set

[![Release](https://img.shields.io/github/v/release/Chunlion/Clash_Rule-Set?label=Release)](https://github.com/Chunlion/Clash_Rule-Set/releases/latest)

面向 Mihomo（Clash Meta）内核的分流与 DNS 防泄露配置，提供完整版与 Lite 版，以及对应的 YAML 独立配置和 JavaScript 覆写脚本。

基于 [Seven1echo/Yaml](https://github.com/Seven1echo/Yaml) 改造，部分节点管理与筛选思路参考 [AIsouler/MyClash](https://github.com/AIsouler/MyClash) 与 [HenryChiao/MIHOMO_YAMLS](https://github.com/HenryChiao/MIHOMO_YAMLS)。

## 快速开始

- **已有机场订阅**：使用 **JS 覆写脚本**，不要把 JS 当成独立配置导入。
- **需要独立配置**：使用 **YAML 配置**，导入后替换 `proxy-providers` 中的 `订阅链接` 与 `机场名`。
- **设备资源有限或节点较多**：优先选 **Lite 版**。
- 切勿公开分享已填入订阅链接或凭据的配置文件；面板默认密码为 `123456`，建议自行修改。

### 获取配置

| 版本 | 格式 | 适用场景 | Raw 链接 |
| :-- | :--: | :-- | :-- |
| 完整版 | YAML | OpenWrt / Nikki / FlClash 等独立导入（45 组） | `https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/Rule-Set_DNS-Leak.yaml` |
| 完整版 | JS | Bettbox / Clash Verge Rev 订阅覆写（45 组） | `https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/Rule-Set_DNS-Leak.js` |
| Lite 版 | YAML | 轻量独立导入（25 组） | `https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/Rule-Set_DNS-Leak_Lite.yaml` |
| Lite 版 | JS | 轻量订阅覆写（25 组） | `https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/Rule-Set_DNS-Leak_Lite.js` |

### 客户端导入

- **Bettbox**：YAML 走 `配置 → 添加配置 → URL`；JS 走 `配置 → 脚本 → 导入 → URL`。
- **Clash Verge Rev**：新建 `Script` 覆写，粘贴 JS 内容或填入远程脚本链接。
- **OpenWrt / Nikki / FlClash**：下载 YAML，替换订阅链接与机场名后导入。
- 启用后刷新规则提供者与节点测速。如果冷启动直连 GitHub 困难，可在 JS 文件顶部设置 `MIRROR_PREFIX` 为镜像前缀（默认留空直连）。

## 版本与策略分组

| 对比项 | 完整版 | Lite 版 |
| :-- | :--: | :--: |
| 策略组总数 | 45 | 25 |
| 服务策略组 | 17 | 13 |
| 地区分组 | 每区含手动 / 自动 / 故转 | 单一地区选择组 |
| 默认代理出口 | `默认故转`（隐藏，港→日→新→台→澳→韩→美→欧→其他手动） | `全局最优`（全节点 URL-Test） |
| 额外全局组 | `全局均衡`（`sticky-sessions`，手选才测速） | `稳定备用`（跨区 Fallback） |

### 分流要点

- **影音与社交**：`YouTube`（YouTube / Twitch / Spotify，侧重低延迟）与 `Streaming`（Netflix / Disney+ / Apple TV+，侧重版权解锁）分离；`Instagram` 归入 `Telegram` 海外通讯/社交组；`Emby` 仅使用公开规则源（`emby_domain` / `emby_ip`）。
- **AI 与金融**：`AI Services` 默认锁定 `家宽节点`，避免偶发抖动时静默切换 IP（若订阅不含家宽节点，请手动切至美/日/新/欧等非港澳组）；`PayPal` 与 `VoWiFi` 默认欧洲；`Crypto` 默认台湾并排除港/日/新节点。
- **国内例外与兜底**：国内域名与 AI / 游戏 / 迪士尼 / 金融上游规则集取交集优先 `DIRECT`；宽泛 `bank` 关键词仅在 `cn_domain` / `cn_ip` 之后生效并排除常见非银行词；未命中规则统一交给 `兜底流量`。

<details>
<summary>展开查看完整策略组列表</summary>

- **完整版服务组（17）**：`一键代理`、`YouTube`、`Streaming`、`GitHub`、`Google`、`AI Services`、`Emby`、`Apple`、`Telegram`、`Twitter`、`TikTok`、`Microsoft`、`PayPal`、`Crypto`、`Games`、`VoWiFi`、`兜底流量`
- **Lite 版服务组（13）**：`一键代理`、`YouTube`、`Streaming`、`Telegram`、`Emby`、`Google`、`AI Services`、`TikTok`、`PayPal`、`Crypto`、`Games`、`VoWiFi`、`兜底流量`
- **地区与特殊节点组**：香港、日本、澳门、台湾、韩国、新加坡、美国、欧洲、`家宽节点`、`其他手动` / `其他节点`（完整版各常规地区额外带自动与故转组）

</details>

## 核心参数与 DNS 机制

不建议在启用本配置的同时叠加其他 DNS 覆写脚本。

| 项目 | 当前值 | 说明 |
| :-- | :-- | :-- |
| 端口与面板 | Mixed `7893` / DNS `7874` / API `127.0.0.1:9090` | 仅监听本机回环；预置 Zashboard，默认密码 `123456` |
| 协议与连接 | `ipv6: true`、`tcp-concurrent: true`、`unified-delay: true` | TCP Keep-Alive 600s / 60s；NTP 每 30 分钟直连校时（默认不写系统时间） |
| TUN 与嗅探 | `stack: mixed`、`dns-hijack: any:53`、`strict-route: false` | 全局关闭 `override-destination` 与 `parse-pure-ip`，跳过私网、CGNAT/Tailscale 与常见远控域名 |
| 健康检查 | HTTP `204`、`empty-fallback: REJECT`、`lazy: true` | Fallback 30s / 2000ms / 1 次；URL-Test 120s / 容差 50ms / 1 次；订阅检查 600s |
| 规则源更新 | 走 `一键代理`，格式 `MRS` / `YAML` | 订阅源走 `DIRECT`；远程规则集单文件上限 8 MiB |

### DNS 分工

- **模式**：`enhanced-mode: fake-ip`（`198.18.0.1/16`、`2001:2::/64`）+ `respect-rules: true`，同时启用配置 `hosts` 与系统 `hosts`，不启用额外的 `fallback` / `fallback-filter`。
- **`default-nameserver`**：`223.5.5.5`、`119.29.29.29`（仅用于引导域名型 DoH）。
- **`proxy-server-nameserver`**：`https://dns.alidns.com/dns-query`、`https://doh.pub/dns-query`（JS 覆写会自动保留原订阅中的私有 DNS、匹配节点的 `hosts` 别名链及节点 DNS policy）。
- **`direct-nameserver`**：`https://223.5.5.5/dns-query`、`https://1.12.12.12/dns-query`。
- **`nameserver`（默认境外）**：`https://1.1.1.1/dns-query#一键代理`、`https://8.8.8.8/dns-query#一键代理`。
- **`nameserver-policy`**：
  - `rule-set:private_domain` → `dhcp://system`（本地网络解析，不叠加公网 DNS）
  - 国内直连规则集（`add_direct_domain`、`cn_domain`、`apple_cn_domain`、`microsoft_cn_domain`、`games_cn_domain`、`douyin_domain`）及 `+.ntp.org`、`+.msftconnecttest.com`、`+.msftncsi.com` → 国内纯 IP DoH
  - VoWiFi（`+.3gppnetwork.org`、`vowifi`、`vowifi_keyword`）→ `#VoWiFi` 纯 IP DoH
  - Google FCM / 预配域名（`google_fcm` 及 7 个精确域名）→ `#Google` 纯 IP DoH
- **`fake-ip-filter`**：统一使用 8 条 `rule-set:` 引用（`fakeip_filter`、`fakeip_filter_extra`、`google_fcm`、`vowifi`、`vowifi_keyword`、`cn_domain`、`private_domain`、`add_direct_domain`），手工补充项集中在 `rules/fakeip-filter-extra.yaml`。

## 常见问题

- **无法联网或部分站点超时**：检查 `7893` 端口是否冲突、是否叠加了其他 DNS 覆写；旧内核保持 `prefer-h3: false`；若本地网络不支持 IPv6，可关闭 `ipv6` 与 `dns.ipv6`。
- **AI 服务无法访问或区域组为空**：动态节点组无匹配节点时会返回 `REJECT`；若机场不含家宽节点，请将 `AI Services` 手动切至美/日/新/欧组。
- **规则源更新失败**：远程规则集通过 `一键代理` 下载，请先确保 `一键代理` 下存在可用节点再刷新规则提供者。
- **排查 DNS 泄露**：开启 TUN 后关闭浏览器内置“安全 DNS”（DoH）；要求更严格时可开启 `strict-route: true`（Windows 下可能影响 VirtualBox 等虚拟网卡），并在组策略中禁用“智能多宿主名称解析”。
- **OpenWrt 系统时间偏差**：以 root 运行 Mihomo 时，可将 `ntp.write-to-system` 改为 `true`。

## 仓库结构与维护

| 路径 | 说明 |
| :-- | :-- |
| `Rule-Set_DNS-Leak*.yaml` | 完整版与 Lite 版公开 YAML 模板（唯一手改配置源） |
| `Rule-Set_DNS-Leak*.js` | 由同名 YAML 生成的覆写脚本（仅 `BEGIN/END GENERATED` 区间自动生成） |
| `rules/*.yaml` | 自维护规则源（含公开模板引用的规则集，以及 `Crypto-custom` / `Wise` / `Direct-custom` / `Proxy-custom` / `Apple-location-reject` 等可选细粒度规则集） |
| `rules/*.mrs`、`rules/*-mihomo.yaml` | 由 `rules/*.yaml` 编译生成的 Mihomo 二进制与古典规则产物 |

本地修改规则或模板后运行以下命令同步并校验（可通过 `--mihomo` 或环境变量 `MIHOMO_PATH` 指定内核路径）：

```bash
python scripts/build_rules.py --all
python scripts/sync_js.py
python scripts/validate.py --check-mihomo
python -m unittest discover -s tests
```

## 致谢与合规

- 规则与图标来自 MetaCubeX、DustinWin、666OS、anti-AD、Koolson/Qure、lige47、Seven1echo 等公开仓库。
- 本项目仅整理公开规则与配置模板，请在当地法律法规允许范围内使用。
