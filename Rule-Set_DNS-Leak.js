/**
 * 名称： Rule-Set_DNS-Leak 覆写脚本
 * 说明： 基于 YAML 配置文件生成的 JS 脚本，用于 Clash Verge 等客户端的 Merge 覆写。
 */

// 可选镜像前缀，留空时保持 GitHub URL 直连。
const MIRROR_PREFIX = "";

// BEGIN GENERATED: sync_js.py
const GENERATED_CONFIG = {
  "base": {
    "mixed-port": 7893,
    "mode": "rule",
    "find-process-mode": "strict",
    "allow-lan": false,
    "bind-address": "127.0.0.1",
    "tcp-concurrent": true,
    "unified-delay": true,
    "keep-alive-idle": 600,
    "keep-alive-interval": 60,
    "log-level": "info",
    "ipv6": true,
    "external-controller": "127.0.0.1:9090",
    "external-ui": "ui",
    "external-ui-url": "https://github.com/Zephyruso/zashboard/releases/latest/download/dist-no-fonts.zip"
  },
  "secret": "123456",
  "excludeInfoFilter": "(?i)(群|返利|邀请|客服|工单|官网|网站|网址|邮箱|订阅|套餐|流量|到期|过期|剩余|重置|通知|更新|作者|频道|获取|下次|版本|官址|已用|联系|贩卖|倒卖|地址|说明|教程|关注|加入|https?://|expire|traffic|reset|subscription|remaining|used|total|email|panel|channel|author)",
  "profile": {
    "store-selected": true,
    "store-fake-ip": true
  },
  "ntp": {
    "enable": true,
    "write-to-system": false,
    "server": "time.apple.com",
    "port": 123,
    "interval": 30,
    "dialer-proxy": "DIRECT"
  },
  "tun": {
    "enable": true,
    "stack": "mixed",
    "dns-hijack": [
      "any:53",
      "tcp://any:53"
    ],
    "auto-detect-interface": true,
    "auto-route": true,
    "auto-redirect": true,
    "strict-route": false,
    "endpoint-independent-nat": true,
    "route-exclude-address-set": [
      "cn_ip"
    ]
  },
  "sniffer": {
    "enable": true,
    "override-destination": false,
    "parse-pure-ip": false,
    "force-dns-mapping": true,
    "sniff": {
      "HTTP": {
        "ports": [
          80,
          "8080-8880"
        ],
        "override-destination": true
      },
      "TLS": {
        "ports": [
          443,
          8443
        ]
      },
      "QUIC": {
        "ports": [
          443,
          8443
        ]
      }
    },
    "force-domain": [
      "+.netflix.com",
      "+.nflxvideo.net",
      "+.media.dssott.com"
    ],
    "skip-domain": [
      "+.apple.com",
      "Mijia Cloud",
      "dlg.io.mi.com",
      "+.oray.com",
      "+.sunlogin.net",
      "+.sunlogin.com",
      "+.todesk.com",
      "+.uuyc.163.com",
      "+.raylink.live",
      "+.asklink.com",
      "+.os-os.com",
      "+.ts.net"
    ],
    "skip-dst-address": [
      "127.0.0.0/8",
      "10.0.0.0/8",
      "172.16.0.0/12",
      "192.168.0.0/16",
      "169.254.0.0/16",
      "100.64.0.0/10",
      "::1/128",
      "fc00::/7",
      "fe80::/10"
    ]
  },
  "hosts": {
    "services.googleapis.cn": [
      "services.googleapis.com"
    ]
  },
  "dns": {
    "enable": true,
    "use-hosts": true,
    "use-system-hosts": true,
    "cache-algorithm": "arc",
    "listen": "127.0.0.1:7874",
    "ipv6": true,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "fake-ip-range6": "2001:2::/64",
    "fake-ip-filter-mode": "blacklist",
    "respect-rules": true,
    "prefer-h3": false,
    "fake-ip-filter": [
      "rule-set:fakeip_filter",
      "rule-set:fakeip_filter_extra",
      "rule-set:google_fcm",
      "rule-set:vowifi",
      "rule-set:vowifi_keyword",
      "rule-set:cn_domain",
      "rule-set:private_domain",
      "rule-set:add_direct_domain"
    ],
    "default-nameserver": [
      "223.5.5.5",
      "119.29.29.29"
    ],
    "proxy-server-nameserver": [
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query"
    ],
    "direct-nameserver": [
      "https://223.5.5.5/dns-query",
      "https://1.12.12.12/dns-query"
    ],
    "direct-nameserver-follow-policy": true,
    "nameserver-policy": {
      "+.3gppnetwork.org": [
        "https://1.1.1.1/dns-query#VoWiFi",
        "https://8.8.8.8/dns-query#VoWiFi"
      ],
      "rule-set:vowifi": [
        "https://1.1.1.1/dns-query#VoWiFi",
        "https://8.8.8.8/dns-query#VoWiFi"
      ],
      "rule-set:vowifi_keyword": [
        "https://1.1.1.1/dns-query#VoWiFi",
        "https://8.8.8.8/dns-query#VoWiFi"
      ],
      "rule-set:private_domain": [
        "dhcp://system"
      ],
      "rule-set:add_direct_domain": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query"
      ],
      "rule-set:cn_domain": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query"
      ],
      "rule-set:apple_cn_domain": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query"
      ],
      "rule-set:microsoft_cn_domain": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query"
      ],
      "rule-set:games_cn_domain": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query"
      ],
      "rule-set:douyin_domain": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query"
      ],
      "+.ntp.org,+.msftconnecttest.com,+.msftncsi.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query"
      ],
      "rule-set:google_fcm": [
        "https://1.1.1.1/dns-query#Google",
        "https://1.0.0.1/dns-query#Google"
      ],
      "fcm.googleapis.com,fcm-xmpp.googleapis.com,iid.googleapis.com,firebaseinstallations.googleapis.com,device-provisioning.googleapis.com,android.apis.google.com,lh3.googleusercontent.com": [
        "https://1.1.1.1/dns-query#Google",
        "https://1.0.0.1/dns-query#Google"
      ]
    },
    "nameserver": [
      "https://1.1.1.1/dns-query#一键代理",
      "https://8.8.8.8/dns-query#一键代理"
    ]
  },
  "proxy-groups": [
    {
      "name": "一键代理",
      "type": "select",
      "default-selected": "默认故转",
      "proxies": [
        "默认故转",
        "香港故转",
        "全局均衡",
        "家宽节点",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "美国手动",
        "欧洲手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动"
      ],
      "icon": "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Rocket.png"
    },
    {
      "type": "select",
      "default-selected": "一键代理",
      "proxies": [
        "一键代理",
        "全局均衡",
        "家宽节点",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "美国手动",
        "欧洲手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "香港故转",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动"
      ],
      "name": "YouTube",
      "icon": "https://raw.githubusercontent.com/Chunlion/Clash-Icons/main/YouTube.png"
    },
    {
      "type": "select",
      "default-selected": "一键代理",
      "proxies": [
        "一键代理",
        "全局均衡",
        "家宽节点",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "美国手动",
        "欧洲手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "香港故转",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动"
      ],
      "name": "Streaming",
      "icon": "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Netflix.png"
    },
    {
      "type": "select",
      "default-selected": "一键代理",
      "proxies": [
        "一键代理",
        "全局均衡",
        "家宽节点",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "美国手动",
        "欧洲手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "香港故转",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动"
      ],
      "name": "GitHub",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/04ProxySoft/github(1).png"
    },
    {
      "type": "select",
      "default-selected": "一键代理",
      "proxies": [
        "一键代理",
        "全局均衡",
        "家宽节点",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "美国手动",
        "欧洲手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "香港故转",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动"
      ],
      "name": "Google",
      "icon": "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Google_Search.png"
    },
    {
      "type": "select",
      "default-selected": "家宽节点",
      "proxies": [
        "家宽节点",
        "美国手动",
        "一键代理",
        "全局均衡",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "欧洲手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "香港故转",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动"
      ],
      "name": "AI Services",
      "icon": "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/AI.png"
    },
    {
      "type": "select",
      "default-selected": "一键代理",
      "proxies": [
        "一键代理",
        "全局均衡",
        "家宽节点",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "美国手动",
        "欧洲手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "香港故转",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动",
        "DIRECT"
      ],
      "name": "Emby",
      "icon": "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Emby.png"
    },
    {
      "type": "select",
      "default-selected": "一键代理",
      "proxies": [
        "一键代理",
        "全局均衡",
        "家宽节点",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "美国手动",
        "欧洲手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "香港故转",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动"
      ],
      "name": "Apple",
      "icon": "https://raw.githubusercontent.com/Seven1echo/Yaml/main/icons/Apple.png"
    },
    {
      "type": "select",
      "default-selected": "一键代理",
      "proxies": [
        "一键代理",
        "全局均衡",
        "家宽节点",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "美国手动",
        "欧洲手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "香港故转",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动"
      ],
      "name": "Telegram",
      "icon": "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Telegram.png"
    },
    {
      "type": "select",
      "default-selected": "一键代理",
      "proxies": [
        "一键代理",
        "全局均衡",
        "家宽节点",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "美国手动",
        "欧洲手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "香港故转",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动"
      ],
      "name": "Twitter",
      "icon": "https://raw.githubusercontent.com/Seven1echo/Yaml/main/icons/Twitter.png"
    },
    {
      "type": "select",
      "default-selected": "一键代理",
      "proxies": [
        "一键代理",
        "全局均衡",
        "家宽节点",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "美国手动",
        "欧洲手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "香港故转",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动"
      ],
      "name": "TikTok",
      "icon": "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/TikTok.png"
    },
    {
      "type": "select",
      "default-selected": "一键代理",
      "proxies": [
        "一键代理",
        "全局均衡",
        "家宽节点",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "美国手动",
        "欧洲手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "香港故转",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动"
      ],
      "name": "Microsoft",
      "icon": "https://raw.githubusercontent.com/Seven1echo/Yaml/main/icons/Microsoft.png"
    },
    {
      "type": "select",
      "default-selected": "欧洲手动",
      "proxies": [
        "欧洲手动",
        "一键代理",
        "全局均衡",
        "家宽节点",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "美国手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "香港故转",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动",
        "DIRECT"
      ],
      "name": "PayPal",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/04ProxySoft/paypal(2).png"
    },
    {
      "type": "select",
      "default-selected": "台湾手动",
      "proxies": [
        "台湾手动",
        "一键代理",
        "全局均衡",
        "家宽节点",
        "澳门手动",
        "韩国手动",
        "美国手动",
        "欧洲手动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "美国自动",
        "欧洲自动",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "美国故转",
        "欧洲故转",
        "其他手动",
        "DIRECT"
      ],
      "name": "Crypto",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/04ProxySoft/Bitcoin.png"
    },
    {
      "type": "select",
      "default-selected": "一键代理",
      "proxies": [
        "一键代理",
        "全局均衡",
        "家宽节点",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "美国手动",
        "欧洲手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "香港故转",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动",
        "DIRECT"
      ],
      "name": "Games",
      "icon": "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Game.png"
    },
    {
      "type": "select",
      "default-selected": "欧洲手动",
      "proxies": [
        "欧洲手动",
        "美国手动",
        "一键代理",
        "其他手动"
      ],
      "name": "VoWiFi",
      "icon": "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/WiFi.png"
    },
    {
      "type": "select",
      "default-selected": "一键代理",
      "proxies": [
        "一键代理",
        "全局均衡",
        "家宽节点",
        "香港手动",
        "日本手动",
        "澳门手动",
        "台湾手动",
        "韩国手动",
        "新加坡手动",
        "美国手动",
        "欧洲手动",
        "香港自动",
        "日本自动",
        "澳门自动",
        "台湾自动",
        "韩国自动",
        "新加坡自动",
        "美国自动",
        "欧洲自动",
        "香港故转",
        "日本故转",
        "澳门故转",
        "台湾故转",
        "韩国故转",
        "新加坡故转",
        "美国故转",
        "欧洲故转",
        "其他手动"
      ],
      "name": "兜底流量",
      "icon": "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Final.png"
    },
    {
      "type": "load-balance",
      "strategy": "sticky-sessions",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 180,
      "lazy": true,
      "timeout": 2000,
      "max-failed-times": 2,
      "hidden": true,
      "include-all": true,
      "exclude-type": "direct",
      "name": "全局均衡"
    },
    {
      "type": "fallback",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 30,
      "lazy": true,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "name": "默认故转",
      "proxies": [
        "香港故转",
        "日本故转",
        "新加坡故转",
        "台湾故转",
        "澳门故转",
        "韩国故转",
        "美国故转",
        "欧洲故转",
        "其他手动"
      ]
    },
    {
      "type": "select",
      "empty-fallback": "REJECT",
      "include-all": true,
      "exclude-type": "direct",
      "name": "家宽节点",
      "filter": "^(?i)(?=.*(家宽|家寬|🏠|家庭宽带|家庭寬頻|家用|居家|家庭网络|家庭網絡|\\bFTTP\\b|\\bDSL\\b|\\bHome[-_ ]?(?:IP|ISP|Net)\\b|宽带|寬頻|住宅|民宅|商宽|商寬|\\bResident(?:ial)?\\b|\\bHome\\b|\\bISP\\b|\\bBroadband\\b|\\bFTTH\\b)).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/05icon/home.png"
    },
    {
      "type": "fallback",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 30,
      "lazy": true,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "name": "香港故转",
      "proxies": [
        "香港手动",
        "香港自动"
      ],
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Hongkong(3).png"
    },
    {
      "type": "select",
      "empty-fallback": "REJECT",
      "include-all": true,
      "exclude-type": "direct",
      "name": "香港手动",
      "filter": "^(?i)(?=[^·]*(香港|九龙|九龍|荃湾|荃灣|🇭🇰|(?<![a-z])HK(?![a-z])|Hong[\\s_-]?Kong|Kowloon|(?<![a-z])(?:HKG|HKT|HKBN|HKIX|HGC|PCCW|CMHK)(?![a-z])|新界|尖沙咀|将军澳|將軍澳|沙田|Tsim\\s?Sha\\s?Tsui|(?<![a-z])(?:SmarTone)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Hongkong(3).png"
    },
    {
      "type": "url-test",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 120,
      "lazy": true,
      "tolerance": 50,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "include-all": true,
      "exclude-type": "direct",
      "name": "香港自动",
      "filter": "^(?i)(?=[^·]*(香港|九龙|九龍|荃湾|荃灣|🇭🇰|(?<![a-z])HK(?![a-z])|Hong[\\s_-]?Kong|Kowloon|(?<![a-z])(?:HKG|HKT|HKBN|HKIX|HGC|PCCW|CMHK)(?![a-z])|新界|尖沙咀|将军澳|將軍澳|沙田|Tsim\\s?Sha\\s?Tsui|(?<![a-z])(?:SmarTone)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Hongkong(3).png"
    },
    {
      "type": "fallback",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 30,
      "lazy": true,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "name": "日本故转",
      "proxies": [
        "日本手动",
        "日本自动"
      ],
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Japan(2).png"
    },
    {
      "type": "select",
      "empty-fallback": "REJECT",
      "include-all": true,
      "exclude-type": "direct",
      "name": "日本手动",
      "filter": "^(?i)(?=[^·]*(日本|东京|東京|大阪|京都|横滨|橫濱|札幌|名古屋|福冈|福岡|冲绳|沖繩|🇯🇵|(?<![a-z])(?:JP|JPN)(?![a-z])|Japan|Tokyo|Osaka|Kyoto|Yokohama|Sapporo|Nagoya|Fukuoka|Okinawa|(?<![a-z])(?:TYO|OSA|NRT|HND|KIX|ITM|CTS|FUK|NGO|OKA)(?![a-z])|神户|神戶|神戸|仙台|埼玉|千叶|千葉|Kobe|Sendai|Saitama|Chiba|Hiroshima|(?<![a-z])(?:NTT|SoftBank|IIJ|KDDI)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Japan(2).png"
    },
    {
      "type": "url-test",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 120,
      "lazy": true,
      "tolerance": 50,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "include-all": true,
      "exclude-type": "direct",
      "name": "日本自动",
      "filter": "^(?i)(?=[^·]*(日本|东京|東京|大阪|京都|横滨|橫濱|札幌|名古屋|福冈|福岡|冲绳|沖繩|🇯🇵|(?<![a-z])(?:JP|JPN)(?![a-z])|Japan|Tokyo|Osaka|Kyoto|Yokohama|Sapporo|Nagoya|Fukuoka|Okinawa|(?<![a-z])(?:TYO|OSA|NRT|HND|KIX|ITM|CTS|FUK|NGO|OKA)(?![a-z])|神户|神戶|神戸|仙台|埼玉|千叶|千葉|Kobe|Sendai|Saitama|Chiba|Hiroshima|(?<![a-z])(?:NTT|SoftBank|IIJ|KDDI)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Japan(2).png"
    },
    {
      "type": "fallback",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 30,
      "lazy": true,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "name": "澳门故转",
      "proxies": [
        "澳门手动",
        "澳门自动"
      ],
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Macao.png"
    },
    {
      "type": "select",
      "empty-fallback": "REJECT",
      "include-all": true,
      "exclude-type": "direct",
      "name": "澳门手动",
      "filter": "^(?i)(?=[^·]*(澳门|澳門|🇲🇴|(?<![a-z])(?:MO|MFM)(?![a-z])|Macao|Macau|Taipa|(?<![a-z])CTM(?![a-z])|路环|路環|路氹|氹仔|Coloane|Cotai)).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Macao.png"
    },
    {
      "type": "url-test",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 120,
      "lazy": true,
      "tolerance": 50,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "include-all": true,
      "exclude-type": "direct",
      "name": "澳门自动",
      "filter": "^(?i)(?=[^·]*(澳门|澳門|🇲🇴|(?<![a-z])(?:MO|MFM)(?![a-z])|Macao|Macau|Taipa|(?<![a-z])CTM(?![a-z])|路环|路環|路氹|氹仔|Coloane|Cotai)).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Macao.png"
    },
    {
      "type": "fallback",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 30,
      "lazy": true,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "name": "台湾故转",
      "proxies": [
        "台湾手动",
        "台湾自动"
      ],
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/taiwan(4).png"
    },
    {
      "type": "select",
      "empty-fallback": "REJECT",
      "include-all": true,
      "exclude-type": "direct",
      "name": "台湾手动",
      "filter": "^(?i)(?=[^·]*(台湾|台灣|臺灣|台北|新北|桃园|桃園|台中|臺中|台南|臺南|高雄|新竹|🇹🇼|(?<![a-z])(?:TW|TWN|TPE|TSA|KHH|RMQ)(?![a-z])|Taiwan|Taipei|Kaohsiung|Taichung|Taoyuan|Hsinchu|(?<![a-z])(?:HiNet|CHT)(?![a-z])|基隆|彰化|屏东|屏東|中华电信|中華電信|Keelung|Pingtung|Changhua|(?<![a-z])(?:Chunghwa)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/taiwan(4).png"
    },
    {
      "type": "url-test",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 120,
      "lazy": true,
      "tolerance": 50,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "include-all": true,
      "exclude-type": "direct",
      "name": "台湾自动",
      "filter": "^(?i)(?=[^·]*(台湾|台灣|臺灣|台北|新北|桃园|桃園|台中|臺中|台南|臺南|高雄|新竹|🇹🇼|(?<![a-z])(?:TW|TWN|TPE|TSA|KHH|RMQ)(?![a-z])|Taiwan|Taipei|Kaohsiung|Taichung|Taoyuan|Hsinchu|(?<![a-z])(?:HiNet|CHT)(?![a-z])|基隆|彰化|屏东|屏東|中华电信|中華電信|Keelung|Pingtung|Changhua|(?<![a-z])(?:Chunghwa)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/taiwan(4).png"
    },
    {
      "type": "fallback",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 30,
      "lazy": true,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "name": "韩国故转",
      "proxies": [
        "韩国手动",
        "韩国自动"
      ],
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Korea(2).png"
    },
    {
      "type": "select",
      "empty-fallback": "REJECT",
      "include-all": true,
      "exclude-type": "direct",
      "name": "韩国手动",
      "filter": "^(?i)(?=[^·]*(韩国|韓國|南韩|南韓|首尔|首爾|釜山|仁川|济州|濟州|🇰🇷|(?<![a-z])(?:KR|KOR)(?![a-z])|Korea|Seoul|Busan|Incheon|Jeju|Chuncheon|(?<![a-z])(?:SEL|ICN|GMP|PUS)(?![a-z])|大邱|大田|Daegu|Daejeon|Ulsan|(?<![a-z])(?:SKT|LG\\s?U\\+)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Korea(2).png"
    },
    {
      "type": "url-test",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 120,
      "lazy": true,
      "tolerance": 50,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "include-all": true,
      "exclude-type": "direct",
      "name": "韩国自动",
      "filter": "^(?i)(?=[^·]*(韩国|韓國|南韩|南韓|首尔|首爾|釜山|仁川|济州|濟州|🇰🇷|(?<![a-z])(?:KR|KOR)(?![a-z])|Korea|Seoul|Busan|Incheon|Jeju|Chuncheon|(?<![a-z])(?:SEL|ICN|GMP|PUS)(?![a-z])|大邱|大田|Daegu|Daejeon|Ulsan|(?<![a-z])(?:SKT|LG\\s?U\\+)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Korea(2).png"
    },
    {
      "type": "fallback",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 30,
      "lazy": true,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "name": "新加坡故转",
      "proxies": [
        "新加坡手动",
        "新加坡自动"
      ],
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/singapore.png"
    },
    {
      "type": "select",
      "empty-fallback": "REJECT",
      "include-all": true,
      "exclude-type": "direct",
      "name": "新加坡手动",
      "filter": "^(?i)(?=[^·]*(新加坡|狮城|獅城|🇸🇬|(?<![a-z])(?:SG|SGP)(?![a-z])|Singapore|Changi|Jurong|(?<![a-z])(?:SIN|XSP)(?![a-z])|兀兰|兀蘭|实龙岗|實龍崗|Woodlands|Tampines|(?<![a-z])(?:Singtel|StarHub)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/singapore.png"
    },
    {
      "type": "url-test",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 120,
      "lazy": true,
      "tolerance": 50,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "include-all": true,
      "exclude-type": "direct",
      "name": "新加坡自动",
      "filter": "^(?i)(?=[^·]*(新加坡|狮城|獅城|🇸🇬|(?<![a-z])(?:SG|SGP)(?![a-z])|Singapore|Changi|Jurong|(?<![a-z])(?:SIN|XSP)(?![a-z])|兀兰|兀蘭|实龙岗|實龍崗|Woodlands|Tampines|(?<![a-z])(?:Singtel|StarHub)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/singapore.png"
    },
    {
      "type": "fallback",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 30,
      "lazy": true,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "name": "美国故转",
      "proxies": [
        "美国手动",
        "美国自动"
      ],
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/US(2).png"
    },
    {
      "type": "select",
      "empty-fallback": "REJECT",
      "include-all": true,
      "exclude-type": "direct",
      "name": "美国手动",
      "filter": "^(?i)(?=[^·]*(美国|美國|纽约|紐約|洛杉矶|洛杉磯|圣何塞|聖何塞|旧金山|舊金山|西雅图|西雅圖|芝加哥|达拉斯|達拉斯|亚特兰大|亞特蘭大|迈阿密|邁阿密|凤凰城|鳳凰城|硅谷|矽谷|华盛顿|華盛頓|🇺🇸|(?<![a-z])(?:US|USA|NA)(?![a-z])|United\\s?States|America|U\\.S\\.A?\\.?|New\\s?York|Los\\s?Angeles|San\\s?Jose|San\\s?Francisco|Seattle|Chicago|Dallas|Atlanta|Miami|Phoenix|Ashburn|Silicon\\s?Valley|Las\\s?Vegas|Denver|Boston|Houston|Washington|(?<![a-z])(?:NYC|SJC|JFK|EWR|LAX|ORD|ATL|DFW|SFO|MIA|SEA|IAD|DCA|PHX|LAS|DEN|BOS|IAH|SLC)(?![a-z])|俄勒冈|俄勒岡|圣克拉拉|聖克拉拉|弗里蒙特|波特兰|波特蘭|盐湖城|鹽湖城|新泽西|新澤西|弗吉尼亚|弗吉尼亞|Oregon|Santa\\s?Clara|Fremont|Portland|Salt\\s?Lake\\s?City|New\\s?Jersey|Virginia|(?<![a-z])(?:PDX|HNL|MSP|DTW|CLT)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/US(2).png"
    },
    {
      "type": "url-test",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 120,
      "lazy": true,
      "tolerance": 50,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "include-all": true,
      "exclude-type": "direct",
      "name": "美国自动",
      "filter": "^(?i)(?=[^·]*(美国|美國|纽约|紐約|洛杉矶|洛杉磯|圣何塞|聖何塞|旧金山|舊金山|西雅图|西雅圖|芝加哥|达拉斯|達拉斯|亚特兰大|亞特蘭大|迈阿密|邁阿密|凤凰城|鳳凰城|硅谷|矽谷|华盛顿|華盛頓|🇺🇸|(?<![a-z])(?:US|USA|NA)(?![a-z])|United\\s?States|America|U\\.S\\.A?\\.?|New\\s?York|Los\\s?Angeles|San\\s?Jose|San\\s?Francisco|Seattle|Chicago|Dallas|Atlanta|Miami|Phoenix|Ashburn|Silicon\\s?Valley|Las\\s?Vegas|Denver|Boston|Houston|Washington|(?<![a-z])(?:NYC|SJC|JFK|EWR|LAX|ORD|ATL|DFW|SFO|MIA|SEA|IAD|DCA|PHX|LAS|DEN|BOS|IAH|SLC)(?![a-z])|俄勒冈|俄勒岡|圣克拉拉|聖克拉拉|弗里蒙特|波特兰|波特蘭|盐湖城|鹽湖城|新泽西|新澤西|弗吉尼亚|弗吉尼亞|Oregon|Santa\\s?Clara|Fremont|Portland|Salt\\s?Lake\\s?City|New\\s?Jersey|Virginia|(?<![a-z])(?:PDX|HNL|MSP|DTW|CLT)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/US(2).png"
    },
    {
      "type": "fallback",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 30,
      "lazy": true,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "name": "欧洲故转",
      "proxies": [
        "欧洲手动",
        "欧洲自动"
      ],
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/EuropeanUnion(2).png"
    },
    {
      "type": "select",
      "empty-fallback": "REJECT",
      "include-all": true,
      "exclude-type": "direct",
      "name": "欧洲手动",
      "filter": "^(?i)(?=[^·]*(欧洲|歐洲|Europe|奥地利(?:共和国)?|Austria|比利时|比利時|Belgium|保加利亚|保加利亞|Bulgaria|克罗地亚|克羅地亞|Croatia|塞浦路斯|Cyprus|捷克|Czech(?:ia)?|丹麦|丹麥|Denmark|爱沙尼亚|愛沙尼亞|Estonia|芬兰|芬蘭|Finland|法国|法國|France|德国|德國|Germany|希腊|希臘|Greece|匈牙利|Hungary|爱尔兰|愛爾蘭|Ireland|意大利|義大利|Italy|拉脱维亚|拉脫維亞|Latvia|立陶宛|Lithuania|卢森堡|盧森堡|Luxembourg|马耳他|馬耳他|Malta|荷兰|荷蘭|Netherlands|波兰|波蘭|Poland|葡萄牙|Portugal|罗马尼亚|羅馬尼亞|Romania|斯洛伐克|Slovakia|斯洛文尼亚|斯洛維尼亞|Slovenia|西班牙|Spain|瑞典|Sweden|英国|英國|United\\s?Kingdom|Britain|England|Scotland|瑞士|Switzerland|挪威|Norway|冰岛|冰島|Iceland|(?<![a-z])(?:EU|EUR|UK|(?<!\\d)(?<!\\d\\s)GB|GBR|DE|DEU|FR|FRA|NL|NLD|ES|ESP|CH|CHE|PL|POL|CZ|CZE|DK|DNK|FI|FIN|IE|IRL|PT|PRT|GR|GRC|HU|HUN|RO|ROU|LU|LUX|BG|BGR|HR|HRV|EE|EST|LV|LVA|LT|LTU|SK|SVK|SI|SVN|CY|CYP|AT(?!&)|BE|IT|SE|(?!(?-i:No)\\s*\\d)NO(?!\\.\\s*\\d)|IS|MT|MLT|AUT|BEL|ITA|SWE|NOR|ISL|MLA)(?![a-z])|London|Manchester|Frankfurt|Berlin|Munich|Paris|Amsterdam|Madrid|Barcelona|Rome|Milan|Vienna|Zurich|Geneva|Dublin|Brussels|Warsaw|Prague|Stockholm|Oslo|Helsinki|Copenhagen|Lisbon|Athens|Budapest|Bucharest|伦敦|倫敦|曼彻斯特|法兰克福|法蘭克福|柏林|慕尼黑|巴黎|阿姆斯特丹|马德里|馬德里|巴塞罗那|巴塞隆納|罗马|羅馬|米兰|米蘭|维也纳|維也納|苏黎世|蘇黎世|日内瓦|都柏林|布鲁塞尔|布魯塞爾|华沙|華沙|布拉格|斯德哥尔摩|奥斯陆|奧斯陸|赫尔辛基|哥本哈根|里斯本|雅典|布达佩斯|布加勒斯特|(?<![a-z])(?:LON|LHR|LGW|MAN|CDG|ORY|MUC|BER|AMS|MAD|BCN|FCO|MXP|VIE|ZRH|GVA|DUB|BRU|WAW|PRG|ARN|OSL|HEL|CPH|LIS|ATH|BUD|OTP)(?![a-z])|🇪🇺|🇬🇧|🇩🇪|🇫🇷|🇳🇱|🇪🇸|🇮🇹|🇵🇱|🇸🇪|🇨🇭|🇦🇹|🇧🇪|🇧🇬|🇭🇷|🇨🇾|🇨🇿|🇩🇰|🇪🇪|🇫🇮|🇬🇷|🇭🇺|🇮🇪|🇱🇻|🇱🇹|🇱🇺|🇲🇹|🇵🇹|🇷🇴|🇸🇰|🇸🇮|🇳🇴|🇮🇸|塞尔维亚|塞爾維亞|摩尔多瓦|摩爾多瓦|爱丁堡|愛丁堡|伯明翰|汉堡|漢堡|杜塞尔多夫|杜塞爾多夫|里昂|马赛|馬賽|鹿特丹|Serbia|Moldova|Edinburgh|Birmingham|Hamburg|D[üu]sseldorf|Lyon|Marseille|Rotterdam|🇷🇸|🇲🇩|(?<![a-z])(?:RS|SRB|MD|MDA|EDI|BHX|HAM|DUS|LYS|RTM)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/EuropeanUnion(2).png"
    },
    {
      "type": "url-test",
      "empty-fallback": "REJECT",
      "expected-status": 204,
      "url": "https://www.google.com/generate_204",
      "interval": 120,
      "lazy": true,
      "tolerance": 50,
      "timeout": 2000,
      "max-failed-times": 1,
      "hidden": true,
      "include-all": true,
      "exclude-type": "direct",
      "name": "欧洲自动",
      "filter": "^(?i)(?=[^·]*(欧洲|歐洲|Europe|奥地利(?:共和国)?|Austria|比利时|比利時|Belgium|保加利亚|保加利亞|Bulgaria|克罗地亚|克羅地亞|Croatia|塞浦路斯|Cyprus|捷克|Czech(?:ia)?|丹麦|丹麥|Denmark|爱沙尼亚|愛沙尼亞|Estonia|芬兰|芬蘭|Finland|法国|法國|France|德国|德國|Germany|希腊|希臘|Greece|匈牙利|Hungary|爱尔兰|愛爾蘭|Ireland|意大利|義大利|Italy|拉脱维亚|拉脫維亞|Latvia|立陶宛|Lithuania|卢森堡|盧森堡|Luxembourg|马耳他|馬耳他|Malta|荷兰|荷蘭|Netherlands|波兰|波蘭|Poland|葡萄牙|Portugal|罗马尼亚|羅馬尼亞|Romania|斯洛伐克|Slovakia|斯洛文尼亚|斯洛維尼亞|Slovenia|西班牙|Spain|瑞典|Sweden|英国|英國|United\\s?Kingdom|Britain|England|Scotland|瑞士|Switzerland|挪威|Norway|冰岛|冰島|Iceland|(?<![a-z])(?:EU|EUR|UK|(?<!\\d)(?<!\\d\\s)GB|GBR|DE|DEU|FR|FRA|NL|NLD|ES|ESP|CH|CHE|PL|POL|CZ|CZE|DK|DNK|FI|FIN|IE|IRL|PT|PRT|GR|GRC|HU|HUN|RO|ROU|LU|LUX|BG|BGR|HR|HRV|EE|EST|LV|LVA|LT|LTU|SK|SVK|SI|SVN|CY|CYP|AT(?!&)|BE|IT|SE|(?!(?-i:No)\\s*\\d)NO(?!\\.\\s*\\d)|IS|MT|MLT|AUT|BEL|ITA|SWE|NOR|ISL|MLA)(?![a-z])|London|Manchester|Frankfurt|Berlin|Munich|Paris|Amsterdam|Madrid|Barcelona|Rome|Milan|Vienna|Zurich|Geneva|Dublin|Brussels|Warsaw|Prague|Stockholm|Oslo|Helsinki|Copenhagen|Lisbon|Athens|Budapest|Bucharest|伦敦|倫敦|曼彻斯特|法兰克福|法蘭克福|柏林|慕尼黑|巴黎|阿姆斯特丹|马德里|馬德里|巴塞罗那|巴塞隆納|罗马|羅馬|米兰|米蘭|维也纳|維也納|苏黎世|蘇黎世|日内瓦|都柏林|布鲁塞尔|布魯塞爾|华沙|華沙|布拉格|斯德哥尔摩|奥斯陆|奧斯陸|赫尔辛基|哥本哈根|里斯本|雅典|布达佩斯|布加勒斯特|(?<![a-z])(?:LON|LHR|LGW|MAN|CDG|ORY|MUC|BER|AMS|MAD|BCN|FCO|MXP|VIE|ZRH|GVA|DUB|BRU|WAW|PRG|ARN|OSL|HEL|CPH|LIS|ATH|BUD|OTP)(?![a-z])|🇪🇺|🇬🇧|🇩🇪|🇫🇷|🇳🇱|🇪🇸|🇮🇹|🇵🇱|🇸🇪|🇨🇭|🇦🇹|🇧🇪|🇧🇬|🇭🇷|🇨🇾|🇨🇿|🇩🇰|🇪🇪|🇫🇮|🇬🇷|🇭🇺|🇮🇪|🇱🇻|🇱🇹|🇱🇺|🇲🇹|🇵🇹|🇷🇴|🇸🇰|🇸🇮|🇳🇴|🇮🇸|塞尔维亚|塞爾維亞|摩尔多瓦|摩爾多瓦|爱丁堡|愛丁堡|伯明翰|汉堡|漢堡|杜塞尔多夫|杜塞爾多夫|里昂|马赛|馬賽|鹿特丹|Serbia|Moldova|Edinburgh|Birmingham|Hamburg|D[üu]sseldorf|Lyon|Marseille|Rotterdam|🇷🇸|🇲🇩|(?<![a-z])(?:RS|SRB|MD|MDA|EDI|BHX|HAM|DUS|LYS|RTM)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/EuropeanUnion(2).png"
    },
    {
      "type": "select",
      "empty-fallback": "REJECT",
      "include-all": true,
      "exclude-type": "direct",
      "name": "其他手动",
      "filter": "^(?i)(?![^·]*(DIRECT|直接连接|香港|九龙|九龍|荃湾|荃灣|🇭🇰|(?<![a-z])HK(?![a-z])|Hong[\\s_-]?Kong|Kowloon|(?<![a-z])(?:HKG|HKT|HKBN|HKIX|HGC|PCCW|CMHK)(?![a-z])|新界|尖沙咀|将军澳|將軍澳|沙田|Tsim\\s?Sha\\s?Tsui|(?<![a-z])(?:SmarTone)(?![a-z])|澳门|澳門|🇲🇴|(?<![a-z])(?:MO|MFM)(?![a-z])|Macao|Macau|Taipa|(?<![a-z])CTM(?![a-z])|路环|路環|路氹|氹仔|Coloane|Cotai|台湾|台灣|臺灣|台北|新北|桃园|桃園|台中|臺中|台南|臺南|高雄|新竹|🇹🇼|(?<![a-z])(?:TW|TWN|TPE|TSA|KHH|RMQ)(?![a-z])|Taiwan|Taipei|Kaohsiung|Taichung|Taoyuan|Hsinchu|(?<![a-z])(?:HiNet|CHT)(?![a-z])|基隆|彰化|屏东|屏東|中华电信|中華電信|Keelung|Pingtung|Changhua|(?<![a-z])(?:Chunghwa)(?![a-z])|日本|东京|東京|大阪|京都|横滨|橫濱|札幌|名古屋|福冈|福岡|冲绳|沖繩|🇯🇵|(?<![a-z])(?:JP|JPN)(?![a-z])|Japan|Tokyo|Osaka|Kyoto|Yokohama|Sapporo|Nagoya|Fukuoka|Okinawa|(?<![a-z])(?:TYO|OSA|NRT|HND|KIX|ITM|CTS|FUK|NGO|OKA)(?![a-z])|神户|神戶|神戸|仙台|埼玉|千叶|千葉|Kobe|Sendai|Saitama|Chiba|Hiroshima|(?<![a-z])(?:NTT|SoftBank|IIJ|KDDI)(?![a-z])|韩国|韓國|南韩|南韓|首尔|首爾|釜山|仁川|济州|濟州|🇰🇷|(?<![a-z])(?:KR|KOR)(?![a-z])|Korea|Seoul|Busan|Incheon|Jeju|Chuncheon|(?<![a-z])(?:SEL|ICN|GMP|PUS)(?![a-z])|大邱|大田|Daegu|Daejeon|Ulsan|(?<![a-z])(?:SKT|LG\\s?U\\+)(?![a-z])|新加坡|狮城|獅城|🇸🇬|(?<![a-z])(?:SG|SGP)(?![a-z])|Singapore|Changi|Jurong|(?<![a-z])(?:SIN|XSP)(?![a-z])|兀兰|兀蘭|实龙岗|實龍崗|Woodlands|Tampines|(?<![a-z])(?:Singtel|StarHub)(?![a-z])|美国|美國|纽约|紐約|洛杉矶|洛杉磯|圣何塞|聖何塞|旧金山|舊金山|西雅图|西雅圖|芝加哥|达拉斯|達拉斯|亚特兰大|亞特蘭大|迈阿密|邁阿密|凤凰城|鳳凰城|硅谷|矽谷|华盛顿|華盛頓|🇺🇸|(?<![a-z])(?:US|USA|NA)(?![a-z])|United\\s?States|America|U\\.S\\.A?\\.?|New\\s?York|Los\\s?Angeles|San\\s?Jose|San\\s?Francisco|Seattle|Chicago|Dallas|Atlanta|Miami|Phoenix|Ashburn|Silicon\\s?Valley|Las\\s?Vegas|Denver|Boston|Houston|Washington|(?<![a-z])(?:NYC|SJC|JFK|EWR|LAX|ORD|ATL|DFW|SFO|MIA|SEA|IAD|DCA|PHX|LAS|DEN|BOS|IAH|SLC)(?![a-z])|俄勒冈|俄勒岡|圣克拉拉|聖克拉拉|弗里蒙特|波特兰|波特蘭|盐湖城|鹽湖城|新泽西|新澤西|弗吉尼亚|弗吉尼亞|Oregon|Santa\\s?Clara|Fremont|Portland|Salt\\s?Lake\\s?City|New\\s?Jersey|Virginia|(?<![a-z])(?:PDX|HNL|MSP|DTW|CLT)(?![a-z])|欧洲|歐洲|Europe|奥地利(?:共和国)?|Austria|比利时|比利時|Belgium|保加利亚|保加利亞|Bulgaria|克罗地亚|克羅地亞|Croatia|塞浦路斯|Cyprus|捷克|Czech(?:ia)?|丹麦|丹麥|Denmark|爱沙尼亚|愛沙尼亞|Estonia|芬兰|芬蘭|Finland|法国|法國|France|德国|德國|Germany|希腊|希臘|Greece|匈牙利|Hungary|爱尔兰|愛爾蘭|Ireland|意大利|義大利|Italy|拉脱维亚|拉脫維亞|Latvia|立陶宛|Lithuania|卢森堡|盧森堡|Luxembourg|马耳他|馬耳他|Malta|荷兰|荷蘭|Netherlands|波兰|波蘭|Poland|葡萄牙|Portugal|罗马尼亚|羅馬尼亞|Romania|斯洛伐克|Slovakia|斯洛文尼亚|斯洛維尼亞|Slovenia|西班牙|Spain|瑞典|Sweden|英国|英國|United\\s?Kingdom|Britain|England|Scotland|瑞士|Switzerland|挪威|Norway|冰岛|冰島|Iceland|(?<![a-z])(?:EU|EUR|UK|(?<!\\d)(?<!\\d\\s)GB|GBR|DE|DEU|FR|FRA|NL|NLD|ES|ESP|CH|CHE|PL|POL|CZ|CZE|DK|DNK|FI|FIN|IE|IRL|PT|PRT|GR|GRC|HU|HUN|RO|ROU|LU|LUX|BG|BGR|HR|HRV|EE|EST|LV|LVA|LT|LTU|SK|SVK|SI|SVN|CY|CYP|AT(?!&)|BE|IT|SE|(?!(?-i:No)\\s*\\d)NO(?!\\.\\s*\\d)|IS|MT|MLT|AUT|BEL|ITA|SWE|NOR|ISL|MLA)(?![a-z])|London|Manchester|Frankfurt|Berlin|Munich|Paris|Amsterdam|Madrid|Barcelona|Rome|Milan|Vienna|Zurich|Geneva|Dublin|Brussels|Warsaw|Prague|Stockholm|Oslo|Helsinki|Copenhagen|Lisbon|Athens|Budapest|Bucharest|伦敦|倫敦|曼彻斯特|法兰克福|法蘭克福|柏林|慕尼黑|巴黎|阿姆斯特丹|马德里|馬德里|巴塞罗那|巴塞隆納|罗马|羅馬|米兰|米蘭|维也纳|維也納|苏黎世|蘇黎世|日内瓦|都柏林|布鲁塞尔|布魯塞爾|华沙|華沙|布拉格|斯德哥尔摩|奥斯陆|奧斯陸|赫尔辛基|哥本哈根|里斯本|雅典|布达佩斯|布加勒斯特|(?<![a-z])(?:LON|LHR|LGW|MAN|CDG|ORY|MUC|BER|AMS|MAD|BCN|FCO|MXP|VIE|ZRH|GVA|DUB|BRU|WAW|PRG|ARN|OSL|HEL|CPH|LIS|ATH|BUD|OTP)(?![a-z])|🇪🇺|🇬🇧|🇩🇪|🇫🇷|🇳🇱|🇪🇸|🇮🇹|🇵🇱|🇸🇪|🇨🇭|🇦🇹|🇧🇪|🇧🇬|🇭🇷|🇨🇾|🇨🇿|🇩🇰|🇪🇪|🇫🇮|🇬🇷|🇭🇺|🇮🇪|🇱🇻|🇱🇹|🇱🇺|🇲🇹|🇵🇹|🇷🇴|🇸🇰|🇸🇮|🇳🇴|🇮🇸|塞尔维亚|塞爾維亞|摩尔多瓦|摩爾多瓦|爱丁堡|愛丁堡|伯明翰|汉堡|漢堡|杜塞尔多夫|杜塞爾多夫|里昂|马赛|馬賽|鹿特丹|Serbia|Moldova|Edinburgh|Birmingham|Hamburg|D[üu]sseldorf|Lyon|Marseille|Rotterdam|🇷🇸|🇲🇩|(?<![a-z])(?:RS|SRB|MD|MDA|EDI|BHX|HAM|DUS|LYS|RTM)(?![a-z]))).*$",
      "icon": "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Global.png"
    }
  ],
  "rules": [
    "AND,((NETWORK,UDP),(DST-PORT,443),(NOT,((OR,((RULE-SET,cn_domain),(RULE-SET,private_domain),(RULE-SET,private_ip,no-resolve),(RULE-SET,cn_ip,no-resolve)))))),REJECT",
    "RULE-SET,ads_domain,REJECT",
    "RULE-SET,emby_domain,Emby",
    "RULE-SET,emby_ip,Emby,no-resolve",
    "RULE-SET,add_direct_domain,DIRECT",
    "RULE-SET,private_domain,DIRECT",
    "RULE-SET,private_ip,DIRECT,no-resolve",
    "RULE-SET,speedtest_domain,DIRECT",
    "DOMAIN-SUFFIX,3gppnetwork.org,VoWiFi",
    "AND,((NETWORK,UDP),(DST-PORT,500)),VoWiFi",
    "AND,((NETWORK,UDP),(DST-PORT,4500)),VoWiFi",
    "RULE-SET,vowifi,VoWiFi",
    "RULE-SET,vowifi_keyword,VoWiFi",
    "RULE-SET,vowifi_ip,VoWiFi,no-resolve",
    "RULE-SET,microsoft_cn_domain,DIRECT",
    "RULE-SET,apple_tvplus_domain,Streaming",
    "RULE-SET,apple_cn_domain,DIRECT",
    "AND,((RULE-SET,cn_domain),(OR,((RULE-SET,ai_not_cn_domain),(RULE-SET,games_domain),(RULE-SET,disney_domain),(RULE-SET,finance_domain)))),DIRECT",
    "RULE-SET,ai_custom_domain,AI Services",
    "RULE-SET,ai_custom_regex,AI Services",
    "RULE-SET,ai_not_cn_domain,AI Services",
    "RULE-SET,youtube_domain,YouTube",
    "RULE-SET,twitch_domain,YouTube",
    "RULE-SET,twitch_ip,YouTube,no-resolve",
    "RULE-SET,spotify_domain,YouTube",
    "RULE-SET,netflix_domain,Streaming",
    "RULE-SET,netflix_ip,Streaming,no-resolve",
    "RULE-SET,disney_domain,Streaming",
    "RULE-SET,douyin_domain,DIRECT",
    "RULE-SET,tiktok_domain,TikTok",
    "RULE-SET,telegram_domain,Telegram",
    "RULE-SET,telegram_ip,Telegram,no-resolve",
    "RULE-SET,instagram_domain,Telegram",
    "RULE-SET,line_domain,Telegram",
    "RULE-SET,line_ip,Telegram,no-resolve",
    "RULE-SET,whatsapp_domain,Telegram",
    "RULE-SET,whatsapp_ip,Telegram,no-resolve",
    "RULE-SET,twitter_domain,Twitter",
    "RULE-SET,twitter_ip,Twitter,no-resolve",
    "RULE-SET,google_domain,Google",
    "RULE-SET,google_ip,Google,no-resolve",
    "RULE-SET,github_domain,GitHub",
    "RULE-SET,games_cn_domain,DIRECT",
    "RULE-SET,games_domain,Games",
    "RULE-SET,onedrive_domain,Microsoft",
    "RULE-SET,microsoft_domain,Microsoft",
    "RULE-SET,apple_domain,Apple",
    "RULE-SET,cryptocurrency_domain,Crypto",
    "RULE-SET,crypto_extra_domain,Crypto",
    "RULE-SET,paypal_domain,PayPal",
    "RULE-SET,finance_domain,PayPal",
    "RULE-SET,finance_custom_domain,PayPal",
    "RULE-SET,uk_banks_domain,PayPal",
    "RULE-SET,cn_domain,DIRECT",
    "RULE-SET,cn_ip,DIRECT,no-resolve",
    "AND,((RULE-SET,finance_bank_keyword),(NOT,((OR,((DOMAIN-KEYWORD,softbank),(DOMAIN-KEYWORD,powerbank),(DOMAIN-KEYWORD,databank)))))),PayPal",
    "MATCH,兜底流量"
  ],
  "rule-providers": {
    "microsoft_cn_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/microsoft@cn.mrs"
    },
    "apple_cn_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/apple@cn.mrs"
    },
    "fakeip_filter": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://github.com/DustinWin/ruleset_geodata/releases/download/mihomo-ruleset/fakeip-filter.mrs"
    },
    "fakeip_filter_extra": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/fakeip-filter-extra.mrs"
    },
    "ads_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://anti-ad.net/mihomo.mrs"
    },
    "private_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs"
    },
    "speedtest_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/ookla-speedtest.mrs"
    },
    "ai_custom_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/AI-custom.mrs"
    },
    "ai_custom_regex": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "classical",
      "format": "yaml",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/AI-custom-regex-mihomo.yaml"
    },
    "ai_not_cn_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ai-!cn.mrs"
    },
    "github_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/github.mrs"
    },
    "youtube_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/youtube.mrs"
    },
    "instagram_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/instagram_domain.mrs"
    },
    "twitch_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/twitch_domain.mrs"
    },
    "twitch_ip": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "ipcidr",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/twitch_ip.mrs"
    },
    "google_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/google.mrs"
    },
    "google_fcm": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/googlefcm.mrs"
    },
    "onedrive_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/onedrive.mrs"
    },
    "microsoft_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/microsoft.mrs"
    },
    "apple_tvplus_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/apple-tvplus.mrs"
    },
    "emby_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/666OS/rules@release/mihomo/domain/Emby.mrs"
    },
    "vowifi": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/UK-wifi-call.mrs"
    },
    "vowifi_keyword": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "classical",
      "format": "yaml",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/UK-wifi-call-keyword-mihomo.yaml"
    },
    "vowifi_ip": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "ipcidr",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/UK-wifi-call-ip.mrs"
    },
    "apple_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/apple.mrs"
    },
    "telegram_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/telegram.mrs"
    },
    "line_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/line_domain.mrs"
    },
    "line_ip": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "ipcidr",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/line_ip.mrs"
    },
    "whatsapp_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/whatsapp_domain.mrs"
    },
    "whatsapp_ip": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "ipcidr",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/whatsapp_ip.mrs"
    },
    "douyin_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/douyin.mrs"
    },
    "tiktok_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/tiktok.mrs"
    },
    "twitter_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/twitter.mrs"
    },
    "netflix_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/netflix.mrs"
    },
    "disney_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/disney.mrs"
    },
    "spotify_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/spotify.mrs"
    },
    "cryptocurrency_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-cryptocurrency.mrs"
    },
    "crypto_extra_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/Crypto-extra.mrs"
    },
    "paypal_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/paypal.mrs"
    },
    "finance_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-finance.mrs"
    },
    "finance_custom_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/Finance-custom.mrs"
    },
    "uk_banks_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/UK-banks.mrs"
    },
    "finance_bank_keyword": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "classical",
      "format": "yaml",
      "url": "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/Finance-bank-keyword-mihomo.yaml"
    },
    "games_cn_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-games@cn.mrs"
    },
    "games_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-games.mrs"
    },
    "cn_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs"
    },
    "add_direct_domain": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "domain",
      "format": "mrs",
      "url": "https://raw.githubusercontent.com/Seven1echo/Yaml/main/rules/Seven1_Direct_Domain.mrs"
    },
    "private_ip": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "ipcidr",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/private.mrs"
    },
    "google_ip": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "ipcidr",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/google.mrs"
    },
    "emby_ip": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "ipcidr",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/666OS/rules@release/mihomo/ip/Emby.mrs"
    },
    "telegram_ip": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "ipcidr",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/telegram.mrs"
    },
    "twitter_ip": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "ipcidr",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/twitter.mrs"
    },
    "netflix_ip": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "ipcidr",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/netflix.mrs"
    },
    "cn_ip": {
      "type": "http",
      "interval": 86400,
      "size-limit": 8388608,
      "proxy": "一键代理",
      "behavior": "ipcidr",
      "format": "mrs",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs"
    }
  }
};
// END GENERATED: sync_js.py

function applyMirrorPrefix(value) {
  if (!MIRROR_PREFIX) return value;
  if (typeof value === 'string') {
    const prefix = MIRROR_PREFIX.replace(/\/+$/, '') + '/';
    return value.replace(/https:\/\/(?:raw\.githubusercontent\.com|github\.com)\//g, url => prefix + url);
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => { value[index] = applyMirrorPrefix(item); });
    return value;
  }
  if (value && typeof value === 'object') {
    Object.keys(value).forEach(key => { value[key] = applyMirrorPrefix(value[key]); });
  }
  return value;
}

function collectPrivateNameservers(dnsConfig = {}) {
  const publicNameserverHosts = [
    '223.5.5.5', '223.6.6.6', '119.29.29.29', '1.12.12.12', '120.53.53.53',
    '114.114.114.114', '1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4',
    '9.9.9.9', '127.0.0.1'
  ];
  const publicNameserverKeywords = [
    'alidns', 'doh.pub', 'dot.pub', 'dnspod', 'dns.google', 'cloudflare',
    'quad9', 'opendns', 'nextdns', 'adguard', 'system'
  ];
  const candidates = [
    ...(Array.isArray(dnsConfig['nameserver']) ? dnsConfig['nameserver'] : []),
    ...(Array.isArray(dnsConfig['proxy-server-nameserver']) ? dnsConfig['proxy-server-nameserver'] : [])
  ];

  return [...new Set(candidates
    .filter(nameserver => typeof nameserver === 'string')
    .map(nameserver => nameserver.trim())
    .filter(Boolean))]
    .filter(nameserver => {
      const normalized = nameserver.toLowerCase();
      const host = normalized.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[/:#?]/, 1)[0];
      return !publicNameserverHosts.includes(host)
        && !publicNameserverKeywords.some(keyword => normalized.includes(keyword));
    });
}

function collectProxyServerDomains(proxies = []) {
  return new Set((Array.isArray(proxies) ? proxies : [])
    .map(proxy => proxy && proxy.server)
    .filter(server => typeof server === 'string')
    .map(server => server.trim().toLowerCase())
    .filter(Boolean));
}

function hostPatternMatchesDomains(pattern, domains, preserveUnknown = false) {
  if (typeof pattern !== 'string') {
    return false;
  }

  return pattern.split(',').some(rawPattern => {
    const candidate = rawPattern.trim().toLowerCase();
    if (!candidate || candidate.startsWith('rule-set:') || candidate.startsWith('geosite:')) {
      return false;
    }

    if (preserveUnknown) return true;

    const suffix = candidate.startsWith('+.') || candidate.startsWith('*.')
      ? candidate.slice(2)
      : candidate.startsWith('.') ? candidate.slice(1) : null;
    return suffix
      ? [...domains].some(domain => domain === suffix || domain.endsWith(`.${suffix}`))
      : domains.has(candidate);
  });
}

function collectProxyDomainMappings(sources, domains, preserveUnknown = false) {
  const mappings = {};
  for (const source of sources) {
    if (!source || typeof source !== 'object' || Array.isArray(source)) {
      continue;
    }
    for (const [pattern, value] of Object.entries(source)) {
      if (hostPatternMatchesDomains(pattern, domains, preserveUnknown)) {
        mappings[pattern] = value;
      }
    }
  }
  return mappings;
}

// 保留节点 hosts 的后续别名及其 DNS policy，不保留无关域名。
function collectProxyHosts(hosts, domains, preserveUnknown) {
  let mappings;
  let previousSize;
  do {
    previousSize = domains.size;
    mappings = collectProxyDomainMappings([hosts], domains, preserveUnknown);
    for (const value of Object.values(mappings)) {
      const alias = Array.isArray(value) && value.length === 1 ? value[0] : value;
      if (typeof alias !== 'string') continue;
      const domain = alias.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
      if (domain && domain !== 'lan' && !domain.includes(':') && !/^\d+(?:\.\d+){3}$/.test(domain)) {
        domains.add(domain);
      }
    }
  } while (domains.size !== previousSize);
  return mappings;
}

// 只改与生成策略组同名的内联节点；保留固定策略组及其引用。
function renameConflictingNodes(config) {
  const proxies = config.proxies || [];
  const groups = new Set(config['proxy-groups'].map(group => group.name));
  const providers = Object.values(config['proxy-providers'] || {});
  const inlineNodes = providers.flatMap(provider => Array.isArray(provider.payload) ? provider.payload : []);
  const occupied = new Set([...groups, ...proxies.map(proxy => proxy.name), ...inlineNodes.map(proxy => proxy.name)]);
  const renamed = new Map();
  for (const proxy of proxies) {
    if (!groups.has(proxy.name)) continue;
    const original = proxy.name;
    let name = original + '-node';
    for (let n = 2; occupied.has(name); n++) name = original + '-node-' + n;
    renamed.set(original, name);
    occupied.add(name);
    proxy.name = name;
  }
  if (!renamed.size) return;

  const replaceRef = (object, key) => {
    if (object && renamed.has(object[key])) object[key] = renamed.get(object[key]);
  };
  for (const proxy of [...proxies, ...inlineNodes]) replaceRef(proxy, 'dialer-proxy');
  for (const provider of providers) {
    replaceRef(provider, 'proxy');
    replaceRef(provider.override, 'dialer-proxy');
  }
  for (const listener of config.listeners || []) replaceRef(listener, 'proxy');
  if (Array.isArray(config.tunnels)) {
    config.tunnels = config.tunnels.map(tunnel => {
      if (typeof tunnel === 'string') {
        const parts = tunnel.split(',');
        if (parts.length === 4 && renamed.has(parts[3].trim())) parts[3] = renamed.get(parts[3].trim());
        return parts.join(',');
      }
      replaceRef(tunnel, 'proxy');
      return tunnel;
    });
  }

  // 已保留的订阅节点 DNS 也可能使用 #节点名（&参数保持原样）。
  const rewriteNameserver = value => {
    if (Array.isArray(value)) return value.map(rewriteNameserver);
    if (typeof value !== 'string' || !value.includes('#')) return value;
    const index = value.indexOf('#');
    const fragment = value.slice(index + 1).split('&').map(part => {
      if (part.includes('=')) return part;
      let name = part;
      try { name = decodeURIComponent(part); } catch { return part; }
      return renamed.has(name) ? part + renamed.get(name).slice(name.length) : part;
    }).join('&');
    return value.slice(0, index + 1) + fragment;
  };
  const dns = config.dns;
  dns['proxy-server-nameserver'] = rewriteNameserver(dns['proxy-server-nameserver']);
  const policy = dns['proxy-server-nameserver-policy'] || {};
  for (const key of Object.keys(policy)) policy[key] = rewriteNameserver(policy[key]);
}

function main(config) {
  const originalDnsConfig = config['dns'] || {};
  const providers = Object.values(config['proxy-providers'] || {});
  const proxyServerDomains = collectProxyServerDomains([
    ...(Array.isArray(config['proxies']) ? config['proxies'] : []),
    ...providers.flatMap(provider => Array.isArray(provider.payload) ? provider.payload : [])
  ]);
  // HTTP/file 集合在覆写阶段尚未展开，保留显式域名映射供后续节点解析。
  const preserveUnknown = providers.some(provider => provider.type === 'http' || provider.type === 'file');
  const privateNameservers = collectPrivateNameservers(originalDnsConfig);
  const nodePolicy = originalDnsConfig['proxy-server-nameserver-policy'] || {};
  // 未展开的订阅只能用节点专用 DNS 域名推断 hosts 范围。没有域名线索时保留原映射。
  const patterns = preserveUnknown ? Object.keys(nodePolicy)
    .flatMap(key => key.split(','))
    .filter(key => hostPatternMatchesDomains(key, proxyServerDomains, true)) : [];
  if (patterns.length) {
    const suffix = key => key.trim().toLowerCase().replace(/^[+*]?\./, '');
    for (const pattern of patterns) proxyServerDomains.add(suffix(pattern));
    for (const host of Object.keys(config.hosts || {})) {
      const domain = suffix(host);
      const candidate = new Set([domain]);
      if (patterns.some(pattern => hostPatternMatchesDomains(pattern, candidate))) {
        proxyServerDomains.add(domain);
      }
    }
  }
  const proxyServerHosts = collectProxyHosts(config['hosts'], proxyServerDomains, preserveUnknown && !patterns.length);
  const proxyServerPolicy = collectProxyDomainMappings([
    originalDnsConfig['nameserver-policy'],
    nodePolicy
  ], proxyServerDomains, preserveUnknown);

  // ==================== 基础配置 ====================
  // 每次覆写使用独立副本，避免镜像替换或客户端修改污染下次调用。
  const data = JSON.parse(JSON.stringify(GENERATED_CONFIG));
  Object.assign(config, data.base);
  config['profile'] = data.profile;
  config['ntp'] = data.ntp;
  if (typeof config['secret'] !== 'string' || !config['secret'].trim()) {
    config['secret'] = data.secret;
  }
  delete config['global-client-fingerprint'];
  config['tun'] = data.tun;
  config['sniffer'] = data.sniffer;
  config['hosts'] = {
    ...proxyServerHosts,
    ...data.hosts
  };
  config['dns'] = {
    ...data.dns,
    'proxy-server-nameserver': [
      ...data.dns['proxy-server-nameserver'],
      ...privateNameservers
    ],
    ...(Object.keys(proxyServerPolicy).length > 0 && {
      'proxy-server-nameserver-policy': proxyServerPolicy
    })
  };

  config['proxy-groups'] = data['proxy-groups'];
  for (const group of config['proxy-groups']) {
    if (group['include-all']) {
      group['exclude-filter'] = data.excludeInfoFilter;
    }
  }
  config['rule-providers'] = data['rule-providers'];
  config['rules'] = data.rules;

  renameConflictingNodes(config);
  applyMirrorPrefix(config);
  return config;

}
