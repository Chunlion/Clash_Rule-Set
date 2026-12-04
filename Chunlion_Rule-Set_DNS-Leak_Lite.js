/**
 * 名称： Chunlion_Rule-Set_DNS-Leak_Lite 覆写脚本
 * 说明： 基于 Lite 版 YAML 配置文件生成的 JS 脚本，用于 Clash Verge 等客户端的 Merge 覆写。
 */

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
  const proxyServerPolicy = collectProxyDomainMappings([
    originalDnsConfig['nameserver-policy'],
    originalDnsConfig['proxy-server-nameserver-policy']
  ], proxyServerDomains, preserveUnknown);
  const proxyServerHosts = collectProxyDomainMappings([config['hosts']], proxyServerDomains, preserveUnknown);

  // ==================== 基础配置 ====================
  config['mixed-port'] = 7893;
  config['mode'] = 'rule';
  config['find-process-mode'] = 'strict';
  config['allow-lan'] = false;
  config['bind-address'] = '127.0.0.1';
  config['tcp-concurrent'] = true;
  config['unified-delay'] = true;
  config['keep-alive-idle'] = 600;
  config['keep-alive-interval'] = 60;
  config['log-level'] = 'info';
  config['ipv6'] = true;
  config['profile'] = {
    'store-selected': true,
    'store-fake-ip': true
  };

  config['ntp'] = {
    'enable': true,
    'write-to-system': false,
    'server': 'time.apple.com',
    'port': 123,
    'interval': 30,
    'dialer-proxy': 'DIRECT'
  };

  config['external-controller'] = '127.0.0.1:9090';
  config['external-ui'] = 'ui';
  if (typeof config['secret'] !== 'string' || !config['secret'].trim()) {
    config['secret'] = '123456';
  }
  delete config['global-client-fingerprint'];
  config['external-ui-url'] = 'https://github.com/Zephyruso/zashboard/releases/latest/download/dist-no-fonts.zip';

  // ==================== TUN 配置 ====================
  config['tun'] = {
    'enable': true,
    'stack': 'mixed',
    'dns-hijack': ['any:53', 'tcp://any:53'],
    'auto-detect-interface': true,
    'auto-route': true,
    'auto-redirect': true,
    'strict-route': false,
    'endpoint-independent-nat': true,
    // 大陆 IP 流量不进入 TUN，因此针对大陆落地 IP 的 IP 规则不会生效。
    'route-exclude-address-set': ['cn_ip']
  };

  // ==================== 嗅探功能 ====================
  config['sniffer'] = {
    'enable': true,
    'override-destination': false,
    'parse-pure-ip': false,
    'force-dns-mapping': true,
    'sniff': {
      'HTTP': { 'ports': [80, '8080-8880'], 'override-destination': true },
      'TLS': { 'ports': [443, 8443] },
      'QUIC': { 'ports': [443, 8443] }
    },
    'force-domain': [
      '+.netflix.com',
      '+.nflxvideo.net',
      '+.media.dssott.com'
    ],
    'skip-domain': [
      '+.apple.com',
      'Mijia Cloud',
      'dlg.io.mi.com',
      '+.oray.com',
      '+.sunlogin.net'
    ],
    'skip-dst-address': [
      '127.0.0.0/8',
      '10.0.0.0/8',
      '172.16.0.0/12',
      '192.168.0.0/16',
      '169.254.0.0/16',
      '100.64.0.0/10',
      '::1/128',
      'fc00::/7',
      'fe80::/10'
    ]
  };

  config['hosts'] = {
    'services.googleapis.cn': ['services.googleapis.com'],
    ...proxyServerHosts
  };

  // ==================== DNS 设置 ====================
  config['dns'] = {
    'enable': true,
    'use-hosts': true,
    'use-system-hosts': true,
    'cache-algorithm': 'arc',
    'listen': '127.0.0.1:7874',
    'ipv6': true,
    'enhanced-mode': 'fake-ip',
    'fake-ip-range': '198.18.0.1/16',
    'fake-ip-range6': '2001:2::/64',
    'fake-ip-filter-mode': 'blacklist',
    'respect-rules': true,
    'prefer-h3': false,
    'fake-ip-filter': [
      'rule-set:fakeip_filter',
      'rule-set:fakeip_filter_extra',
      'rule-set:vowifi',
      'rule-set:cn_domain',
      'rule-set:private_domain',
      'rule-set:add_direct_domain'
    ],
    // 默认 DNS 用于解析 DoH / DoT 服务器域名，节点 DNS 避免解析代理节点时产生循环。
    'default-nameserver': ['223.5.5.5', '119.29.29.29'],
    'proxy-server-nameserver': [
      'https://dns.alidns.com/dns-query',
      'https://doh.pub/dns-query',
      ...privateNameservers
    ],
    ...(Object.keys(proxyServerPolicy).length > 0 && {
      'proxy-server-nameserver-policy': proxyServerPolicy
    }),
    'direct-nameserver': ['223.5.5.5', '119.29.29.29'],
    'direct-nameserver-follow-policy': true,
    'nameserver-policy': {
      '+.3gppnetwork.org': ['https://1.1.1.1/dns-query#一键代理', 'https://dns.google/dns-query#一键代理'],
      'rule-set:vowifi': ['https://1.1.1.1/dns-query#一键代理', 'https://dns.google/dns-query#一键代理'],
      'rule-set:add_direct_domain': ['223.5.5.5', '119.29.29.29'],
      'rule-set:cn_domain': ['223.5.5.5', '119.29.29.29'],
      'rule-set:private_domain': ['223.5.5.5', '119.29.29.29'],
      'mtalk.google.com,mtalk4.google.com,mtalk-staging.google.com,mtalk-dev.google.com,alt1-mtalk.google.com,alt2-mtalk.google.com,alt3-mtalk.google.com,alt4-mtalk.google.com,alt5-mtalk.google.com,alt6-mtalk.google.com,alt7-mtalk.google.com,alt8-mtalk.google.com': ['https://1.1.1.1/dns-query#Google', 'https://1.0.0.1/dns-query#Google'],
      'fcm.googleapis.com,fcm-xmpp.googleapis.com,iid.googleapis.com,firebaseinstallations.googleapis.com,device-provisioning.googleapis.com,android.apis.google.com': ['https://1.1.1.1/dns-query#Google', 'https://1.0.0.1/dns-query#Google']
    },
    // 本配置不启用 fallback / fallback-filter；Fake-IP 代理连接通常由代理侧解析。
    // respect-rules 控制 DNS 连接路由，不替代 fallback 的解析回退功能。
    'nameserver': ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query']
  };

  // ==================== 策略组 ====================
  const Anchor_OB = ['一键代理', '全局最优', '稳定备用', '香港节点', '日本节点', '澳门节点', '台湾节点', '韩国节点', '新加坡节点', '美国节点', '欧洲节点', '家宽节点', '其他节点'];
  const Anchor_SP = ['一键代理', '全局最优', '稳定备用', '香港节点', '日本节点', '澳门节点', '台湾节点', '韩国节点', '新加坡节点', '美国节点', '欧洲节点', '家宽节点', '其他节点', 'DIRECT'];
  const Anchor_AI = ['家宽节点', '美国节点', '一键代理', '香港节点', '日本节点', '澳门节点', '台湾节点', '韩国节点', '新加坡节点', '欧洲节点', '其他节点'];
  const excludeInfoFilter = '(?i)(群|返利|邀请|客服|工单|官网|网站|网址|邮箱|订阅|套餐|流量|到期|过期|剩余|重置|通知|更新|作者|频道|获取|下次|版本|官址|已用|联系|贩卖|倒卖|地址|说明|教程|关注|加入|http|expire|traffic|reset|subscription|remaining|used|total|email|panel|channel|author)';


  // 区域正则锚点转译
  // 地区词决定归属；IEPL / IPLC / BGP / Game / 倍率等线路标签不参与地区判断。
  // 没有明确地区词的节点进入“其他节点”，避免把线路标签误当成地区特征。
  const regexHK = '^(?i)(?=.*(香港|九龙|九龍|荃湾|荃灣|🇭🇰|\\bHK\\b|Hong(?:\\s?Kong)?|Kowloon|\\bHKG\\b|\\bHKT\\b|\\bHKBN\\b|\\bHKIX\\b|\\bHGC\\b|\\bPCCW\\b|\\bCMHK\\b)).*$';
  const regexMO = '^(?i)(?=.*(澳门|澳門|🇲🇴|\\bMO\\b|\\bMFM\\b|Macao|Macau|Taipa|\\bCTM\\b)).*$';
  const regexTW = '^(?i)(?=.*(台湾|台灣|臺灣|台北|新北|桃园|桃園|台中|臺中|台南|臺南|高雄|新竹|🇹🇼|\\bTW\\b|\\bTWN\\b|\\bTPE\\b|\\bTSA\\b|\\bKHH\\b|\\bRMQ\\b|Taiwan|Taipei|Kaohsiung|Taichung|Taoyuan|Hsinchu|\\bHiNet\\b|\\bCHT\\b)).*$';
  const regexJP = '^(?i)(?=.*(日本|东京|東京|大阪|京都|横滨|橫濱|札幌|名古屋|福冈|福岡|冲绳|沖繩|🇯🇵|\\bJP\\b|\\bJPN\\b|Japan|Tokyo|Osaka|Kyoto|Yokohama|Sapporo|Nagoya|Fukuoka|Okinawa|\\bTYO\\b|\\bOSA\\b|\\bNRT\\b|\\bHND\\b|\\bKIX\\b|\\bITM\\b|\\bCTS\\b|\\bFUK\\b|\\bNGO\\b|\\bOKA\\b)).*$';
  const regexKR = '^(?i)(?=.*(韩国|韓國|南韩|南韓|首尔|首爾|釜山|仁川|济州|濟州|🇰🇷|\\bKR\\b|\\bKOR\\b|Korea|Seoul|Busan|Incheon|Jeju|Chuncheon|\\bSEL\\b|\\bICN\\b|\\bGMP\\b|\\bPUS\\b)).*$';
  const regexSG = '^(?i)(?=.*(新加坡|狮城|獅城|🇸🇬|\\bSG\\b|\\bSGP\\b|Singapore|Changi|Jurong|\\bSIN\\b|\\bXSP\\b)).*$';
  const regexUS = '^(?i)(?=.*(美国|美國|纽约|紐約|洛杉矶|洛杉磯|圣何塞|聖何塞|旧金山|舊金山|西雅图|西雅圖|芝加哥|达拉斯|達拉斯|亚特兰大|亞特蘭大|迈阿密|邁阿密|凤凰城|鳳凰城|硅谷|矽谷|华盛顿|華盛頓|🇺🇸|\\bUS\\b|\\bUSA\\b|\\bNA\\b|United\\s?States|America|U\\.S\\.A?\\.?|New\\s?York|Los\\s?Angeles|San\\s?Jose|San\\s?Francisco|Seattle|Chicago|Dallas|Atlanta|Miami|Phoenix|Ashburn|Silicon\\s?Valley|Las\\s?Vegas|Denver|Boston|Houston|Washington|\\bNYC\\b|\\bSJC\\b|\\bJFK\\b|\\bEWR\\b|\\bLAX\\b|\\bORD\\b|\\bATL\\b|\\bDFW\\b|\\bSFO\\b|\\bMIA\\b|\\bSEA\\b|\\bIAD\\b|\\bDCA\\b|\\bPHX\\b|\\bLAS\\b|\\bDEN\\b|\\bBOS\\b|\\bIAH\\b|\\bSLC\\b)).*$';
  const regexHOME = '^(?i)(?=.*(家宽|家寬|🏠|家庭宽带|家庭寬頻|宽带|寬頻|住宅|民宅|商宽|商寬|\\bResident(?:ial)?\\b|\\bHome\\b|\\bISP\\b|\\bBroadband\\b|\\bFTTH\\b)).*$';
  const regexEU = '^(?i)(?=.*(欧洲|歐洲|Europe|奥地利(?:共和国)?|Austria|比利时|比利時|Belgium|保加利亚|保加利亞|Bulgaria|克罗地亚|克羅地亞|Croatia|塞浦路斯|Cyprus|捷克|Czech(?:ia)?|丹麦|丹麥|Denmark|爱沙尼亚|愛沙尼亞|Estonia|芬兰|芬蘭|Finland|法国|法國|France|德国|德國|Germany|希腊|希臘|Greece|匈牙利|Hungary|爱尔兰|愛爾蘭|Ireland|意大利|義大利|Italy|拉脱维亚|拉脫維亞|Latvia|立陶宛|Lithuania|卢森堡|盧森堡|Luxembourg|马耳他|馬耳他|Malta|荷兰|荷蘭|Netherlands|波兰|波蘭|Poland|葡萄牙|Portugal|罗马尼亚|羅馬尼亞|Romania|斯洛伐克|Slovakia|斯洛文尼亚|斯洛維尼亞|Slovenia|西班牙|Spain|瑞典|Sweden|英国|英國|United\\s?Kingdom|Britain|England|Scotland|瑞士|Switzerland|挪威|Norway|冰岛|冰島|Iceland|\\bEU\\b|\\bEUR\\b|\\bUK\\b|\\bGB\\b|\\bGBR\\b|\\bDE\\b|\\bDEU\\b|\\bFR\\b|\\bFRA\\b|\\bNL\\b|\\bNLD\\b|\\bES\\b|\\bESP\\b|\\bCH\\b|\\bCHE\\b|\\bPL\\b|\\bPOL\\b|\\bCZ\\b|\\bCZE\\b|\\bDK\\b|\\bDNK\\b|\\bFI\\b|\\bFIN\\b|\\bIE\\b|\\bIRL\\b|\\bPT\\b|\\bPRT\\b|\\bGR\\b|\\bGRC\\b|\\bHU\\b|\\bHUN\\b|\\bRO\\b|\\bROU\\b|\\bLU\\b|\\bLUX\\b|\\bBG\\b|\\bBGR\\b|\\bHR\\b|\\bHRV\\b|\\bEE\\b|\\bEST\\b|\\bLV\\b|\\bLVA\\b|\\bLT\\b|\\bLTU\\b|\\bSK\\b|\\bSVK\\b|\\bSI\\b|\\bSVN\\b|\\bCY\\b|\\bCYP\\b|\\bAUT\\b|\\bBEL\\b|\\bITA\\b|\\bSWE\\b|\\bNOR\\b|\\bISL\\b|\\bMLA\\b|London|Manchester|Frankfurt|Berlin|Munich|Paris|Amsterdam|Madrid|Barcelona|Rome|Milan|Vienna|Zurich|Geneva|Dublin|Brussels|Warsaw|Prague|Stockholm|Oslo|Helsinki|Copenhagen|Lisbon|Athens|Budapest|Bucharest|伦敦|倫敦|曼彻斯特|法兰克福|法蘭克福|柏林|慕尼黑|巴黎|阿姆斯特丹|马德里|馬德里|巴塞罗那|巴塞隆納|罗马|羅馬|米兰|米蘭|维也纳|維也納|苏黎世|蘇黎世|日内瓦|都柏林|布鲁塞尔|布魯塞爾|华沙|華沙|布拉格|斯德哥尔摩|奥斯陆|奧斯陸|赫尔辛基|哥本哈根|里斯本|雅典|布达佩斯|布加勒斯特|\\bLON\\b|\\bLHR\\b|\\bLGW\\b|\\bMAN\\b|\\bCDG\\b|\\bORY\\b|\\bMUC\\b|\\bBER\\b|\\bAMS\\b|\\bMAD\\b|\\bBCN\\b|\\bFCO\\b|\\bMXP\\b|\\bVIE\\b|\\bZRH\\b|\\bGVA\\b|\\bDUB\\b|\\bBRU\\b|\\bWAW\\b|\\bPRG\\b|\\bARN\\b|\\bOSL\\b|\\bHEL\\b|\\bCPH\\b|\\bLIS\\b|\\bATH\\b|\\bBUD\\b|\\bOTP\\b|🇪🇺|🇬🇧|🇩🇪|🇫🇷|🇳🇱|🇪🇸|🇮🇹|🇵🇱|🇸🇪|🇨🇭|🇦🇹|🇧🇪|🇧🇬|🇭🇷|🇨🇾|🇨🇿|🇩🇰|🇪🇪|🇫🇮|🇬🇷|🇭🇺|🇮🇪|🇱🇻|🇱🇹|🇱🇺|🇲🇹|🇵🇹|🇷🇴|🇸🇰|🇸🇮|🇳🇴|🇮🇸)).*$';
  const regexOT = '^(?i)(?!.*(DIRECT|直接连接|香港|九龙|九龍|荃湾|荃灣|🇭🇰|\\bHK\\b|Hong(?:\\s?Kong)?|Kowloon|\\bHKG\\b|\\bHKT\\b|\\bHKBN\\b|\\bHKIX\\b|\\bHGC\\b|\\bPCCW\\b|\\bCMHK\\b|澳门|澳門|🇲🇴|\\bMO\\b|\\bMFM\\b|Macao|Macau|Taipa|\\bCTM\\b|台湾|台灣|臺灣|台北|新北|桃园|桃園|台中|臺中|台南|臺南|高雄|新竹|🇹🇼|\\bTW\\b|\\bTWN\\b|\\bTPE\\b|\\bTSA\\b|\\bKHH\\b|\\bRMQ\\b|Taiwan|Taipei|Kaohsiung|Taichung|Taoyuan|Hsinchu|\\bHiNet\\b|\\bCHT\\b|日本|东京|東京|大阪|京都|横滨|橫濱|札幌|名古屋|福冈|福岡|冲绳|沖繩|🇯🇵|\\bJP\\b|\\bJPN\\b|Japan|Tokyo|Osaka|Kyoto|Yokohama|Sapporo|Nagoya|Fukuoka|Okinawa|\\bTYO\\b|\\bOSA\\b|\\bNRT\\b|\\bHND\\b|\\bKIX\\b|\\bITM\\b|\\bCTS\\b|\\bFUK\\b|\\bNGO\\b|\\bOKA\\b|韩国|韓國|南韩|南韓|首尔|首爾|釜山|仁川|济州|濟州|🇰🇷|\\bKR\\b|\\bKOR\\b|Korea|Seoul|Busan|Incheon|Jeju|Chuncheon|\\bSEL\\b|\\bICN\\b|\\bGMP\\b|\\bPUS\\b|新加坡|狮城|獅城|🇸🇬|\\bSG\\b|\\bSGP\\b|Singapore|Changi|Jurong|\\bSIN\\b|\\bXSP\\b|美国|美國|纽约|紐約|洛杉矶|洛杉磯|圣何塞|聖何塞|旧金山|舊金山|西雅图|西雅圖|芝加哥|达拉斯|達拉斯|亚特兰大|亞特蘭大|迈阿密|邁阿密|凤凰城|鳳凰城|硅谷|矽谷|华盛顿|華盛頓|🇺🇸|\\bUS\\b|\\bUSA\\b|\\bNA\\b|United\\s?States|America|U\\.S\\.A?\\.?|New\\s?York|Los\\s?Angeles|San\\s?Jose|San\\s?Francisco|Seattle|Chicago|Dallas|Atlanta|Miami|Phoenix|Ashburn|Silicon\\s?Valley|Las\\s?Vegas|Denver|Boston|Houston|Washington|\\bNYC\\b|\\bSJC\\b|\\bJFK\\b|\\bEWR\\b|\\bLAX\\b|\\bORD\\b|\\bATL\\b|\\bDFW\\b|\\bSFO\\b|\\bMIA\\b|\\bSEA\\b|\\bIAD\\b|\\bDCA\\b|\\bPHX\\b|\\bLAS\\b|\\bDEN\\b|\\bBOS\\b|\\bIAH\\b|\\bSLC\\b|欧洲|歐洲|Europe|奥地利(?:共和国)?|Austria|比利时|比利時|Belgium|保加利亚|保加利亞|Bulgaria|克罗地亚|克羅地亞|Croatia|塞浦路斯|Cyprus|捷克|Czech(?:ia)?|丹麦|丹麥|Denmark|爱沙尼亚|愛沙尼亞|Estonia|芬兰|芬蘭|Finland|法国|法國|France|德国|德國|Germany|希腊|希臘|Greece|匈牙利|Hungary|爱尔兰|愛爾蘭|Ireland|意大利|義大利|Italy|拉脱维亚|拉脫維亞|Latvia|立陶宛|Lithuania|卢森堡|盧森堡|Luxembourg|马耳他|馬耳他|Malta|荷兰|荷蘭|Netherlands|波兰|波蘭|Poland|葡萄牙|Portugal|罗马尼亚|羅馬尼亞|Romania|斯洛伐克|Slovakia|斯洛文尼亚|斯洛維尼亞|Slovenia|西班牙|Spain|瑞典|Sweden|英国|英國|United\\s?Kingdom|Britain|England|Scotland|瑞士|Switzerland|挪威|Norway|冰岛|冰島|Iceland|\\bEU\\b|\\bEUR\\b|\\bUK\\b|\\bGB\\b|\\bGBR\\b|\\bDE\\b|\\bDEU\\b|\\bFR\\b|\\bFRA\\b|\\bNL\\b|\\bNLD\\b|\\bES\\b|\\bESP\\b|\\bCH\\b|\\bCHE\\b|\\bPL\\b|\\bPOL\\b|\\bCZ\\b|\\bCZE\\b|\\bDK\\b|\\bDNK\\b|\\bFI\\b|\\bFIN\\b|\\bIE\\b|\\bIRL\\b|\\bPT\\b|\\bPRT\\b|\\bGR\\b|\\bGRC\\b|\\bHU\\b|\\bHUN\\b|\\bRO\\b|\\bROU\\b|\\bLU\\b|\\bLUX\\b|\\bBG\\b|\\bBGR\\b|\\bHR\\b|\\bHRV\\b|\\bEE\\b|\\bEST\\b|\\bLV\\b|\\bLVA\\b|\\bLT\\b|\\bLTU\\b|\\bSK\\b|\\bSVK\\b|\\bSI\\b|\\bSVN\\b|\\bCY\\b|\\bCYP\\b|\\bAUT\\b|\\bBEL\\b|\\bITA\\b|\\bSWE\\b|\\bNOR\\b|\\bISL\\b|\\bMLA\\b|London|Manchester|Frankfurt|Berlin|Munich|Paris|Amsterdam|Madrid|Barcelona|Rome|Milan|Vienna|Zurich|Geneva|Dublin|Brussels|Warsaw|Prague|Stockholm|Oslo|Helsinki|Copenhagen|Lisbon|Athens|Budapest|Bucharest|伦敦|倫敦|曼彻斯特|法兰克福|法蘭克福|柏林|慕尼黑|巴黎|阿姆斯特丹|马德里|馬德里|巴塞罗那|巴塞隆納|罗马|羅馬|米兰|米蘭|维也纳|維也納|苏黎世|蘇黎世|日内瓦|都柏林|布鲁塞尔|布魯塞爾|华沙|華沙|布拉格|斯德哥尔摩|奥斯陆|奧斯陸|赫尔辛基|哥本哈根|里斯本|雅典|布达佩斯|布加勒斯特|\\bLON\\b|\\bLHR\\b|\\bLGW\\b|\\bMAN\\b|\\bCDG\\b|\\bORY\\b|\\bMUC\\b|\\bBER\\b|\\bAMS\\b|\\bMAD\\b|\\bBCN\\b|\\bFCO\\b|\\bMXP\\b|\\bVIE\\b|\\bZRH\\b|\\bGVA\\b|\\bDUB\\b|\\bBRU\\b|\\bWAW\\b|\\bPRG\\b|\\bARN\\b|\\bOSL\\b|\\bHEL\\b|\\bCPH\\b|\\bLIS\\b|\\bATH\\b|\\bBUD\\b|\\bOTP\\b|🇪🇺|🇬🇧|🇩🇪|🇫🇷|🇳🇱|🇪🇸|🇮🇹|🇵🇱|🇸🇪|🇨🇭|🇦🇹|🇧🇪|🇧🇬|🇭🇷|🇨🇾|🇨🇿|🇩🇰|🇪🇪|🇫🇮|🇬🇷|🇭🇺|🇮🇪|🇱🇻|🇱🇹|🇱🇺|🇲🇹|🇵🇹|🇷🇴|🇸🇰|🇸🇮|🇳🇴|🇮🇸)).*$';

  config['proxy-groups'] = [
    { name: '一键代理', type: 'select', proxies: ['全局最优', '稳定备用', '香港节点', '日本节点', '澳门节点', '台湾节点', '韩国节点', '新加坡节点', '美国节点', '欧洲节点', '家宽节点', '其他节点'], icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Rocket.png' },
    { name: 'Streaming', type: 'select', proxies: Anchor_OB, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/YouTube.png' },
    { name: 'Telegram', type: 'select', proxies: Anchor_OB, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Telegram.png' },
    { name: 'Emby', type: 'select', proxies: Anchor_SP, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Emby.png' },
    { name: 'Google', type: 'select', proxies: Anchor_OB, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Google_Search.png' },
    { name: 'AI Services', type: 'select', proxies: Anchor_AI, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/AI.png' },
    { name: 'TikTok', type: 'select', proxies: Anchor_OB, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/TikTok.png' },
    // Optional software groups: uncomment these groups and their matching rules to enable them.
    // { name: 'GitHub', type: 'select', proxies: Anchor_OB, icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/04ProxySoft/github(1).png' },
    // { name: 'Apple', type: 'select', proxies: Anchor_OB, icon: 'https://raw.githubusercontent.com/Seven1echo/Yaml/main/icons/Apple.png' },
    // { name: 'Twitter', type: 'select', proxies: Anchor_OB, icon: 'https://raw.githubusercontent.com/Seven1echo/Yaml/main/icons/Twitter.png' },
    // { name: 'Microsoft', type: 'select', proxies: Anchor_OB, icon: 'https://raw.githubusercontent.com/Seven1echo/Yaml/main/icons/Microsoft.png' },
    { name: 'PayPal', type: 'select', proxies: ['欧洲节点', ...Anchor_SP.filter(name => !['欧洲节点', '全局最优', '稳定备用'].includes(name))], icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/04ProxySoft/paypal(2).png' },
    { name: 'Crypto', type: 'select', proxies: ['台湾节点', ...Anchor_SP.filter(name => !['台湾节点', '全局最优', '稳定备用', '香港节点', '新加坡节点', '日本节点'].includes(name))], icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/04ProxySoft/Bitcoin.png' },
    { name: 'Games', type: 'select', proxies: Anchor_SP, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Game.png' },
    { name: 'VoWiFi', type: 'select', proxies: ['欧洲节点', '美国节点', '一键代理', '其他节点', 'DIRECT'], icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/WiFi.png' },
    { name: '兜底流量', type: 'select', proxies: Anchor_OB, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Final.png' },
    // 区域与特殊策略组
    { name: '全局最优', type: 'url-test', url: 'https://www.google.com/generate_204', interval: 300, lazy: true, tolerance: 30, timeout: 2500, hidden: true, 'include-all': true, 'exclude-filter': excludeInfoFilter },
    { name: '稳定备用', type: 'fallback', url: 'https://www.google.com/generate_204', interval: 120, lazy: true, timeout: 2500, 'max-failed-times': 1, hidden: true, proxies: ['香港节点', '日本节点', '澳门节点', '新加坡节点', '韩国节点', '美国节点', '欧洲节点', '家宽节点', '其他节点'] },
    { name: '家宽节点', type: 'select', 'include-all': true, 'exclude-filter': excludeInfoFilter, filter: regexHOME, icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/05icon/home.png' },
    { name: '香港节点', type: 'select', 'include-all': true, 'exclude-filter': excludeInfoFilter, filter: regexHK, icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Hongkong(3).png' },
    { name: '日本节点', type: 'select', 'include-all': true, 'exclude-filter': excludeInfoFilter, filter: regexJP, icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Japan(2).png' },
    { name: '澳门节点', type: 'select', 'include-all': true, 'exclude-filter': excludeInfoFilter, filter: regexMO, icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Macao.png' },
    { name: '台湾节点', type: 'select', 'include-all': true, 'exclude-filter': excludeInfoFilter, filter: regexTW, icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/taiwan(4).png' },
    { name: '韩国节点', type: 'select', 'include-all': true, 'exclude-filter': excludeInfoFilter, filter: regexKR, icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Korea(2).png' },
    { name: '新加坡节点', type: 'select', 'include-all': true, 'exclude-filter': excludeInfoFilter, filter: regexSG, icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/singapore.png' },
    { name: '美国节点', type: 'select', 'include-all': true, 'exclude-filter': excludeInfoFilter, filter: regexUS, icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/US(2).png' },
    { name: '欧洲节点', type: 'select', 'include-all': true, 'exclude-filter': excludeInfoFilter, filter: regexEU, icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/EuropeanUnion(2).png' },
    { name: '其他节点', type: 'select', 'include-all': true, 'exclude-filter': excludeInfoFilter, filter: regexOT, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Global.png' }
  ];

  for (const group of config['proxy-groups']) {
    if (group.type === 'select' && Array.isArray(group.proxies)) {
      group['default-selected'] = group.proxies[0];
    }
    if (group['include-all']) {
      group['exclude-type'] = 'direct';
    }
    if (group.type === 'fallback' || group.type === 'url-test') {
      group['empty-fallback'] = 'REJECT';
      group['expected-status'] = 204;
    } else if (group.type === 'select' && group['include-all']) {
      group['empty-fallback'] = 'REJECT';
    }
  }

  // ==================== 规则匹配 ====================
  config['rules'] = [
    "AND,((NETWORK,UDP),(DST-PORT,443),(NOT,((OR,((RULE-SET,cn_domain),(RULE-SET,private_domain),(RULE-SET,private_ip),(RULE-SET,cn_ip)))))),REJECT",
    // 特殊自定义规则
    "RULE-SET,emby_domain,Emby",
    "RULE-SET,emby_ip,Emby,no-resolve",
    "RULE-SET,add_emby,Emby",
    "RULE-SET,add_direct_domain,DIRECT",
    // 服务分流
    "RULE-SET,private_domain,DIRECT",
    "RULE-SET,private_ip,DIRECT,no-resolve",
    "DOMAIN-SUFFIX,3gppnetwork.org,VoWiFi",
    "AND,((NETWORK,UDP),(DST-PORT,500)),VoWiFi",
    "AND,((NETWORK,UDP),(DST-PORT,4500)),VoWiFi",
    "RULE-SET,vowifi,VoWiFi",
    "RULE-SET,vowifi_keyword,VoWiFi",
    "RULE-SET,vowifi_ip,VoWiFi,no-resolve",
    "RULE-SET,microsoft_cn_domain,DIRECT",
    "RULE-SET,apple_cn_domain,DIRECT",
    "RULE-SET,ai_not_cn_domain,AI Services",
    "RULE-SET,youtube_domain,Streaming",
    "RULE-SET,instagram_domain,Streaming",
    "RULE-SET,instagram_keyword,Streaming",
    "RULE-SET,twitch_domain,Streaming",
    "RULE-SET,twitch_keyword,Streaming",
    "RULE-SET,twitch_ip,Streaming,no-resolve",
    "RULE-SET,netflix_ip,Streaming,no-resolve",
    "RULE-SET,apple_tvplus_domain,Streaming",
    "RULE-SET,netflix_domain,Streaming",
    "RULE-SET,disney_domain,Streaming",
    "RULE-SET,spotify_domain,Streaming",
    "RULE-SET,douyin_domain,DIRECT",
    "RULE-SET,tiktok_domain,TikTok",
    "RULE-SET,telegram_domain,Telegram",
    "RULE-SET,line_domain,Telegram",
    "RULE-SET,line_ip,Telegram,no-resolve",
    "RULE-SET,whatsapp_domain,Telegram",
    "RULE-SET,whatsapp_keyword,Telegram",
    "RULE-SET,whatsapp_ip,Telegram,no-resolve",
    "RULE-SET,telegram_ip,Telegram,no-resolve",
    "RULE-SET,google_domain,Google",
    "RULE-SET,google_ip,Google,no-resolve",
    // Optional software rules: uncomment with their matching proxy groups above.
    // "RULE-SET,github_domain,GitHub",
    // "RULE-SET,apple_domain,Apple",
    // "RULE-SET,twitter_domain,Twitter",
    // "RULE-SET,twitter_ip,Twitter,no-resolve",
    // "RULE-SET,microsoft_domain,Microsoft",
    "RULE-SET,cryptocurrency_domain,Crypto",
    "RULE-SET,crypto_extra_domain,Crypto",
    "RULE-SET,paypal_domain,PayPal",
    "RULE-SET,finance_domain,PayPal",
    "RULE-SET,finance_custom_domain,PayPal",
    "RULE-SET,uk_banks_domain,PayPal",
    "RULE-SET,games_cn_domain,DIRECT",
    "RULE-SET,games_domain,Games",
    // 区域划分兜底
    "RULE-SET,cn_domain,DIRECT",
    "RULE-SET,cn_ip,DIRECT,no-resolve",
    "MATCH,兜底流量"
  ];

  // ==================== 规则来源 ====================
  config['rule-providers'] = {
    fakeip_filter: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://github.com/DustinWin/ruleset_geodata/releases/download/mihomo-ruleset/fakeip-filter.mrs" },
    fakeip_filter_extra: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/fakeip-filter-extra.mrs" },
    emby_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://cdn.jsdelivr.net/gh/666OS/rules@release/mihomo/domain/Emby.mrs" },
    emby_ip: { type: 'http', interval: 86400, behavior: 'ipcidr', format: 'mrs', url: "https://cdn.jsdelivr.net/gh/666OS/rules@release/mihomo/ip/Emby.mrs" },
    add_direct_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://cdn.jsdelivr.net/gh/Seven1echo/Yaml@main/rules/Seven1_Direct_Domain.mrs" },
    add_emby: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://cdn.jsdelivr.net/gh/Chunlion/Clash-Icons@main/Emby.mrs" },
    vowifi: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/UK-wifi-call.mrs" },
    vowifi_keyword: { type: 'http', interval: 86400, behavior: 'classical', format: 'yaml', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/UK-wifi-call-keyword-mihomo.yaml" },
    vowifi_ip: { type: 'http', interval: 86400, behavior: 'ipcidr', format: 'mrs', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/UK-wifi-call-ip.mrs" },
    douyin_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/douyin.mrs" },
    cn_ip: { type: 'http', interval: 86400, behavior: 'ipcidr', format: 'mrs', url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs" },
    private_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/private.mrs" },
    private_ip: { type: 'http', interval: 86400, behavior: 'ipcidr', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/private.mrs" },
    microsoft_cn_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/microsoft@cn.mrs" },
    apple_cn_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/apple@cn.mrs" },
    ai_not_cn_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ai-!cn.mrs" },
    youtube_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/youtube.mrs" },
    instagram_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/instagram_domain.mrs" },
    instagram_keyword: { type: 'http', interval: 86400, behavior: 'classical', format: 'yaml', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/instagram_domain-keyword-mihomo.yaml" },
    twitch_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/twitch_domain.mrs" },
    twitch_keyword: { type: 'http', interval: 86400, behavior: 'classical', format: 'yaml', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/twitch_domain-keyword-mihomo.yaml" },
    twitch_ip: { type: 'http', interval: 86400, behavior: 'ipcidr', format: 'mrs', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/twitch_ip.mrs" },
    netflix_ip: { type: 'http', interval: 86400, behavior: 'ipcidr', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/netflix.mrs" },
    apple_tvplus_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/apple-tvplus.mrs" },
    netflix_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/netflix.mrs" },
    disney_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/disney.mrs" },
    spotify_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/spotify.mrs" },
    tiktok_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/tiktok.mrs" },
    telegram_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/telegram.mrs" },
    line_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/line_domain.mrs" },
    line_ip: { type: 'http', interval: 86400, behavior: 'ipcidr', format: 'mrs', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/line_ip.mrs" },
    whatsapp_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/whatsapp_domain.mrs" },
    whatsapp_keyword: { type: 'http', interval: 86400, behavior: 'classical', format: 'yaml', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/whatsapp_domain-keyword-mihomo.yaml" },
    whatsapp_ip: { type: 'http', interval: 86400, behavior: 'ipcidr', format: 'mrs', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/whatsapp_ip.mrs" },
    telegram_ip: { type: 'http', interval: 86400, behavior: 'ipcidr', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/telegram.mrs" },
    google_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/google.mrs" },
    google_ip: { type: 'http', interval: 86400, behavior: 'ipcidr', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/google.mrs" },
    // 可选软件组规则源：与上方被注释的 GitHub / Apple / Twitter / Microsoft 组及规则一同启用。
    // github_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/github.mrs" },
    // apple_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/apple.mrs" },
    // twitter_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/twitter.mrs" },
    // twitter_ip: { type: 'http', interval: 86400, behavior: 'ipcidr', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/twitter.mrs" },
    // microsoft_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/microsoft.mrs" },
    cryptocurrency_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-cryptocurrency.mrs" },
    crypto_extra_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/Crypto-extra.mrs" },
    paypal_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/paypal.mrs" },
    finance_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-finance.mrs" },
    finance_custom_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/Finance-custom.mrs" },
    uk_banks_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/rules/UK-banks.mrs" },
    games_cn_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-games@cn.mrs" },
    games_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-games.mrs" },
    cn_domain: { type: 'http', interval: 86400, behavior: 'domain', format: 'mrs', url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs" }
  };
  for (const provider of Object.values(config['rule-providers'])) {
    if (provider.type === 'http') {
      provider['size-limit'] = 8 * 1024 * 1024;
      provider.proxy = '一键代理';
    }
  }
  return config;
}
