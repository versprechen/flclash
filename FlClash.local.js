// 最后修改时间：2027-01-02 13:14 CST
// ============================================================
// FlClash 本地扩展（自包含版）
//
// 基于 Perfect-Rules FlClash.js 的分组/分流结构改写：
//   - 不再依赖任何远程 rule-provider / 图标（不需要 cdn.jsdelivr.net）
//   - 规则全部内联为 GEOSITE / DOMAIN-SUFFIX 规则
//   - 所有代理组默认优先台湾
//   - Meta / Muse 相关域名统一归入 AI 组，避免同一会话被拆到不同出口
//   - 忽略机场塞进订阅里的流量/到期/官网等信息节点
//   - UDP 443（QUIC）直接拒绝，避免节点 UDP 不稳导致页面/长连接卡死
//   - 保留本机 FlClash 已验证的优化：fake-ip 198.18.0.1/16、msft 域名直连解析
//
// 用法：放到 FlClash「扩展脚本」里即可；也可以放进自己的仓库当远程脚本用。
// ============================================================

const main = (config) => {

  // ================================================================
  // 1. 基础设置
  // ================================================================

  config["mixed-port"] = 7890;
  config["mode"] = "rule";
  config["unified-delay"] = true;
  config["tcp-concurrent"] = false; // 原为 true，2027-01-02 为排查节点拨号间歇超时（字幕加载出错）改，可回溯
  config["log-level"] = "error";

  // 关闭 IPv6，避免 IPv4 / IPv6 出口不一致
  config["ipv6"] = false;
  config["allow-lan"] = false;
  config["find-process-mode"] = "strict";
  config["keep-alive-interval"] = 30;
  config["keep-alive-idle"] = 30;
  config["disable-keep-alive"] = false;

  // 不使用远程 rule-providers（本脚本规则已全部内联）
  delete config["rule-providers"];

  // ================================================================
  // 2. Profile
  // ================================================================

  config["profile"] = {
    "store-selected": true,
    "store-fake-ip": true
  };

  // ================================================================
  // 3. DNS
  // ================================================================

  const domesticDns = [
    "https://dns.alidns.com/dns-query",
    "https://doh.pub/dns-query"
  ];

  const foreignDns = [
    "https://doh.pub/dns-query"
  ]; // 2027-01-02 境外域名只用腾讯 DoH：阿里 DoH 对 youtube/facebook 等境外域名间歇返回污染 IP（实测 www.youtube.com 返回 31.13.92.37、i.ytimg.com 返回 104.244.42.197），腾讯 DoH 返回正确；Cloudflare/Google DoH 直连被重置、走节点也超时，可回溯

  config["dns"] = {
    "enable": true,
    "listen": "0.0.0.0:53",
    "prefer-h3": false,
    "ipv6": false,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",

    "fake-ip-filter": [
      "+.lan",
      "+.local",
      "+.localhost",
      "+.home.arpa",
      "time.*.com",
      "time.*.gov",
      "pool.ntp.org",
      "+.push.apple.com",
      "mesu.apple.com",
      "swscan.apple.com",
      "captive.apple.com",
      "connectivitycheck.gstatic.com",
      "connectivitycheck.android.com",
      "dns.msftncsi.com",
      "www.msftconnecttest.com",
      "www.msftncsi.com"
    ],

    "default-nameserver": [
      "223.5.5.5",
      "119.29.29.29"
    ],

    "nameserver": domesticDns,

    "nameserver-policy": {
      "dns.msftncsi.com": domesticDns,
      "www.msftconnecttest.com": domesticDns,
      "www.msftncsi.com": domesticDns,
      "geosite:cn": domesticDns,
      "geosite:private": domesticDns,
      "geosite:geolocation-!cn": foreignDns
    },

    "proxy-server-nameserver": domesticDns,
    "direct-nameserver": domesticDns,

    "fallback": foreignDns,

    "fallback-filter": {
      "geoip": true,
      "geoip-code": "CN",
      "geosite": [
        "gfw"
      ],
      "domain": [
        "+.google.com",
        "+.googleapis.com",
        "+.googlevideo.com",
        "+.youtube.com",
        "+.github.com",
        "+.openai.com",
        "+.chatgpt.com",
        "+.anthropic.com",
        "+.claude.ai"
      ]
    }
  };

  // ================================================================
  // 4. TUN
  // （FlClash App 会接管 stack / auto-detect-interface / dns-hijack 等，
  //   这里保持与本机 FlClash 已验证的脚本一致）
  // ================================================================

  config["tun"] = {
    "enable": true,
    "device": "FlClash",
    "stack": "gvisor",
    "dns-hijack": [
      "0.0.0.0:53"
    ],
    "auto-route": true,
    "auto-detect-interface": false,
    "strict-route": true,
    "mtu": 1280,
    "inet4-address": [
      "198.18.0.1/30"
    ],
    "auto-redirect": false,
    "disable-icmp-forwarding": true
  };

  // ================================================================
  // 5. Sniffer
  // ================================================================

  config["sniffer"] = {
    "enable": true,
    "parse-pure-ip": true,
    "force-dns-mapping": true,
    "override-destination": true,
    "sniff": {
      "HTTP": {
        "ports": [
          80,
          "8080-8880"
        ]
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
    "skip-domain": [
      "+.push.apple.com",
      "+.mijia.cloud"
    ]
  };

  // ================================================================
  // 6. NTP
  // ================================================================

  config["ntp"] = {
    "enable": true,
    "write-to-system": false,
    "server": "time.apple.com",
    "port": 123,
    "interval": 30
  };

  // ================================================================
  // 7. 机场原始节点（过滤信息节点）
  // ================================================================

  const infoNodeRegex = /官网|流量|剩余|到期|过期|套餐|订阅|重置|traffic|expire|expired|subscription|reset|official|website/i;

  function isInfoNode(name) {
    return infoNodeRegex.test(String(name || ""));
  }

  const originalProxies = Array.isArray(config["proxies"])
    ? config["proxies"]
    : [];

  const proxyNames = [];

  originalProxies.forEach((proxy) => {

    if (proxy && proxy.name && !isInfoNode(proxy.name)) {
      proxyNames.push(proxy.name);
    }

  });

  // ================================================================
  // 8. 机场原始代理组
  // ================================================================

  const originalGroups = Array.isArray(config["proxy-groups"])
    ? config["proxy-groups"]
    : [];

  // ================================================================
  // 9. 受管分组 / 内置目标
  // ================================================================

  const managedGroups = {

    "一键代理": true,
    "国内直连": true,

    "AI": true,
    "YouTube": true,
    "Google": true,
    "GitHub": true,
    "网络检测": true,
    "Netflix": true,
    "Spotify": true,
    "Steam": true,
    "Telegram": true,
    "TikTok": true,
    "Apple": true,
    "Microsoft": true,

    "香港": true,
    "台湾": true,
    "日本": true,
    "新加坡": true,
    "韩国": true,
    "美国": true,
    "加拿大": true,
    "英国": true,
    "其他地区": true

  };

  const builtinTargets = {

    "DIRECT": true,
    "REJECT": true,
    "REJECT-DROP": true,
    "PASS": true,
    "COMPATIBLE": true,
    "GLOBAL": true

  };

  // 分组图标：图标 PNG 放在本仓库 icons/ 目录下
  const iconBaseURL =
    "https://cdn.jsdelivr.net/gh/versprechen/flclash@main/icons/";

  const groupIcons = {

    "一键代理": "Proxy.png",
    "国内直连": "China.png",

    "AI": "AI.png",
    "YouTube": "YouTube.png",
    "Google": "Google.png",
    "GitHub": "GitHub.png",
    "网络检测": "Network-test.png",
    "Netflix": "Netflix.png",
    "Spotify": "Spotify.png",
    "Steam": "Steam.png",
    "Telegram": "Telegram.png",
    "TikTok": "TikTok.png",
    "Apple": "Apple.png",
    "Microsoft": "Microsoft.png",

    "香港": "Hong_Kong.png",
    "台湾": "Taiwan.png",
    "日本": "Japan.png",
    "新加坡": "Singapore.png",
    "韩国": "Korea.png",
    "美国": "United_States.png",
    "加拿大": "Other.png",
    "英国": "Other.png",
    "其他地区": "Other.png"

  };

  function getGroupIcon(name) {

    if (!groupIcons[name]) {
      return undefined;
    }

    return iconBaseURL + groupIcons[name];

  }

  // ================================================================
  // 10. 分组识别
  // ================================================================

  function isBusinessGroupName(name) {

    if (!name) {
      return false;
    }

    const text = String(name);

    const patterns = [

      /ai/i,
      /openai/i,
      /chatgpt/i,
      /claude/i,
      /gemini/i,

      /netflix/i,
      /disney/i,
      /disney\+/i,

      /youtube/i,
      /google/i,
      /github/i,

      /spotify/i,
      /steam/i,
      /tiktok/i,
      /telegram/i,

      /twitter/i,
      /x\.com/i,
      /facebook/i,
      /instagram/i,

      /流媒体/i,
      /媒体/i,
      /影音/i,
      /视频/i,

      /游戏/i,
      /游戏专用/i,

      /机场专用/i,
      /节点分流/i

    ];

    for (let i = 0; i < patterns.length; i++) {

      if (patterns[i].test(text)) {
        return true;
      }

    }

    return false;

  }

  function isAutoSelectGroup(name) {

    if (!name) {
      return false;
    }

    return (

      /自动选择/i.test(name) ||

      /auto[\s_-]*select/i.test(name) ||

      /auto[\s_-]*test/i.test(name) ||

      /测速/i.test(name)

    );

  }

  function isFailoverGroup(name) {

    if (!name) {
      return false;
    }

    return (

      /故障转移/i.test(name) ||

      /failover/i.test(name) ||

      /fallback/i.test(name)

    );

  }

  function isAllNodeName(name) {

    if (!name) {
      return false;
    }

    return (

      /全部节点/i.test(name) ||

      /所有节点/i.test(name) ||

      /全部/i.test(name) ||

      /all[\s_-]*nodes?/i.test(name) ||

      /all[\s_-]*proxies?/i.test(name)

    );

  }

  function getProxyComposition(group) {

    const result = {

      total: 0,
      actualNodes: 0,
      groups: 0,
      builtin: 0,
      unknown: 0

    };

    if (!group || !Array.isArray(group.proxies)) {
      return result;
    }

    result.total = group.proxies.length;

    group.proxies.forEach((item) => {

      if (!item) {
        return;
      }

      if (proxyNames.indexOf(item) !== -1) {
        result.actualNodes++;
        return;
      }

      if (builtinTargets[item]) {
        result.builtin++;
        return;
      }

      const referencedGroup = originalGroups.some((g) => {
        return g && g.name === item;
      });

      if (referencedGroup) {
        result.groups++;
        return;
      }

      result.unknown++;

    });

    return result;

  }

  function isAllNodesGroup(group) {

    if (!group || !group.name) {
      return false;
    }

    const name = String(group.name);

    if (isAllNodeName(name)) {
      return true;
    }

    if (isBusinessGroupName(name)) {
      return false;
    }

    const composition = getProxyComposition(group);

    if (composition.total === 0) {
      return false;
    }

    if (composition.actualNodes < 2) {
      return false;
    }

    const ratio = composition.actualNodes / composition.total;

    if (ratio < 0.3) {
      return false;
    }

    if (composition.groups > 0) {

      if (composition.actualNodes >= 5) {
        return true;
      }

      return false;

    }

    return true;

  }

  // ================================================================
  // 11. 保留机场基础分组
  // ================================================================

  const preservedGroups = [];

  originalGroups.forEach((group) => {

    if (!group || !group.name) {
      return;
    }

    if (managedGroups[group.name]) {
      return;
    }

    const isBasic =

      isAutoSelectGroup(group.name) ||

      isFailoverGroup(group.name) ||

      isAllNodesGroup(group);

    if (!isBasic) {
      return;
    }

    const copied = JSON.parse(JSON.stringify(group));

    delete copied["hidden"];

    preservedGroups.push(copied);

  });

  // 机场自动选择组统一转成 url-test（只包含真实节点）
  preservedGroups.forEach((group) => {

    if (!group || !group.name || !isAutoSelectGroup(group.name)) {
      return;
    }

    group.type = "url-test";
    group.proxies = proxyNames.slice();
    group.url = "https://www.gstatic.com/generate_204";
    group.interval = 300;
    group.timeout = 5000;
    group.tolerance = 50;
    group.lazy = true;
    group["max-failed-times"] = 3;
    group["expected-status"] = 204;

    delete group["disable-udp"];
    delete group["strategy"];

  });

  // 清理保留组里的失效引用（被删掉的组/信息节点），避免整份配置加载失败
  let finalPreservedGroups = preservedGroups.filter((group) => {

    return group && group.name && !managedGroups[group.name];

  });

  let preservedChanged = true;

  while (preservedChanged) {

    preservedChanged = false;

    const aliveNames = {};

    finalPreservedGroups.forEach((g) => {
      aliveNames[g.name] = true;
    });

    finalPreservedGroups = finalPreservedGroups.filter((group) => {

      if (Array.isArray(group.proxies)) {

        const keep = (name) => (
          proxyNames.indexOf(name) >= 0 ||
          builtinTargets[name] === true ||
          (aliveNames[name] === true && name !== group.name)
        );

        const before = group.proxies.length;

        group.proxies = group.proxies.filter(keep);

        if (before !== group.proxies.length) {
          preservedChanged = true;
        }

      }

      const hasProxies = Array.isArray(group.proxies) && group.proxies.length > 0;
      const hasUse = Array.isArray(group.use) && group.use.length > 0;

      if (!hasProxies && !hasUse) {
        preservedChanged = true;
        return false;
      }

      return true;

    });

  }

  // ================================================================
  // 12. 地区识别
  // ================================================================

  const regionPatterns = {

    "香港": [
      /香港/i,
      /\bHK\b/i,
      /HKG/i,
      /Hong\s*Kong/i,
      /HongKong/i
    ],

    "台湾": [
      /台湾/i,
      /台灣/i,
      /\bTW\b/i,
      /TPE/i,
      /KHH/i,
      /TSA/i,
      /Taiwan/i,
      /Taipei/i
    ],

    "日本": [
      /日本/i,
      /\bJP\b/i,
      /NRT/i,
      /HND/i,
      /KIX/i,
      /CTS/i,
      /FUK/i,
      /Japan/i,
      /Tokyo/i,
      /Osaka/i
    ],

    "新加坡": [
      /新加坡/i,
      /\bSG\b/i,
      /\bSIN\b/i,
      /XSP/i,
      /Singapore/i
    ],

    "韩国": [
      /韩国/i,
      /韓國/i,
      /\bKR\b/i,
      /ICN/i,
      /GMP/i,
      /PUS/i,
      /Korea/i,
      /Seoul/i
    ],

    "美国": [
      /美国/i,
      /\bUS\b/i,
      /\bUSA\b/i,
      /LAX/i,
      /SFO/i,
      /JFK/i,
      /SJC/i,
      /United\s*States/i,
      /America/i,
      /Los\s*Angeles/i,
      /San\s*Jose/i,
      /New\s*York/i
    ],

    "加拿大": [
      /加拿大/i,
      /Canada/i,
      /Toronto/i,
      /Vancouver/i,
      /Montreal/i
    ],

    "英国": [
      /英国/i,
      /\bUK\b/i,
      /\bGB\b/i,
      /United\s*Kingdom/i,
      /England/i,
      /London/i,
      /Manchester/i
    ]

  };

  function detectRegion(proxyName) {

    for (const region in regionPatterns) {

      if (!Object.prototype.hasOwnProperty.call(regionPatterns, region)) {
        continue;
      }

      const patterns = regionPatterns[region];

      for (let i = 0; i < patterns.length; i++) {

        if (patterns[i].test(proxyName)) {
          return region;
        }

      }

    }

    return "其他地区";

  }

  // ================================================================
  // 13. 构建地区节点列表
  // ================================================================

  const regionNodes = {

    "香港": [],
    "台湾": [],
    "日本": [],
    "新加坡": [],
    "韩国": [],
    "美国": [],
    "加拿大": [],
    "英国": [],
    "其他地区": []

  };

  originalProxies.forEach((proxy) => {

    if (!proxy || !proxy.name || isInfoNode(proxy.name)) {
      return;
    }

    const region = detectRegion(String(proxy.name));

    regionNodes[region].push(proxy.name);

  });

  const regionOrder = [

    "台湾",
    "香港",
    "日本",
    "新加坡",
    "韩国",
    "美国",
    "加拿大",
    "英国",
    "其他地区"

  ];

  // 地区组模式开关：true=手动选择(select)，false=自动测速(url-test)
  const MANUAL_REGIONS = {
    "台湾": false,
    "香港": false,
    "日本": false,
    "新加坡": false,
    "韩国": false,
    "美国": false,
    "加拿大": false,
    "英国": false,
    "其他地区": false
  };

  // ================================================================
  // 14. 地区 url-test 分组
  // ================================================================

  const regionGroups = [];

  regionOrder.forEach((region) => {

    const nodes = regionNodes[region];

    if (!nodes || nodes.length === 0) {
      return;
    }

    const regionGroup = MANUAL_REGIONS[region] ? {

      "name": region,
      "type": "select",
      "proxies": nodes

    } : {

      "name": region,
      "type": "url-test",
      "proxies": nodes,
      "url": "https://www.gstatic.com/generate_204",
      "interval": 300,
      "timeout": 5000,
      "tolerance": 50,
      "lazy": true,
      "max-failed-times": 3,
      "expected-status": 204

    };

    const icon = getGroupIcon(region);

    if (icon) {
      regionGroup["icon"] = icon;
    }

    regionGroups.push(regionGroup);

  });

  const availableRegions = regionGroups.map((group) => group.name);

  // ================================================================
  // 15. 国内直连 / 一键代理
  // ================================================================

  const domesticDirectGroup = {

    "name": "国内直连",
    "type": "select",
    "proxies": [
      "DIRECT"
    ]

  };

  const domesticIcon = getGroupIcon("国内直连");

  if (domesticIcon) {
    domesticDirectGroup["icon"] = domesticIcon;
  }

  const mainSelector = {

    "name": "一键代理",
    "type": "select",
    "proxies": availableRegions.concat([
      "国内直连"
    ])

  };

  const mainIcon = getGroupIcon("一键代理");

  if (mainIcon) {
    mainSelector["icon"] = mainIcon;
  }

  // ================================================================
  // 16. 业务分组
  // 所有代理组（含 AI / 一键代理）默认优先台湾
  // ================================================================

  const aiRegionOrder = [
    "台湾",
    "美国",
    "日本",
    "新加坡",
    "香港",
    "韩国",
    "加拿大",
    "英国",
    "其他地区"
  ];

  function createBusinessGroup(name) {

    let regionList = availableRegions.slice();

    if (name === "AI") {

      const ordered = aiRegionOrder.filter((r) => regionList.indexOf(r) >= 0);

      regionList = ordered.concat(regionList.filter((r) => ordered.indexOf(r) < 0));

    }

    const group = {

      "name": name,
      "type": "select",
      "proxies": regionList.concat([
        "国内直连"
      ])

    };

    const icon = getGroupIcon(name);

    if (icon) {
      group["icon"] = icon;
    }

    return group;

  }

  const businessGroups = [

    createBusinessGroup("AI"),
    createBusinessGroup("YouTube"),
    createBusinessGroup("Google"),
    createBusinessGroup("GitHub"),
    createBusinessGroup("Netflix"),
    createBusinessGroup("Spotify"),
    createBusinessGroup("Steam"),
    createBusinessGroup("Telegram"),
    createBusinessGroup("TikTok"),
    createBusinessGroup("Apple"),
    createBusinessGroup("Microsoft"),
    createBusinessGroup("网络检测")

  ];

  // ================================================================
  // 17. 最终分组
  // ================================================================

  config["proxy-groups"] =

    finalPreservedGroups
      .concat(businessGroups)
      .concat(regionGroups)
      .concat([
        domesticDirectGroup,
        mainSelector
      ]);

  // ================================================================
  // 18. 路由规则（全部内联，不再依赖远程 rule-providers）
  // ================================================================

  config["rules"] = [

    // --------------------------------------------------------------
    // 私有 / 局域网
    // --------------------------------------------------------------
    "DOMAIN-SUFFIX,lan,DIRECT",
    "DOMAIN-SUFFIX,local,DIRECT",
    "DOMAIN-SUFFIX,localhost,DIRECT",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",

    // --------------------------------------------------------------
    // 拒绝 QUIC（UDP 443），避免节点 UDP 转发不稳导致卡死/断联
    // 如果你的节点 UDP 很好、需要 HTTP/3，可以删掉这一行
    // --------------------------------------------------------------
    // "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", // 2027-01-02 停用：全局拒绝 QUIC 会挡住 www.youtube.com 的自动翻译字幕请求（小火箭只拒绝 googlevideo/youtubei 的 UDP、放行 www.youtube.com）；DNS 已改 doh.pub 后 UDP 解析可通，可回溯

    // --------------------------------------------------------------
    // 网络检测
    // --------------------------------------------------------------
    "DOMAIN,ipinfo.io,网络检测",
    "DOMAIN,api.ipify.org,网络检测",
    "DOMAIN,api64.ipify.org,网络检测",
    "DOMAIN,ifconfig.me,网络检测",
    "DOMAIN,icanhazip.com,网络检测",
    "DOMAIN,dnsleaktest.com,网络检测",
    "DOMAIN,www.dnsleaktest.com,网络检测",
    "DOMAIN,ipleak.net,网络检测",
    "DOMAIN,www.ipleak.net,网络检测",
    "DOMAIN-SUFFIX,browserleaks.com,网络检测",

    // --------------------------------------------------------------
    // AI（原 ai.yaml：GEOSITE,category-ai-!cn）
    // --------------------------------------------------------------
    "GEOSITE,category-ai-!cn,AI",

    // --------------------------------------------------------------
    // Meta / Muse 全链路归 AI，保持同一个出口
    // --------------------------------------------------------------
    "DOMAIN-SUFFIX,muse.ai,AI",
    "DOMAIN-SUFFIX,meta.ai,AI",
    "DOMAIN-SUFFIX,meta.com,AI",
    "DOMAIN-SUFFIX,facebook.com,AI",
    "DOMAIN-SUFFIX,facebook.net,AI",
    "DOMAIN-SUFFIX,fbcdn.net,AI",
    "DOMAIN-SUFFIX,fb.com,AI",
    "DOMAIN-SUFFIX,fbsbx.com,AI",
    "DOMAIN-SUFFIX,fbsbx.net,AI",
    "DOMAIN-SUFFIX,instagram.com,AI",
    "DOMAIN-SUFFIX,cdninstagram.com,AI",
    "DOMAIN-SUFFIX,messenger.com,AI",
    "DOMAIN-SUFFIX,whatsapp.com,AI",
    "DOMAIN-SUFFIX,whatsapp.net,AI",
    "DOMAIN-SUFFIX,metaaiusercontent.com,AI",
    "DOMAIN-SUFFIX,ecto1usercontent.com,AI",
    "DOMAIN-SUFFIX,d2wd4rtwmj1kpu.cloudfront.net,AI",
    "DOMAIN-SUFFIX,meta-agents-apps.workers.dev,AI",

    // --------------------------------------------------------------
    // YouTube（必须在 Google 之前）
    // --------------------------------------------------------------
    "GEOSITE,youtube,YouTube",

    // --------------------------------------------------------------
    // Google
    // --------------------------------------------------------------
    "GEOSITE,google,Google",

    // --------------------------------------------------------------
    // GitHub（原 github.yaml）
    // --------------------------------------------------------------
    "DOMAIN-SUFFIX,github.com,GitHub",
    "DOMAIN-SUFFIX,githubusercontent.com,GitHub",
    "DOMAIN-SUFFIX,githubassets.com,GitHub",

    // --------------------------------------------------------------
    // Netflix
    // --------------------------------------------------------------
    "GEOSITE,netflix,Netflix",

    // --------------------------------------------------------------
    // Spotify
    // --------------------------------------------------------------
    "GEOSITE,spotify,Spotify",

    // --------------------------------------------------------------
    // Steam
    // --------------------------------------------------------------
    "GEOSITE,steam,Steam",

    // --------------------------------------------------------------
    // Telegram
    // --------------------------------------------------------------
    "GEOSITE,telegram,Telegram",

    // --------------------------------------------------------------
    // TikTok
    // --------------------------------------------------------------
    "GEOSITE,tiktok,TikTok",

    // --------------------------------------------------------------
    // Apple
    // --------------------------------------------------------------
    "GEOSITE,apple,Apple",

    // --------------------------------------------------------------
    // Microsoft
    // --------------------------------------------------------------
    "GEOSITE,microsoft,Microsoft",

    // --------------------------------------------------------------
    // Private
    // --------------------------------------------------------------
    "GEOSITE,private,国内直连",
    "GEOIP,private,国内直连,no-resolve",

    // --------------------------------------------------------------
    // China
    // --------------------------------------------------------------
    "GEOSITE,cn,国内直连",
    "GEOIP,cn,国内直连,no-resolve",

    // --------------------------------------------------------------
    // 默认
    // --------------------------------------------------------------
    "MATCH,一键代理"

  ];

  return config;

};
