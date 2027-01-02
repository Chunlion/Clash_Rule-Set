from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import yaml

import build_rules


ROOT = Path(__file__).resolve().parents[1]
PAIRS = (
    "Rule-Set_DNS-Leak",
    "Rule-Set_DNS-Leak_Lite",
)
BUILTIN_TARGETS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
QUIC_BLOCK_RULE = "AND,((NETWORK,UDP),(DST-PORT,443),(NOT,((OR,((RULE-SET,cn_domain),(RULE-SET,private_domain),(RULE-SET,private_ip,no-resolve),(RULE-SET,cn_ip,no-resolve)))))),REJECT"
RULE_PROVIDER_SIZE_LIMIT = 8 * 1024 * 1024
# behavior 与 format 必须配对：domain/ipcidr 走 MRS 二进制集，classical 走 YAML 文本集
# （如 rules/<名称>-keyword-mihomo.yaml，DOMAIN-KEYWORD 等无法编译为 MRS 的条目）。
RULE_PROVIDER_FORMATS_BY_BEHAVIOR = {
    "domain": {"mrs"},
    "ipcidr": {"mrs"},
    "classical": {"yaml"},
}
# fake-ip-filter 的规范收敛形态：只允许 rule-set 引用，内联条目一律移入
# rules/fakeip-filter-extra.yaml——改一处，六份配置同时生效。
EXPECTED_FAKEIP_FILTER = [
    "rule-set:fakeip_filter",
    "rule-set:fakeip_filter_extra",
    "rule-set:google_fcm",
    "rule-set:vowifi",
    "rule-set:vowifi_keyword",
    "rule-set:cn_domain",
    "rule-set:private_domain",
    "rule-set:add_direct_domain",
]
LOCAL_RULE_URL_PREFIX = "https://raw.githubusercontent.com/Chunlion/Clash_Rule-Set/main/"
# 只允许公开内容进仓库：设备定制配置与运行时状态必须留在本地。
PRIVATE_CONFIG_NAMES = (
    "F50.yaml",
    "F50-FakeIP.yaml",
    "F50-分享版.yaml",
    "F50-分享版-FakeIP.yaml",
    "Sparkle.yaml",
    "Bettbox.yaml",
    "FlClash.yaml",
    "bowel.yaml",
    "FlClash-Android.yaml",
    "Tailscale.yaml",
    "Egern 精细分流.yaml",
)
PRIVATE_PATH_PREFIXES = ("private-download/",)
RUNTIME_STATE_NAMES = ("cache.db",)
SECRET_MARKERS = (b"tskey-", b"auth-key:", b"token=", b"&sub=")
# 本文件本身定义上述特征串，扫描时按定义跳过。
SECRET_SCAN_EXEMPT = ("scripts/validate.py",)
INFO_FILTER_TOKENS = (
    "获取",
    "下次",
    "版本",
    "官址",
    "已用",
    "联系",
    "贩卖",
    "倒卖",
    "地址",
    "说明",
    "教程",
    "关注",
    "加入",
    "used",
    "total",
    "email",
    "panel",
    "channel",
    "author",
)
CRITICAL_KEYS = (
    "mixed-port",
    "mode",
    "find-process-mode",
    "allow-lan",
    "bind-address",
    "tcp-concurrent",
    "unified-delay",
    "keep-alive-idle",
    "keep-alive-interval",
    "log-level",
    "ipv6",
    "profile",
    "ntp",
    "external-controller",
    "external-ui-name",
    "external-ui",
    "secret",
    "external-ui-url",
    "tun",
    "sniffer",
    "hosts",
    "dns",
    "rule-providers",
)
NODE_RENDER = r"""
const fs = require('fs');
const vm = require('vm');
const source = fs.readFileSync(process.argv[1], 'utf8');
const input = fs.readFileSync(0, 'utf8').trim();
const context = {};
vm.createContext(context);
vm.runInContext(source, context);
const initialConfig = input ? JSON.parse(input) : { proxies: [], 'proxy-providers': {} };
const config = context.main(initialConfig);
process.stdout.write(JSON.stringify(config));
"""


class DuplicateKeyLoader(yaml.SafeLoader):
    """拒绝显式重复键。

    PyYAML 默认让后出现的键静默覆盖前者：手维护的长配置里写重一个 `rules:` 或 `dns:`
    段落，等于悄悄丢掉半份配置且无任何告警。合并键（`<<`）的覆盖语义是 YAML 规范行为，
    这里只查显式键。
    """

    def construct_mapping(self, node: Any, deep: bool = False) -> Any:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                continue
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise yaml.YAMLError(f"duplicate key {key!r} (line {key_node.start_mark.line + 1})")
            seen.add(key)
        return super().construct_mapping(node, deep)


def load_yaml(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as file:
        try:
            config = yaml.load(file, Loader=DuplicateKeyLoader)
        except yaml.YAMLError as error:
            raise AssertionError(f"{path.name}: invalid YAML: {error}") from error
    if not isinstance(config, dict):
        raise AssertionError(f"{path.name}: top-level config must be a mapping")
    return config


def load_js(path: Path, initial_config: dict[str, Any] | None = None) -> dict[str, Any]:
    try:
        subprocess.run(["node", "--check", str(path)], check=True, capture_output=True, text=True)
        result = subprocess.run(
            ["node", "-e", NODE_RENDER, str(path)],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            input=json.dumps(initial_config or {"proxies": [], "proxy-providers": {}}),
            timeout=30,
        )
    except FileNotFoundError as error:
        raise AssertionError("node not found; install Node.js to render the JS configs") from error
    config = json.loads(result.stdout)
    if not isinstance(config, dict):
        raise AssertionError(f"{path.name}: main() must return a config object")
    return config


def validate_local_rule_provider(name: str, provider_name: str, provider: dict[str, Any]) -> None:
    """本地规则 URL 必须指向仓库内真实产物：domain/ipcidr 为 .mrs，classical 为 .yaml。"""
    url = provider.get("url", "")
    if not url.startswith(LOCAL_RULE_URL_PREFIX):
        return
    expected_suffix = ".mrs" if provider.get("behavior") in {"domain", "ipcidr"} else ".yaml"
    rule_path = (ROOT / url.removeprefix(LOCAL_RULE_URL_PREFIX)).resolve()
    if not rule_path.is_relative_to(ROOT) or not rule_path.is_file() or rule_path.suffix != expected_suffix:
        raise AssertionError(f"{name}: local rule provider {provider_name!r} file is missing")


def validate_references(name: str, config: dict[str, Any]) -> None:
    groups = config.get("proxy-groups", [])
    rules = config.get("rules", [])
    providers = config.get("rule-providers", {})
    group_names = [group["name"] for group in groups]

    if len(group_names) != len(set(group_names)):
        raise AssertionError(f"{name}: duplicate proxy-group names")

    known_targets = set(group_names) | BUILTIN_TARGETS
    for rule in rules:
        parts = rule.split(",")
        if len(parts) >= 3:
            target = parts[-1] if parts[0] in {"AND", "OR"} else parts[2]
            if target not in known_targets:
                raise AssertionError(f"{name}: unknown rule target {target!r}")
        for provider in re.findall(r"(?:^|\()RULE-SET,([^,)]+)", rule):
            if provider not in providers:
                raise AssertionError(f"{name}: unknown rule provider {provider!r}")

    for group in groups:
        for target in group.get("proxies", []):
            if target not in known_targets:
                raise AssertionError(f"{name}: group {group['name']!r} references {target!r}")

    dns = config.get("dns", {})
    fake_ip_filter = dns.get("fake-ip-filter", [])
    inline_entries = [item for item in fake_ip_filter if not item.startswith("rule-set:")]
    if inline_entries:
        raise AssertionError(
            f"{name}: fake-ip-filter must reference rule sets only; "
            f"move inline entries into rules/fakeip-filter-extra.yaml: {inline_entries}"
        )
    if "rule-set:fakeip_filter_extra" not in fake_ip_filter:
        raise AssertionError(f"{name}: fake-ip-filter must reference rule-set:fakeip_filter_extra")
    for item in fake_ip_filter:
        provider_name = item.removeprefix("rule-set:")
        provider = providers.get(provider_name)
        if not provider or provider.get("behavior") not in {"domain", "classical"}:
            raise AssertionError(f"{name}: invalid fake-ip rule provider {provider_name!r}")

    for policy_key in dns.get("nameserver-policy", {}):
        if policy_key.startswith("rule-set:"):
            provider_name = policy_key.removeprefix("rule-set:")
            provider = providers.get(provider_name)
            if not provider or provider.get("behavior") not in {"domain", "classical"}:
                raise AssertionError(f"{name}: invalid nameserver-policy rule provider {provider_name!r}")

    # 当前配置选择不启用额外的 DNS fallback 解析。
    if "fallback" in dns or "fallback-filter" in dns:
        raise AssertionError(f"{name}: dns fallback/fallback-filter is not enabled in this configuration")
    if dns.get("respect-rules") is not True:
        raise AssertionError(f"{name}: dns respect-rules must be enabled")

    for provider_name in config.get("tun", {}).get("route-exclude-address-set", []):
        provider = providers.get(provider_name)
        if not provider or provider.get("behavior") != "ipcidr":
            raise AssertionError(f"{name}: invalid TUN route-exclude provider {provider_name!r}")

    for provider_name, provider in providers.items():
        if provider.get("type") == "http" and provider.get("proxy") != "一键代理":
            raise AssertionError(f"{name}: remote rule provider {provider_name!r} must use 一键代理")
        if provider.get("type") != "http":
            continue

        if provider.get("size-limit") != RULE_PROVIDER_SIZE_LIMIT:
            raise AssertionError(
                f"{name}: remote rule provider {provider_name!r} must use "
                f"size-limit {RULE_PROVIDER_SIZE_LIMIT}"
            )

        behavior = provider.get("behavior")
        rule_format = provider.get("format")
        allowed_formats = RULE_PROVIDER_FORMATS_BY_BEHAVIOR.get(behavior)
        if allowed_formats is None:
            raise AssertionError(f"{name}: invalid rule provider behavior {behavior!r}")
        if rule_format not in allowed_formats:
            raise AssertionError(
                f"{name}: rule provider {provider_name!r} with behavior {behavior!r} "
                f"must use format {'/'.join(sorted(allowed_formats))}"
            )
        validate_local_rule_provider(name, provider_name, provider)


def normalized_groups(config: dict[str, Any]) -> list[dict[str, Any]]:
    groups = []
    for source in config["proxy-groups"]:
        group = dict(source)
        group.pop("exclude-filter", None)
        groups.append(group)
    return groups


REGION_ANCHOR_KEYS = ("HK", "MO", "TW", "JP", "KR", "SG", "US", "EU")
SHARED_ANCHOR_KEYS = (
    "Anchor_PR",
    "Anchor_HK",
    "Anchor_MO",
    "Anchor_TW",
    "Anchor_JP",
    "Anchor_KR",
    "Anchor_SG",
    "Anchor_US",
    "Anchor_HOME",
    "Anchor_EU",
    "Anchor_OT",
)


def _split_top_level_branches(expr: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    escaped = False
    for ch in expr:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            buf.append(ch)
            escaped = True
        elif ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth -= 1
            buf.append(ch)
        elif ch == "|" and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return parts


def _extract_filter_tokens(expr: str) -> list[str]:
    tokens: list[str] = []
    for branch in _split_top_level_branches(expr):
        code_group = re.fullmatch(r"\(\?<!\[a-z\]\)\(\?:(.+)\)\(\?!\[a-z\]\)", branch)
        if code_group:
            tokens.extend(_split_top_level_branches(code_group.group(1)))
        else:
            tokens.append(branch)
    return tokens


def _assert_unique_regex_tokens(label: str, expr: str) -> None:
    seen: set[str] = set()
    duplicates: list[str] = []
    for token in _extract_filter_tokens(expr):
        normalized = token.lower()
        if normalized in seen:
            duplicates.append(token)
        seen.add(normalized)
    if duplicates:
        raise AssertionError(f"{label}: duplicate filter token(s): {duplicates}")


def validate_region_filters(config: dict[str, Any]) -> None:
    region_bodies: list[str] = []
    for key in REGION_ANCHOR_KEYS:
        pattern = config[f"Anchor_{key}"]
        match = re.fullmatch(r"\^\(\?i\)\(\?=\[\^·\]\*\((.+)\)\)\.\*\$", pattern)
        if not match:
            raise AssertionError(f"Anchor_{key}: unexpected region filter wrapper")
        body = match.group(1)
        _assert_unique_regex_tokens(f"Anchor_{key}", body)
        region_bodies.append(body)

    expected_other = "^(?i)(?![^·]*(DIRECT|直接连接|" + "|".join(region_bodies) + ")).*$"
    if config["Anchor_OT"] != expected_other:
        raise AssertionError("Anchor_OT must match the exact negation of DIRECT|直接连接 and all region anchors")

    home_match = re.fullmatch(r"\^\(\?i\)\(\?=\.\*\((.+)\)\)\.\*\$", config["Anchor_HOME"])
    if not home_match:
        raise AssertionError("Anchor_HOME: unexpected residential filter wrapper")
    _assert_unique_regex_tokens("Anchor_HOME", home_match.group(1))

    pr_match = re.fullmatch(r"\^\(\?i\)\(\?!\.\*\((.+)\)\)\.\*\$", config["Anchor_PR"]["filter"])
    if not pr_match:
        raise AssertionError("Anchor_PR.filter: unexpected info filter wrapper")
    _assert_unique_regex_tokens("Anchor_PR.filter", pr_match.group(1))

    samples = {
        "HK": [
            "HK01", "hk_02", "Hong Kong", "HKBN01", "PCCW01",
            "HK 01 | 100GB", "HK 01 | No1", "SmarTone 01", "Tsim Sha Tsui",
        ],
        "MO": ["MO01", "路氹 01", "Cotai 02", "CTM 01"],
        "TW": ["TW01", "HiNet01", "中华电信 01", "Chunghwa 02", "基隆 01"],
        "JP": ["JP03", "JP 01 | 50 GB", "Fukuoka 01", "SoftBank 02", "Kobe 01", "日本 · 香港中转"],
        "KR": ["KR01", "SKT 01", "LG U+ 01", "Daegu 01"],
        "SG": ["SG01", "Singtel 01", "StarHub 02", "Woodlands 01"],
        "US": ["US02", "US 01 | No 1", "美国 01 | AT&T 家宽", "PDX 01", "Santa Clara 02"],
        "EU": [
            "GB", "GB01", "GBR", "NO1", "NO 1", "no01", "NO", "SE", "IT", "AT",
            "BE", "IS", "MT", "MLT", "DE01", "UK_02",
            "Slovenia 01", "Serbia 01", "Moldova 01", "Düsseldorf 01", "Edinburgh 01", "RTM 01",
        ],
        "OT": [
            "Hongqi", "MUSIC", "No.01", "No. 01", "No1", "100GB", "10GB",
            "SHK01", "South Africa 01", "RUSSIA 01", "PANAMA 01",
        ],
    }
    # Python 要求全局大小写标记位于开头，Mihomo 模板将它放在 ^ 后。
    filters = {
        key: re.compile(config[f"Anchor_{key}"].replace("^(?i)", "(?i)^"))
        for key in samples
    }
    for region, names in samples.items():
        for name in names:
            matches = [key for key, pattern in filters.items() if pattern.search(name)]
            if matches != [region]:
                raise AssertionError(f"{name}: expected {region}, matched {matches}")
    for excluded_name in ("DIRECT", "直接连接"):
        matches = [key for key, pattern in filters.items() if pattern.search(excluded_name)]
        if matches:
            raise AssertionError(f"{excluded_name}: expected no region match, matched {matches}")

    home_filter = re.compile(config["Anchor_HOME"].replace("^(?i)", "(?i)^"))
    for name in ("美国 01 | AT&T 家宽", "日本 商宽 01", "US Residential 01", "UK FTTH 02", "SG Home-IP"):
        if not home_filter.search(name):
            raise AssertionError(f"Anchor_HOME: expected {name!r} to match")
    for name in ("HK01", "日本 专线 IPLC", "Singapore BGP 01"):
        if home_filter.search(name):
            raise AssertionError(f"Anchor_HOME: expected {name!r} NOT to match")


def subscription_fixture() -> dict[str, Any]:
    names = ("Google", "Google-node", "VoWiFi", "香港 Naive HTTPS/H2", "德国 XHTTP")
    proxies = [
        {"name": name, "type": "http", "server": "127.0.0.1", "port": 65530}
        for name in names
    ]
    proxies[-1]["server"] = "node.example.invalid"
    proxies[-1]["dialer-proxy"] = "Google"
    return {
        "proxies": proxies,
        "hosts": {
            "node.example.invalid": "edge.example.invalid.",
            "edge.example.invalid": ["final.example.invalid"],
            "final.example.invalid": ["192.0.2.8", "2001:db8::8"],
            "unused.example.invalid": "192.0.2.9",
        },
        "proxy-providers": {
            "sample": {
                "type": "inline",
                "payload": [dict(proxies[0], name="provider-node", **{"dialer-proxy": "Google"})],
                "override": {"dialer-proxy": "VoWiFi"},
            },
        },
        "dns": {
            "proxy-server-nameserver": ["https://10.0.0.53/dns-query#Google&h3=true"],
            "proxy-server-nameserver-policy": {
                "final.example.invalid": "https://10.0.0.53/dns-query#VoWiFi",
            },
        },
    }


def validate_subscription_override(stem: str, template: dict[str, Any]) -> None:
    initial = subscription_fixture()
    rendered = load_js(ROOT / f"{stem}.js", initial)
    expected_names = ["Google-node-2", "Google-node", "VoWiFi-node", "香港 Naive HTTPS/H2", "德国 XHTTP"]
    if [node["name"] for node in rendered["proxies"]] != expected_names:
        raise AssertionError(f"{stem}: conflicting node rename mismatch")
    if rendered["proxy-groups"] != template["proxy-groups"] or rendered["rules"] != template["rules"]:
        raise AssertionError(f"{stem}: conflicting node changed generated groups or rules")
    sample = rendered["proxy-providers"]["sample"]
    if (rendered["proxies"][-1]["dialer-proxy"], sample["payload"][0]["dialer-proxy"],
            sample["override"]["dialer-proxy"]) != ("Google-node-2", "Google-node-2", "VoWiFi-node"):
        raise AssertionError(f"{stem}: conflicting node dialer references were lost")
    dns = rendered["dns"]
    if "https://10.0.0.53/dns-query#Google-node-2&h3=true" not in dns["proxy-server-nameserver"]:
        raise AssertionError(f"{stem}: conflicting node DNS reference was lost")
    if dns["proxy-server-nameserver-policy"].get("final.example.invalid") != "https://10.0.0.53/dns-query#VoWiFi-node":
        raise AssertionError(f"{stem}: alias-target DNS policy or node reference was lost")
    for host in ("node.example.invalid", "edge.example.invalid", "final.example.invalid"):
        if rendered["hosts"].get(host) != initial["hosts"][host]:
            raise AssertionError(f"{stem}: proxy hosts alias chain was truncated")
    if "unused.example.invalid" in rendered["hosts"]:
        raise AssertionError(f"{stem}: unrelated hosts mapping was retained")

    # Retained inbound and provider settings must still refer to the original node.
    initial["listeners"] = [{"name": "local", "type": "http", "port": 10080, "proxy": "Google"}]
    initial["tunnels"] = [
        {"network": ["tcp"], "address": "127.0.0.1:10081", "target": "127.0.0.1:10082", "proxy": "Google"},
        "tcp,127.0.0.1:10083,127.0.0.1:10084,VoWiFi",
    ]
    initial["proxy-providers"]["remote"] = {"type": "http", "proxy": "Google"}
    references = load_js(ROOT / f"{stem}.js", initial)
    if (references["listeners"][0]["proxy"], references["tunnels"][0]["proxy"],
            references["tunnels"][1].split(",")[-1], references["proxy-providers"]["remote"]["proxy"]) != (
            "Google-node-2", "Google-node-2", "VoWiFi-node", "Google-node-2"):
        raise AssertionError(f"{stem}: retained node references were lost")
    del initial["proxy-providers"]["remote"]

    # Invalid subscription aliases must not make the JS renderer loop indefinitely.
    initial["hosts"]["final.example.invalid"] = "node.example.invalid"
    cycle = load_js(ROOT / f"{stem}.js", initial)
    if cycle["hosts"].get("final.example.invalid") != "node.example.invalid":
        raise AssertionError(f"{stem}: alias traversal did not terminate with original mappings")


def validate_mihomo(stem: str, mihomo: str = "mihomo") -> None:
    # Validate actual YAML and JS templates through the core without downloading providers.
    mihomo_bin = build_rules.resolve_mihomo(mihomo)
    yaml_config = load_yaml(ROOT / f"{stem}.yaml")
    js_config = load_js(ROOT / f"{stem}.js", subscription_fixture())
    with tempfile.TemporaryDirectory(prefix="mihomo-config-") as directory:
        home = Path(directory)
        for label, config in (("yaml", yaml_config), ("js", js_config)):
            if label == "yaml":
                config["proxy-providers"] = {
                    "sample": {"type": "inline", "payload": subscription_fixture()["proxies"][3:4],
                               "filter": config["Anchor_PR"]["filter"]}
                }
            for name, provider in config["rule-providers"].items():
                url = provider["url"]
                if url.startswith(LOCAL_RULE_URL_PREFIX):
                    source = ROOT / url.removeprefix(LOCAL_RULE_URL_PREFIX)
                    destination = home / source.name
                    shutil.copyfile(source, destination)
                    replacement = {"type": "file", "path": destination.name,
                                   "behavior": provider["behavior"], "format": provider["format"]}
                else:
                    value = {"domain": "+.unrelated.invalid", "ipcidr": "203.0.113.0/24",
                             "classical": "DOMAIN,unrelated.invalid"}[provider["behavior"]]
                    replacement = {"type": "inline", "behavior": provider["behavior"], "payload": [value]}
                config["rule-providers"][name] = replacement
            path = home / f"{stem}-{label}.json"
            path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
            result = subprocess.run(
                [mihomo_bin, "-d", directory, "-f", str(path), "-t"],
                capture_output=True, text=True, timeout=30,
            )
            if result.returncode:
                raise AssertionError(f"{stem}.{label}: Mihomo config test failed:\n{result.stdout}{result.stderr}")
            print(f"PASS Mihomo -t {stem}.{label}")


def validate_pair(stem: str) -> None:
    yaml_config = load_yaml(ROOT / f"{stem}.yaml")
    js_config = load_js(ROOT / f"{stem}.js")

    validate_references(f"{stem}.yaml", yaml_config)
    validate_references(f"{stem}.js", js_config)
    validate_region_filters(yaml_config)

    for key in CRITICAL_KEYS:
        if yaml_config.get(key) != js_config.get(key):
            raise AssertionError(f"{stem}: YAML/JS mismatch at {key}")
    if "global-client-fingerprint" in yaml_config or "global-client-fingerprint" in js_config:
        raise AssertionError(f"{stem}: global-client-fingerprint was removed by Mihomo")
    if yaml_config.get("keep-alive-idle") != 600 or yaml_config.get("keep-alive-interval") != 60:
        raise AssertionError(f"{stem}: TCP keep-alive settings mismatch")

    dns = yaml_config["dns"]
    if dns.get("use-hosts") is not True or dns.get("use-system-hosts") is not True:
        raise AssertionError(f"{stem}: configured and system hosts must be enabled")
    # fake-ip-filter 只允许规范化的 rule-set 引用；JS 侧由 CRITICAL_KEYS 的 dns 一致性兜底。
    if dns.get("fake-ip-filter") != EXPECTED_FAKEIP_FILTER:
        raise AssertionError(f"{stem}: fake-ip-filter must match the canonical rule-set references")
    policy = dns["nameserver-policy"]
    if policy.get("rule-set:vowifi_keyword") != policy["rule-set:vowifi"]:
        raise AssertionError(f"{stem}: ePDG keyword DNS must use the VoWiFi policy")
    keys = list(policy)
    if keys.index("rule-set:vowifi_keyword") != keys.index("rule-set:vowifi") + 1:
        raise AssertionError(f"{stem}: ePDG keyword DNS policy order mismatch")

    expected_private_addresses = [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ]
    sniffer = yaml_config["sniffer"]
    if sniffer.get("override-destination") is not False or sniffer.get("parse-pure-ip") is not False:
        raise AssertionError(f"{stem}: global sniffer overrides must remain conservative")
    if sniffer.get("skip-dst-address") != expected_private_addresses:
        raise AssertionError(f"{stem}: sniffer private destination exclusions mismatch")

    provider_filter = yaml_config.get("Anchor_PR", {}).get("filter", "")
    js_info_filters = [
        group.get("exclude-filter", "")
        for group in js_config["proxy-groups"]
        if group.get("include-all")
    ]
    if not js_info_filters:
        raise AssertionError(f"{stem}: JS config must filter subscription information nodes")
    for token in INFO_FILTER_TOKENS:
        if token not in provider_filter:
            raise AssertionError(f"{stem}: YAML subscription filter missing {token!r}")
        if any(token not in item for item in js_info_filters):
            raise AssertionError(f"{stem}: JS subscription filter missing {token!r}")

    for name in ("香港 Naive HTTPS/H2", "德国 XHTTP", "香港 Naive QUIC/H3", "US HTTP"):
        if not re.search(provider_filter.replace("^(?i)", "(?i)^"), name) or any(
            re.search(pattern, name) for pattern in js_info_filters
        ):
            raise AssertionError(f"{stem}: valid protocol node filtered: {name}")
    for name in ("官网 https://example.invalid", "剩余流量", "HTTPS://example.invalid"):
        if re.search(provider_filter.replace("^(?i)", "(?i)^"), name) or any(
            not re.search(pattern, name) for pattern in js_info_filters
        ):
            raise AssertionError(f"{stem}: subscription info not filtered: {name}")

    if normalized_groups(yaml_config) != normalized_groups(js_config):
        raise AssertionError(f"{stem}: YAML/JS proxy-group mismatch")
    if yaml_config["rules"] != js_config["rules"]:
        raise AssertionError(f"{stem}: YAML/JS rule order mismatch")
    if yaml_config["rules"][0] != QUIC_BLOCK_RULE:
        raise AssertionError(f"{stem}: QUIC block rule must be first")

    expected_ntp = {
        "enable": True,
        "write-to-system": False,
        "server": "time.apple.com",
        "port": 123,
        "interval": 30,
        "dialer-proxy": "DIRECT",
    }
    if yaml_config.get("ntp") != expected_ntp:
        raise AssertionError(f"{stem}: NTP settings mismatch")

    for group in yaml_config["proxy-groups"]:
        if group["type"] == "select" and group.get("proxies"):
            if group.get("default-selected") != group["proxies"][0]:
                raise AssertionError(
                    f"{stem}: select group {group['name']!r} must explicitly default to its first proxy"
                )
        if group.get("include-all"):
            excluded_types = {item.lower() for item in group.get("exclude-type", "").split("|")}
            if "direct" not in excluded_types:
                raise AssertionError(f"{stem}: include-all groups must exclude direct outbound proxies")

        if group["type"] == "fallback":
            if group.get("empty-fallback") != "REJECT" or group.get("expected-status") != 204:
                raise AssertionError(f"{stem}: fallback groups must reject empty members and require HTTP 204")
            if (
                group.get("interval") != 30
                or group.get("timeout") != 2000
                or group.get("max-failed-times") != 1
                or group.get("lazy") is not True
            ):
                raise AssertionError(f"{stem}: fallback health-check settings mismatch")
        elif group["type"] == "url-test":
            if group.get("empty-fallback") != "REJECT" or group.get("expected-status") != 204:
                raise AssertionError(f"{stem}: url-test groups must reject empty members and require HTTP 204")
            if (
                group.get("interval") != 120
                or group.get("timeout") != 2000
                or group.get("max-failed-times") != 1
                or group.get("tolerance") != 50
                or group.get("lazy") is not True
            ):
                raise AssertionError(f"{stem}: url-test settings mismatch")
        elif group["type"] == "load-balance":
            if group.get("empty-fallback") != "REJECT" or group.get("expected-status") != 204:
                raise AssertionError(f"{stem}: load-balance groups must reject empty members and require HTTP 204")
            if (
                group.get("interval") != 180
                or group.get("timeout") != 2000
                or group.get("max-failed-times") != 2
                or group.get("strategy") != "sticky-sessions"
                or group.get("lazy") is not True
            ):
                raise AssertionError(f"{stem}: load-balance groups must use lazy sticky sessions")
        elif group["type"] == "select" and group.get("include-all") and group.get("empty-fallback") != "REJECT":
            raise AssertionError(f"{stem}: dynamic select groups must reject empty members")

    group_names = {group["name"] for group in yaml_config["proxy-groups"]}
    if {"低倍率节点", "高倍率节点", "AI备用"} & group_names:
        raise AssertionError(f"{stem}: removed proxy groups must not be restored")
    for required_group in ("YouTube", "Streaming", "Telegram", "Emby", "AI Services"):
        if required_group not in group_names:
            raise AssertionError(f"{stem}: missing required service group {required_group!r}")
    ai_group = next(group for group in yaml_config["proxy-groups"] if group["name"] == "AI Services")
    if ai_group.get("default-selected") != "家宽节点":
        raise AssertionError(f"{stem}: AI Services must default to 家宽节点")
    if "add_emby" in yaml_config["rule-providers"] or any(
        "Chunlion/Clash-Icons" in str(provider.get("url", ""))
        for provider in yaml_config["rule-providers"].values()
    ):
        raise AssertionError(f"{stem}: private add_emby rule provider must not be present in public templates")
    for public_emby_provider in ("emby_domain", "emby_ip"):
        if public_emby_provider not in yaml_config["rule-providers"]:
            raise AssertionError(f"{stem}: missing public Emby rule provider {public_emby_provider!r}")
    if stem.endswith("_Lite"):
        if "全局均衡" in group_names:
            raise AssertionError(f"{stem}: Lite config must not add load-balance background checks")
    elif "全局均衡" not in group_names:
        raise AssertionError(f"{stem}: full config must provide global load balancing")

    private_dns_config = load_js(
        ROOT / f"{stem}.js",
        {
            "secret": "custom-dashboard-secret",
            "global-client-fingerprint": "chrome",
            "proxies": [
                {"name": "node-a", "type": "ss", "server": "edge.node.example"},
                {"name": "node-b", "type": "trojan", "server": "api.other.net"},
            ],
            "proxy-providers": {},
            "hosts": {
                "edge.node.example": "10.0.0.8",
                "+.node.example": "10.0.0.9",
                "unrelated.example": "203.0.113.10",
            },
            "dns": {
                "nameserver": [
                    "https://10.0.0.53/dns-query",
                    "https://11.1.1.1/dns-query",
                    "https://dns.google/dns-query",
                ],
                "proxy-server-nameserver": ["tls://192.168.1.1", "223.5.5.5"],
                "nameserver-policy": {
                    "+.node.example": ["10.0.0.53"],
                    "unrelated.example": ["203.0.113.53"],
                },
                "proxy-server-nameserver-policy": {
                    "api.other.net": ["192.168.1.53"],
                },
            },
        },
    )
    if private_dns_config.get("secret") != "custom-dashboard-secret":
        raise AssertionError(f"{stem}: JS override replaced the existing dashboard secret")
    if "global-client-fingerprint" in private_dns_config:
        raise AssertionError(f"{stem}: JS override retained deprecated global fingerprint")

    for provider_type in ("http", "file", "inline"):
        provider = {"type": provider_type}
        if provider_type == "inline":
            provider["payload"] = [{"name": "inline-node", "server": "edge.node.example"}]
        rendered = load_js(
            ROOT / f"{stem}.js",
            {
                "proxy-providers": {"subscription": provider},
                "hosts": {
                    "edge.node.example": "10.0.0.8",
                    "sub.second.node.example": "alias.example",
                    "alias.example": "10.0.0.9",
                    "unrelated.example": "10.0.0.10",
                },
                "dns": {
                    "nameserver-policy": {"+.node.example": ["10.0.0.53"]},
                    "proxy-server-nameserver-policy": {"edge.node.example": ["10.0.0.54"], "+.second.node.example": ["10.0.0.55"]},
                },
            },
        )
        if rendered["hosts"].get("edge.node.example") != "10.0.0.8":
            raise AssertionError(f"{stem}: {provider_type} provider lost its node hosts mapping")
        if "unrelated.example" in rendered["hosts"]:
            raise AssertionError(f"{stem}: {provider_type} retained unrelated hosts")
        if provider_type != "inline":
            if rendered["hosts"].get("sub.second.node.example") != "alias.example" or rendered["hosts"].get("alias.example") != "10.0.0.9":
                raise AssertionError(f"{stem}: {provider_type} lost wildcard node alias chain")
            unknown = load_js(ROOT / f"{stem}.js", {
                "proxy-providers": {"subscription": provider},
                "hosts": {"unknown.example": "10.0.0.11"},
            })
            if unknown["hosts"].get("unknown.example") != "10.0.0.11":
                raise AssertionError(f"{stem}: {provider_type} lost hosts without DNS hints")
        policy = rendered["dns"].get("proxy-server-nameserver-policy", {})
        if policy.get("+.node.example") != ["10.0.0.53"] or policy.get("edge.node.example") != ["10.0.0.54"]:
            raise AssertionError(f"{stem}: {provider_type} provider lost its node DNS policy")

    proxy_nameservers = private_dns_config["dns"]["proxy-server-nameserver"]
    for private_nameserver in (
        "https://10.0.0.53/dns-query",
        "https://11.1.1.1/dns-query",
        "tls://192.168.1.1",
    ):
        if private_nameserver not in proxy_nameservers:
            raise AssertionError(f"{stem}: JS override did not preserve private DNS {private_nameserver!r}")
    if "https://dns.google/dns-query" in proxy_nameservers:
        raise AssertionError(f"{stem}: JS override retained a redundant public DNS server")

    proxy_hosts = private_dns_config["hosts"]
    for proxy_host in ("edge.node.example", "+.node.example"):
        if proxy_host not in proxy_hosts:
            raise AssertionError(f"{stem}: JS override did not preserve proxy hosts entry {proxy_host!r}")
    if "unrelated.example" in proxy_hosts:
        raise AssertionError(f"{stem}: JS override retained an unrelated hosts entry")
    if proxy_hosts.get("services.googleapis.cn") != ["services.googleapis.com"]:
        raise AssertionError(f"{stem}: mandatory Google Play hosts entry mismatch")

    proxy_policy = private_dns_config["dns"].get("proxy-server-nameserver-policy", {})
    for policy_key in ("+.node.example", "api.other.net"):
        if policy_key not in proxy_policy:
            raise AssertionError(f"{stem}: JS override did not preserve proxy DNS policy {policy_key!r}")
    if "unrelated.example" in proxy_policy:
        raise AssertionError(f"{stem}: JS override retained an unrelated DNS policy")

    validate_subscription_override(stem, js_config)

    rules = yaml_config["rules"]
    if rules.index("RULE-SET,apple_tvplus_domain,Streaming") >= rules.index("RULE-SET,apple_cn_domain,DIRECT"):
        raise AssertionError(f"{stem}: Apple TV+ must precede Apple CN")
    domestic = "AND,((RULE-SET,cn_domain),(OR,((RULE-SET,ai_not_cn_domain),(RULE-SET,games_domain),(RULE-SET,disney_domain),(RULE-SET,finance_domain)))),DIRECT"
    if rules.index(domestic) >= min(rules.index(rule) for rule in (
        "RULE-SET,ai_not_cn_domain,AI Services",
        "RULE-SET,games_domain,Games",
        "RULE-SET,disney_domain,Streaming",
        "RULE-SET,finance_domain,PayPal",
    )):
        raise AssertionError(f"{stem}: domestic exceptions must precede service rules")
    for expected_rule in (
        "RULE-SET,youtube_domain,YouTube",
        "RULE-SET,twitch_domain,YouTube",
        "RULE-SET,twitch_ip,YouTube,no-resolve",
        "RULE-SET,spotify_domain,YouTube",
        "RULE-SET,netflix_domain,Streaming",
        "RULE-SET,netflix_ip,Streaming,no-resolve",
        "RULE-SET,disney_domain,Streaming",
        "RULE-SET,instagram_domain,Telegram",
    ):
        if expected_rule not in rules:
            raise AssertionError(f"{stem}: missing expected routing rule {expected_rule!r}")
    if rules.index("RULE-SET,ai_custom_regex,AI Services") >= rules.index("RULE-SET,google_domain,Google"):
        raise AssertionError(f"{stem}: Vertex AI must precede Google")
    if rules.index("RULE-SET,add_direct_domain,DIRECT") >= rules.index("RULE-SET,google_domain,Google"):
        raise AssertionError(f"{stem}: add_direct_domain must precede overseas service rules")

    cn_index = rules.index("RULE-SET,games_cn_domain,DIRECT")
    games_index = yaml_config["rules"].index("RULE-SET,games_domain,Games")
    if cn_index >= games_index:
        raise AssertionError(f"{stem}: games_cn_domain must precede games_domain")

    print(
        f"PASS {stem}: "
        f"{len(yaml_config['proxy-groups'])} groups, "
        f"{len(yaml_config['rules'])} rules, "
        f"{len(yaml_config['rule-providers'])} providers"
    )


def collect_remote_rule_providers() -> dict[str, int]:
    providers: dict[str, int] = {}
    for stem in PAIRS:
        config = load_yaml(ROOT / f"{stem}.yaml")
        for provider in config.get("rule-providers", {}).values():
            if provider.get("type") == "http":
                url = provider["url"]
                size_limit = provider["size-limit"]
                if url in providers and providers[url] != size_limit:
                    raise AssertionError(f"{url}: inconsistent size-limit across configurations")
                providers[url] = size_limit
    return dict(sorted(providers.items()))


def collect_external_ui_urls() -> dict[str, set[str]]:
    """收集 YAML 与 JS 模板中的第三方 external-ui-url。"""
    urls: dict[str, set[str]] = {}
    for stem in PAIRS:
        configs = (
            (f"{stem}.yaml", load_yaml(ROOT / f"{stem}.yaml")),
            (f"{stem}.js", load_js(ROOT / f"{stem}.js")),
        )
        for source_name, config in configs:
            url = config.get("external-ui-url")
            if isinstance(url, str) and url.startswith(("http://", "https://")):
                urls.setdefault(url, set()).add(source_name)
    return dict(sorted(urls.items()))


def probe_url(url: str, size_limit: int | None = None) -> tuple[int, int | None] | str:
    """探测 URL；规则源下载时同时验证响应大小。"""
    last_error = "unknown error"
    methods = ("GET",) if size_limit is not None else ("HEAD", "GET")
    for method in methods:
        for _attempt in range(2):
            request = urllib.request.Request(url, method=method, headers={"User-Agent": "Clash-Rule-Set-CI"})
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    status = response.status
                    if size_limit is None:
                        return status, None

                    content_length = response.headers.get("Content-Length")
                    if content_length is not None and int(content_length) > size_limit:
                        return f"HTTP {status} -> {content_length} bytes exceeds {size_limit} bytes"

                    content = response.read(size_limit + 1)
                    if len(content) > size_limit:
                        return f"HTTP {status} -> response exceeds {size_limit} bytes"
                    if not content or (url.endswith(".mrs") and not content.startswith(bytes.fromhex("28b52ffd"))):
                        last_error = f"{method} -> empty response or invalid MRS frame header"
                        continue
                    if url.endswith(".yaml"):
                        try:
                            data = yaml.safe_load(content)
                        except yaml.YAMLError:
                            data = None
                        if not isinstance(data, dict) or not isinstance(data.get("payload"), list) or not data["payload"]:
                            last_error = f"{method} -> invalid or empty YAML payload"
                            continue
                    return status, len(content)
            except urllib.error.HTTPError as error:
                last_error = f"{method} -> HTTP {error.code}"
                if error.code in {403, 408, 425, 429} or 500 <= error.code < 600:
                    continue
                break  # 部分源不支持 HEAD，改用 GET。
            except (OSError, ValueError) as error:
                last_error = f"{method} -> {error}"
    return last_error


def check_remote_urls() -> None:
    failures = []
    for url, size_limit in collect_remote_rule_providers().items():
        result = probe_url(url, size_limit)
        if isinstance(result, tuple):
            status, size = result
            print(f"PASS rule source {url}: HTTP {status}, {size} bytes")
        else:
            print(f"FAIL rule source {url}: {result}")
            failures.append(url)
    for url, sources in collect_external_ui_urls().items():
        result = probe_url(url)
        if isinstance(result, tuple):
            status, _ = result
            print(f"PASS external-ui-url {url} ({', '.join(sorted(sources))}): HTTP {status}")
        else:
            print(f"FAIL external-ui-url {url} ({', '.join(sorted(sources))}): {result}")
            failures.append(f"external-ui-url: {url}")
    if failures:
        raise AssertionError(f"{len(failures)} unreachable rule source(s): {failures}")


def check_public_boundary() -> None:
    """确保私有设备配置与凭据从未进入版本库。"""
    if not (ROOT / ".git").exists():
        print("SKIP public boundary check: not a git working tree")
        return
    result = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True)
    if result.returncode:
        raise AssertionError("git ls-files failed; the public/local file boundary cannot be verified")
    tracked = [path for path in result.stdout.decode("utf-8").split("\0") if path]

    ignored = {
        line.strip().lstrip("/")
        for line in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    for name in PRIVATE_CONFIG_NAMES + RUNTIME_STATE_NAMES:
        if name not in ignored:
            raise AssertionError(f".gitignore must keep {name!r} local-only")

    for path in tracked:
        if (
            path in PRIVATE_CONFIG_NAMES
            or path in RUNTIME_STATE_NAMES
            or path.startswith(PRIVATE_PATH_PREFIXES)
        ):
            raise AssertionError(f"private file {path!r} must not be tracked")
        if path in SECRET_SCAN_EXEMPT:
            continue
        file_path = ROOT / path
        if not file_path.is_file():
            continue
        content = file_path.read_bytes()
        for marker in SECRET_MARKERS:
            if marker in content:
                raise AssertionError(
                    f"tracked file {path!r} contains credential marker {marker.decode()!r}"
                )
    print(f"PASS public boundary: {len(tracked)} tracked files, no private configs or credentials")


def match_domain_suffix(host: str, suffix: str) -> bool:
    """按 Mihomo DomainTrie 的 `+.` 与单标签 `*` 语义匹配域名后缀。"""
    host_labels = host.lower().rstrip(".").split(".")
    pattern_labels = suffix.lower().split(".")
    if len(host_labels) < len(pattern_labels):
        return False
    tail = host_labels[-len(pattern_labels):]
    return all(pat == "*" or label == pat for label, pat in zip(tail, pattern_labels))


def match_domain_ruleset(source: dict[str, list[str]], host: str) -> bool:
    normalized = host.lower().rstrip(".")
    if normalized in source.get("domain_set", []):
        return True
    if any(match_domain_suffix(normalized, suffix) for suffix in source.get("domain_suffix_set", [])):
        return True
    if any(keyword.lower() in normalized for keyword in source.get("domain_keyword_set", [])):
        return True
    if any(re.search(pattern, normalized) for pattern in source.get("domain_regex_set", [])):
        return True
    return False


def match_ip_ruleset(source: dict[str, list[str]], address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return any(ip in ipaddress.ip_network(cidr, strict=True) for cidr in source.get("ip_cidr_set", []))


def validate_custom_rulesets() -> None:
    """对核心自维护规则集执行正反样例回归断言，防止误改导致静默漏匹配或过度命中。"""
    domain_cases: dict[str, tuple[list[str], list[str]]] = {
        "AI-custom": (
            [
                "cdn.openaimerge.com",
                "aiplatform.googleapis.com",
                "us-central1-aiplatform.googleapis.com",
                "europe-west4-aiplatform.googleapis.com",
            ],
            [
                "sub.cdn.openaimerge.com",
                "aiplatform.googleapis.com.evil.example",
                "www.googleapis.com",
                "bad_region-aiplatform.googleapis.com",
            ],
        ),
        "UK-wifi-call": (
            [
                "epdg.epc.mnc010.mcc234.pub.3gppnetwork.org",
                "epdg.epc.mnc001.mcc460.pub.3gppnetwork.org",
                "epdg.ims.2degrees.net.nz",
                "crl.t-mobile.com",
                "a.entsrv-uk.vodafone.com",
            ],
            [
                "www.vodafone.com",
                "t-mobile.com",
                "example.com",
            ],
        ),
        "fakeip-filter-extra": (
            [
                "fcm.googleapis.com",
                "android.apis.google.com",
                "node.tail123.ts.net",
                "nas.home.arpa",
                "stun.twilio.com",
                "eu.stun.twilio.com",
                "turn.example.com",
                "client.todesk.com",
                "api.sunlogin.oray.com",
                "1.0.168.192.in-addr.arpa",
            ],
            [
                "www.google.com",
                "googleapis.com",
                "openai.com",
                "stun.l.google.com",
            ],
        ),
        "UK-banks": (
            [
                "monzo.com",
                "app.monzo.com",
                "www.hsbc.co.uk",
                "online.lloydsbank.co.uk",
                "www.chase.co.uk",
                "api.revolut.com",
            ],
            [
                "notmonzo.com",
                "example.co.uk",
            ],
        ),
        "Wise": (
            [
                "wise.com",
                "api.wise.com",
                "transferwise.com",
                "online.ifastgb.com",
            ],
            [
                "otherwise.com",
                "ifast.com",
            ],
        ),
        "Finance-custom": (
            [
                "www.klarna.com",
                "app.trading212.com",
                "lemonadefi.app.link",
                "yonder.qover.com",
            ],
            [
                "sub.yonder.qover.com",
                "qover.com",
                "example.com",
            ],
        ),
    }

    rules_dir = ROOT / "rules"
    for ruleset, (must_match, must_not_match) in domain_cases.items():
        source = build_rules.load_source(rules_dir / f"{ruleset}.yaml")
        for sample in must_match:
            if not match_domain_ruleset(source, sample):
                raise AssertionError(f"{ruleset}: expected domain sample {sample!r} to match")
        for sample in must_not_match:
            if match_domain_ruleset(source, sample):
                raise AssertionError(f"{ruleset}: expected domain sample {sample!r} NOT to match")

    ip_cases: dict[str, tuple[list[str], list[str]]] = {
        "UK-wifi-call-ip": (["124.6.181.102"], ["124.6.181.103", "1.1.1.1"]),
    }
    for ruleset, (must_match, must_not_match) in ip_cases.items():
        source = build_rules.load_source(rules_dir / f"{ruleset}.yaml")
        for sample in must_match:
            if not match_ip_ruleset(source, sample):
                raise AssertionError(f"{ruleset}: expected IP sample {sample!r} to match")
        for sample in must_not_match:
            if match_ip_ruleset(source, sample):
                raise AssertionError(f"{ruleset}: expected IP sample {sample!r} NOT to match")

    print(f"PASS custom ruleset regression: {len(domain_cases) + len(ip_cases)} rulesets verified")


def check_rule_set_sources() -> None:
    """每个规则产物都必须有同名 YAML 源，且所有 YAML 源与 classical side output 合法且同步。"""
    rules_dir = ROOT / "rules"
    try:
        build_rules.check_cross_ruleset_conflicts()
        build_rules.check_orphan_outputs()
        rulesets = build_rules.discover_rulesets()
        for ruleset in rulesets:
            source_path = rules_dir / f"{ruleset}.yaml"
            source = build_rules.load_source(source_path)
            lines = build_rules.payload_lines(source, source_path)
            if lines and not (rules_dir / f"{ruleset}.mrs").is_file():
                raise ValueError(f"{ruleset}.mrs is missing; build the rule set first")
            build_rules.check_side_outputs(ruleset, source)
    except ValueError as error:
        raise AssertionError(str(error)) from error
    print(f"PASS rule sources: {len(rulesets)} rule sets validated with matching outputs")


def validate_public_template_consistency() -> None:
    """保证完整版与 Lite 版在共享锚点与共享规则源命名/定义上保持一致。"""
    full = load_yaml(ROOT / f"{PAIRS[0]}.yaml")
    lite = load_yaml(ROOT / f"{PAIRS[1]}.yaml")
    for key in SHARED_ANCHOR_KEYS:
        if full.get(key) != lite.get(key):
            raise AssertionError(f"Full/Lite anchor drift at {key}")
    full_providers = full["rule-providers"]
    lite_providers = lite["rule-providers"]
    missing = sorted(set(lite_providers) - set(full_providers))
    if missing:
        raise AssertionError(f"Full template missing Lite rule-provider key(s): {missing}")
    for name in sorted(set(lite_providers) & set(full_providers)):
        if full_providers[name] != lite_providers[name]:
            raise AssertionError(f"Full/Lite rule-provider mismatch at {name!r}")
    print(f"PASS Full/Lite consistency: {len(SHARED_ANCHOR_KEYS)} anchors, {len(lite_providers)} shared providers")


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate Clash rule-set configs")
    parser.add_argument(
        "--check-urls", action="store_true",
        help="probe every remote rule source and external UI URL",
    )
    parser.add_argument("--check-mihomo", action="store_true", help="test both templates with the installed Mihomo core")
    parser.add_argument(
        "--mihomo",
        default=os.environ.get("MIHOMO_PATH") or "mihomo",
        help="Mihomo executable path for --check-mihomo (defaults to MIHOMO_PATH env var or 'mihomo')",
    )
    args = parser.parse_args()
    check_public_boundary()
    check_rule_set_sources()
    validate_custom_rulesets()
    validate_public_template_consistency()
    for stem in PAIRS:
        validate_pair(stem)
        if args.check_mihomo:
            validate_mihomo(stem, args.mihomo)
    if args.check_urls:
        check_remote_urls()


if __name__ == "__main__":
    main()
