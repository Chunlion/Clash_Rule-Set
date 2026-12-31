from __future__ import annotations

import argparse
import ipaddress
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "rules"
LABEL_PATTERN = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
DOMAIN_PATTERN = rf"(?:{LABEL_PATTERN}\.)+{LABEL_PATTERN}"
# fake-ip-filter 的通配后缀：任一标签可为 *（Mihomo 后缀匹配将 * 当作通配标签，
# 如 stun.*.* 匹配 stun.example.com 与 eu.stun.twilio.com）。
WILDCARD_SUFFIX_PATTERN = rf"(?:{LABEL_PATTERN}|\*)(?:\.(?:{LABEL_PATTERN}|\*))*"
# Egern 侧可读的键 → 该键的规则形态。
KEYWORD_KEY = "domain_keyword_set"
PREFIXED_KEYS = {
    "domain_set": "domain",
}
ALLOWED_KEYS = (*PREFIXED_KEYS, "domain_suffix_set", KEYWORD_KEY, "domain_regex_set", "ip_cidr_set")


def load_source(path: Path) -> dict[str, list[str]]:
    source = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(source, dict) or not source or set(source) - set(ALLOWED_KEYS):
        raise ValueError(f"{path.name} contains unsupported rule types")
    for key, values in source.items():
        if not isinstance(values, list) or not values or any(not isinstance(value, str) for value in values):
            raise ValueError(f"{path.name}: {key} must contain a nonempty string list")
        if len(values) != len(set(values)):
            raise ValueError(f"{path.name}: {key} contains duplicate rules")
    if source.get("ip_cidr_set") and set(source) - {"ip_cidr_set"}:
        raise ValueError(f"{path.name}: ip_cidr_set cannot be mixed with domain rules")
    return source


def payload_lines(source: dict[str, list[str]], path: Path) -> set[str]:
    """生成 Mihomo domain behavior 文本规则集内容，供 MRS 编译与产物比对。

    domain behavior 的文本格式是**裸域名模式列表**（+.x / *.x / 精确域名），不是
    classical 规则语法。classical 行（domain-suffix,x）会被 rulesParse 原样当作
    域名字符串 Insert 进字典树（见 rules/provider/provider.go 与 domain_strategy.go），
    永不命中任何真实域名——2026-09-10 的五个规则集就是这样坏的。后缀必须写成 +.x：
    DomainTrie.Insert 见到前导 + 会同时写入裸键与点通配键，二者都参与匹配。
    """
    lines = set()
    for domain in source.get("domain_set", []):
        if not re.fullmatch(DOMAIN_PATTERN, domain):
            raise ValueError(f"{path.name} contains an invalid domain: {domain!r}")
        lines.add(domain)
    for suffix in source.get("domain_suffix_set", []):
        if not re.fullmatch(WILDCARD_SUFFIX_PATTERN, suffix):
            raise ValueError(f"{path.name} contains an invalid domain suffix: {suffix!r}")
        lines.add(f"+.{suffix}")
    for cidr in source.get("ip_cidr_set", []):
        try:
            ipaddress.ip_network(cidr, strict=True)
        except ValueError as error:
            raise ValueError(f"{path.name} contains an invalid CIDR: {cidr!r}") from error
        lines.add(cidr)
    return lines


def keyword_lines(source: dict[str, list[str]], path: Path) -> list[str]:
    """keyword 规则无法用 domain behavior 表达（字典树只存域名模式），
    单独输出为 classical behavior 的 YAML provider 负载，由规则引擎匹配。"""
    keywords = []
    for keyword in source.get(KEYWORD_KEY, []):
        if not keyword or "," in keyword or keyword.startswith(("+", "*", ".")):
            raise ValueError(f"{path.name} contains an invalid domain keyword: {keyword!r}")
        keywords.append(keyword)
    return keywords


def decode(mihomo: str, behavior: str, mrs_path: Path, temp: Path) -> set[str]:
    text_path = temp / "decoded.txt"
    subprocess.run(
        [mihomo, "convert-ruleset", behavior, "mrs", str(mrs_path), str(text_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    return {line.strip() for line in text_path.read_text(encoding="utf-8").splitlines() if line.strip()}


def compile_rules(mihomo: str, behavior: str, lines: set[str], target: Path, temp: Path) -> None:
    text_path = temp / "payload.txt"
    text_path.write_text("".join(f"{line}\n" for line in sorted(lines)), encoding="utf-8")
    subprocess.run(
        [mihomo, "convert-ruleset", behavior, "text", str(text_path), str(target)],
        check=True,
        capture_output=True,
        text=True,
    )


def regex_lines(source: dict[str, list[str]], path: Path) -> list[str]:
    """校验 domain_regex_set 语法，确保输出的 classical YAML 正则可被引擎解析。"""
    regexes = []
    for pattern in source.get("domain_regex_set", []):
        if not pattern or "," in pattern:
            raise ValueError(f"{path.name} contains an invalid domain regex: {pattern!r}")
        try:
            re.compile(pattern)
        except re.error as error:
            raise ValueError(f"{path.name} contains an invalid domain regex {pattern!r}: {error}") from error
        regexes.append(pattern)
    return regexes


def write_side_outputs(ruleset: str, source: dict[str, list[str]]) -> None:
    source_path = RULES_DIR / f"{ruleset}.yaml"
    regexes = regex_lines(source, source_path)
    regex_path = RULES_DIR / f"{ruleset}-regex-mihomo.yaml"
    if regexes:
        regex_path.write_text(
            yaml.safe_dump({"payload": [f"DOMAIN-REGEX,{pattern}" for pattern in regexes]}, sort_keys=False),
            encoding="utf-8",
        )
    elif regex_path.exists():
        regex_path.unlink()

    keywords = keyword_lines(source, source_path)
    keyword_path = RULES_DIR / f"{ruleset}-keyword-mihomo.yaml"
    if keywords:
        keyword_path.write_text(
            yaml.safe_dump(
                {"payload": [f"DOMAIN-KEYWORD,{keyword}" for keyword in keywords]}, sort_keys=False
            ),
            encoding="utf-8",
        )
    elif keyword_path.exists():
        keyword_path.unlink()


def check_side_outputs(ruleset: str, source: dict[str, list[str]]) -> None:
    source_path = RULES_DIR / f"{ruleset}.yaml"
    regexes = regex_lines(source, source_path)
    regex_path = RULES_DIR / f"{ruleset}-regex-mihomo.yaml"
    if regexes:
        if not regex_path.is_file():
            raise ValueError(f"{regex_path.name} is missing; rebuild the rules")
        expected = {"payload": [f"DOMAIN-REGEX,{pattern}" for pattern in regexes]}
        actual = yaml.safe_load(regex_path.read_text(encoding="utf-8"))
        if actual != expected:
            raise ValueError(f"{regex_path.name} is out of sync; rebuild the rules")
    elif regex_path.exists():
        raise ValueError(f"{regex_path.name} is stale; the source has no regex rules")

    keywords = keyword_lines(source, source_path)
    keyword_path = RULES_DIR / f"{ruleset}-keyword-mihomo.yaml"
    if keywords:
        if not keyword_path.is_file():
            raise ValueError(f"{keyword_path.name} is missing; rebuild the rules")
        expected = {"payload": [f"DOMAIN-KEYWORD,{keyword}" for keyword in keywords]}
        actual = yaml.safe_load(keyword_path.read_text(encoding="utf-8"))
        if actual != expected:
            raise ValueError(f"{keyword_path.name} is out of sync; rebuild the rules")
    elif keyword_path.exists():
        raise ValueError(f"{keyword_path.name} is stale; the source has no keyword rules")


def check_orphan_outputs() -> None:
    """确保 rules/ 下不存在缺少同名 YAML 源的残留产物。"""
    orphans = []
    for path in sorted(RULES_DIR.iterdir()):
        if not path.is_file():
            continue
        if path.suffix == ".mrs":
            source = RULES_DIR / f"{path.stem}.yaml"
        elif path.name.endswith("-keyword-mihomo.yaml"):
            source = RULES_DIR / f"{path.name.removesuffix('-keyword-mihomo.yaml')}.yaml"
        elif path.name.endswith("-regex-mihomo.yaml"):
            source = RULES_DIR / f"{path.name.removesuffix('-regex-mihomo.yaml')}.yaml"
        else:
            continue
        if not source.is_file():
            orphans.append(path.name)
    if orphans:
        raise ValueError(f"orphan rule artifacts without a YAML source: {orphans}")


def resolve_mihomo(path: str) -> str:
    """MRS 编译依赖外部 mihomo 核心；缺失时给出可执行的提示，而不是 subprocess 的裸 traceback。"""
    resolved = shutil.which(path) or (path if Path(path).is_file() else None)
    if resolved is None:
        raise SystemExit(
            f"mihomo not found: {path!r}. 用 --mihomo 指向 mihomo 可执行文件（版本需与产出 MRS 的核心一致）。"
        )
    return resolved


def process_ruleset(ruleset: str, mihomo_arg: str, check: bool, resolved_mihomo: list[str | None]) -> None:
    source_path = RULES_DIR / f"{ruleset}.yaml"
    mrs_path = RULES_DIR / f"{ruleset}.mrs"
    source = load_source(source_path)
    lines = payload_lines(source, source_path)
    behavior = "ipcidr" if source.get("ip_cidr_set") else "domain"

    if not lines:
        # 纯 keyword / regex 源无法编译 MRS（domain behavior 仅表达域名模式），只维护 side output。
        if check:
            if mrs_path.exists():
                raise ValueError(f"{mrs_path.name} is stale; the source has no domain/CIDR rules")
            check_side_outputs(ruleset, source)
            print(f"PASS: {ruleset}, classical-only, no MRS")
        else:
            if mrs_path.exists():
                mrs_path.unlink()
            write_side_outputs(ruleset, source)
            print(f"Built: {ruleset}, classical-only, no MRS")
        return

    with tempfile.TemporaryDirectory(prefix=f"{ruleset.lower()}-") as temp:
        if resolved_mihomo[0] is None:
            resolved_mihomo[0] = resolve_mihomo(mihomo_arg)
        mihomo = resolved_mihomo[0]
        if check:
            if not mrs_path.is_file():
                raise ValueError(f"{mrs_path.name} is missing; build the rule set first")
            if decode(mihomo, behavior, mrs_path, Path(temp)) != lines:
                raise ValueError(f"{mrs_path.name} is out of sync; rebuild the rules")
        else:
            built = Path(temp) / f"{ruleset}.mrs"
            compile_rules(mihomo, behavior, lines, built, Path(temp))
            if decode(mihomo, behavior, built, Path(temp)) != lines:
                raise ValueError(f"{ruleset}: rebuilt MRS does not reproduce the source rules")
            mrs_path.write_bytes(built.read_bytes())

    if check:
        check_side_outputs(ruleset, source)
    else:
        write_side_outputs(ruleset, source)

    print(f"{'PASS' if check else 'Built'}: {ruleset}, {len(lines)} rules, {behavior}")


def discover_rulesets() -> list[str]:
    # 选项同时从既有 MRS 产物与 YAML 源派生：新增规则集只有源文件时也能构建。
    # *-regex-mihomo / *-keyword-mihomo 是 classical side output，不是可构建的规则集。
    return sorted(
        {path.stem for path in RULES_DIR.glob("*.mrs")}
        | {
            path.stem
            for path in RULES_DIR.glob("*.yaml")
            if not (path.stem.endswith("-regex-mihomo") or path.stem.endswith("-keyword-mihomo"))
        }
    )


def main() -> None:
    rulesets = discover_rulesets()
    parser = argparse.ArgumentParser(
        description="Build Mihomo MRS rule sets from the Egern YAML sources in rules/"
    )
    parser.add_argument("--ruleset", choices=rulesets, default="UK-banks" if "UK-banks" in rulesets else rulesets[0])
    parser.add_argument("--all", action="store_true", help="process every rule set source in rules/")
    parser.add_argument("--mihomo", default="mihomo", help="Mihomo executable path")
    parser.add_argument("--check", action="store_true", help="check committed outputs against the source")
    args = parser.parse_args()

    targets = rulesets if args.all else [args.ruleset]
    resolved_mihomo: list[str | None] = [None]
    if args.all and args.check:
        check_orphan_outputs()
    for ruleset in targets:
        process_ruleset(ruleset, args.mihomo, args.check, resolved_mihomo)


if __name__ == "__main__":
    main()
