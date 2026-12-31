"""Generate the data section of the public JavaScript override scripts."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[1]
MARKER_START = "// BEGIN GENERATED: sync_js.py"
MARKER_END = "// END GENERATED: sync_js.py"

SCRIPT_SOURCES = (
    (ROOT / "Rule-Set_DNS-Leak.js", ROOT / "Rule-Set_DNS-Leak.yaml"),
    (ROOT / "Rule-Set_DNS-Leak_Lite.js", ROOT / "Rule-Set_DNS-Leak_Lite.yaml"),
)

# These are the public, static values consumed by main(config). Subscription
# providers are intentionally excluded because the JS script must preserve the
# providers already present in the user's imported configuration.
BASE_KEYS = (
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
    "external-controller",
    "external-ui",
    "external-ui-url",
)
DATA_KEYS = ("profile", "ntp", "tun", "sniffer", "hosts", "dns", "proxy-groups", "rules", "rule-providers")


def load_source(path: Path) -> dict[str, Any]:
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise SystemExit(f"读取 YAML 失败：{path.name}") from error
    if not isinstance(value, dict):
        raise SystemExit(f"YAML 顶层必须是映射：{path.name}")
    missing = [key for key in (*BASE_KEYS, *DATA_KEYS, "secret", "Anchor_PR") if key not in value]
    if missing:
        raise SystemExit(f"{path.name} 缺少生成字段：{', '.join(missing)}")
    return value


def generated_value(source: dict[str, Any]) -> dict[str, Any]:
    # YAML filters the subscription itself. JS must exclude the same labels
    # from dynamic groups without changing the imported subscription.
    match = re.fullmatch(r"\^\(\?i\)\(\?!\.\*(\(.+\))\)\.\*\$", source["Anchor_PR"]["filter"])
    if not match:
        raise SystemExit("Anchor_PR.filter 无法转换为 JS 的 exclude-filter")
    return {
        "base": {key: source[key] for key in BASE_KEYS},
        "secret": source["secret"],
        "excludeInfoFilter": "(?i)" + match[1],
        **{key: source[key] for key in DATA_KEYS},
    }


def render_block(source: dict[str, Any], newline: str) -> str:
    payload = json.dumps(
        generated_value(source),
        ensure_ascii=False,
        indent=2,
        separators=(",", ": "),
    )
    payload = payload.replace("\n", newline)
    return f"{MARKER_START}{newline}const GENERATED_CONFIG = {payload};{newline}{MARKER_END}"


def replace_block(text: str, block: str) -> str:
    markers = list(re.finditer(r"^// (?:BEGIN|END) GENERATED: sync_js\.py(?=\r?$)", text, re.M))
    if [m[0] for m in markers] != [MARKER_START, MARKER_END]:
        raise SystemExit("JS 必须包含且只包含一对有序的生成区块标记")
    return text[:markers[0].start()] + block + text[markers[1].end():]


def check_syntax(path: Path, text: str) -> None:
    node = shutil.which("node")
    if not node:
        raise SystemExit("未找到 node，无法执行 JS 语法检查")
    result = subprocess.run(
        [node, "--check", "-"], input=text.encode("utf-8"), capture_output=True,
    )
    if result.returncode:
        raise SystemExit(f"JS 语法检查失败：{path.name}")


def sync_one(js_path: Path, yaml_path: Path, check: bool) -> bool:
    source = load_source(yaml_path)
    with js_path.open(encoding="utf-8", newline="") as handle:
        original = handle.read()
    newline = "\r\n" if "\r\n" in original else "\n"
    expected = replace_block(original, render_block(source, newline))
    changed = expected != original
    check_syntax(js_path, original if check else expected)
    if changed and check:
        raise SystemExit(f"{js_path.name} 生成区块与 YAML 不同步，请运行 scripts/sync_js.py")
    if changed:
        js_path.write_bytes(expected.encode("utf-8"))
    return changed


def main() -> None:
    parser = argparse.ArgumentParser(description="从公开 YAML 生成两份 JS 的纯数据区块")
    parser.add_argument("--check", action="store_true", help="只检查生成区块与 JS 语法，不写文件")
    args = parser.parse_args()
    changed = sum(sync_one(js_path, yaml_path, args.check) for js_path, yaml_path in SCRIPT_SOURCES)
    print("JS 生成区块和语法检查通过" if args.check else f"JS 语法检查通过，已更新 {changed} 份文件。")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
