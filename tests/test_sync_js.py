import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts import sync_js


class SyncJavaScriptTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "fixture.js"
        self.source = sync_js.SCRIPT_SOURCES[1][1]
        self.head = "// 头部\r\nconst MIRROR_PREFIX = '';\r\n"
        self.tail = "\r\nfunction main(config) { return config; }\r\n"
        self.block = f"{sync_js.MARKER_START}\r\nconst GENERATED_CONFIG = {{}};\r\n{sync_js.MARKER_END}"

    def write(self, text):
        self.path.write_bytes(text.encode("utf-8"))

    def test_only_data_changes_and_second_run_is_byte_identical(self):
        self.write(self.head + self.block + self.tail)
        self.assertTrue(sync_js.sync_one(self.path, self.source, check=False))
        first = self.path.read_bytes()
        text = first.decode("utf-8")
        self.assertTrue(text.startswith(self.head + sync_js.MARKER_START))
        self.assertTrue(text.endswith(sync_js.MARKER_END + self.tail))
        self.assertNotIn("\n", text.replace("\r\n", ""))
        payload = text.split("const GENERATED_CONFIG = ", 1)[1].split(";\r\n// END", 1)[0]
        data = json.loads(payload)
        source = sync_js.load_source(self.source)
        self.assertEqual(data["rules"], source["rules"])
        self.assertEqual(data["proxy-groups"], source["proxy-groups"])
        self.assertNotIn("proxy-providers", data)
        self.assertFalse(sync_js.sync_one(self.path, self.source, check=False))
        self.assertFalse(sync_js.sync_one(self.path, self.source, check=True))
        self.assertEqual(first, self.path.read_bytes())

    def test_check_rejects_drift_without_writing(self):
        self.write(self.block)
        with self.assertRaisesRegex(SystemExit, "不同步"):
            sync_js.sync_one(self.path, self.source, check=True)
        self.assertEqual(self.block.encode(), self.path.read_bytes())

    def test_missing_duplicate_or_reversed_markers_are_rejected(self):
        start, end = sync_js.MARKER_START, sync_js.MARKER_END
        for text in ("", start, end, f"{end}\n{start}", f"{start}\n{start}\n{end}"):
            with self.subTest(text=text), self.assertRaises(SystemExit):
                sync_js.replace_block(text, self.block)

    def test_invalid_handwritten_syntax_blocks_writes(self):
        self.write(self.block + "\nfunction main( {")
        before = self.path.read_bytes()
        for check in (True, False):
            with self.subTest(check=check), self.assertRaisesRegex(SystemExit, "语法"):
                sync_js.sync_one(self.path, self.source, check)
            self.assertEqual(before, self.path.read_bytes())

    def test_repeated_main_calls_are_independent(self):
        test = """
const before = JSON.stringify(GENERATED_CONFIG);
const input = { 'proxy-providers': {fixture: {type: 'file'}} };
const result = main(input);
if (!result['proxy-providers'].fixture) throw Error('provider lost');
result.dns.nameserver.length = 0;
result['proxy-groups'][0].proxies.length = 0;
result.rules.length = 0;
const next = main({});
if (!next.dns.nameserver.length || !next.rules.length || !next['proxy-groups'][0].proxies.length)
  throw Error('shared state');
if (before !== JSON.stringify(GENERATED_CONFIG)) throw Error('generated data mutated');
"""
        for path, _ in sync_js.SCRIPT_SOURCES:
            with self.subTest(path=path.name):
                subprocess.run(["node", "-"], input=path.read_bytes() + test.encode(), check=True)


if __name__ == "__main__":
    unittest.main()
