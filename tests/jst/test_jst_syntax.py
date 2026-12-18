#!/usr/bin/env python3
"""Parse and Duktape compile-only checks for every webui .jst template.

Environment:
  JST_BIN   path to the jst executable (default: jst from PATH)
  JST_JSTS  path to the jst repository's jsts/ directory (provides includes/php.jst)

jst expects jst_prefix.js and jst_suffix.js in /usr/video_analytics/, resolves
files and includes relative to the current directory, and exits 0 on
--parse-only even when it fails, so output is checked as well.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
STYLES = REPOSITORY_ROOT / "source" / "Styles"
TEMPLATE_DIR = Path("/usr/video_analytics")


def run(command, cwd):
    return subprocess.run(
        command,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        check=False,
    )


class JstSyntaxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        jst_bin = os.environ.get("JST_BIN", "jst")
        cls.jst_bin = shutil.which(jst_bin)
        if cls.jst_bin is None:
            raise RuntimeError("jst executable not found: {!r} (set JST_BIN)".format(jst_bin))

        for name in ("jst_prefix.js", "jst_suffix.js"):
            if not (TEMPLATE_DIR / name).is_file():
                raise RuntimeError("{} is missing from {}".format(name, TEMPLATE_DIR))

        jsts = os.environ.get("JST_JSTS")
        cls.php_jst = Path(jsts) / "php.jst" if jsts else None
        if cls.php_jst is None or not cls.php_jst.is_file():
            raise RuntimeError("php.jst not found; set JST_JSTS to the jst repo's jsts/ directory")

        cls.workdir = Path(tempfile.mkdtemp(prefix="webui-jst-tests-"))
        cls.addClassCleanup(shutil.rmtree, str(cls.workdir), True)

    def stage_docroot(self, variant):
        # xb6 templates reuse the xb3 includes, so stage xb3 and overlay xb6.
        docroot = self.workdir / variant
        shutil.copytree(str(STYLES / "xb3" / "jst"), str(docroot))
        if variant == "xb6":
            shutil.copytree(str(STYLES / "xb6" / "jst"), str(docroot), dirs_exist_ok=True)
        shutil.copy(str(self.php_jst), str(docroot / "includes" / "php.jst"))
        return docroot

    def check_variant(self, variant):
        docroot = self.stage_docroot(variant)
        sources = sorted((STYLES / variant / "jst").rglob("*.jst"))
        self.assertTrue(sources, "no .jst files found for " + variant)

        for source in sources:
            relative = source.relative_to(STYLES / variant / "jst").as_posix()
            bytecode = self.workdir / (variant + "_" + relative.replace("/", "__") + ".bin")

            with self.subTest(variant=variant, file=relative, stage="parse-only"):
                parsed = run([self.jst_bin, "--parse-only", relative], docroot)
                self.assertEqual(parsed.returncode, 0, parsed.stderr)
                self.assertEqual(parsed.stderr.strip(), "")
                self.assertTrue(parsed.stdout.strip(), "parse-only produced no output")

            with self.subTest(variant=variant, file=relative, stage="compile-only"):
                compiled = run([self.jst_bin, "-c", str(bytecode), relative], docroot)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                self.assertTrue(bytecode.is_file() and bytecode.stat().st_size > 0,
                                "no bytecode produced")

    def test_xb3_templates(self):
        self.check_variant("xb3")

    def test_xb6_templates(self):
        self.check_variant("xb6")


if __name__ == "__main__":
    unittest.main(verbosity=2)
