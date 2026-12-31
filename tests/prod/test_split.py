"""How tlsscan and prodscan fit: prodscan builds on tlsscan's public API, and tlsscan
knows nothing about prodscan, neither in its code, its options nor its knowledge
base."""

import ast
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

import prodscan
import tlsscan
from tlsscan.cli import build_parser
from tlsscan.kb import BUILTIN_DIR as TLS_KB

ROOT = Path(__file__).resolve().parents[2]


def imports(package_dir: Path):
    """(file, module, name) of every import in the package's modules; name is None
    for `import module`."""
    for path in sorted(package_dir.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    yield path.name, a.name, None
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                for a in node.names:
                    yield path.name, node.module, a.name


class DependencyTests(unittest.TestCase):
    def test_tlsscan_never_imports_prodscan(self):
        for file, module, _ in imports(Path(tlsscan.__file__).parent):
            with self.subTest(file=file, module=module):
                self.assertNotEqual(module.split(".")[0], "prodscan")

    def test_importing_every_tlsscan_module_loads_no_prodscan(self):
        code = ("import importlib, pkgutil, sys, tlsscan\n"
                "for m in pkgutil.iter_modules(tlsscan.__path__):\n"
                "    if m.name != '__main__':\n"
                "        importlib.import_module('tlsscan.' + m.name)\n"
                "print(sorted(k for k in sys.modules if k.split('.')[0] == 'prodscan'))\n")
        out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True,
                             text=True, check=True, timeout=60)
        self.assertEqual(out.stdout.strip(), "[]")

    def test_prodscan_uses_only_public_tlsscan_names(self):
        for file, module, name in imports(Path(prodscan.__file__).parent):
            if module.split(".")[0] != "tlsscan":
                continue
            with self.subTest(file=file, module=module, name=name):
                self.assertFalse(any(part.startswith("_") for part in module.split(".")))
                private = (name or "").startswith("_") and not (name or "").endswith("__")
                self.assertFalse(private)  # __version__ is public


class TlsscanStaysTlsOnlyTests(unittest.TestCase):
    def test_help_has_no_production_setup_option(self):
        text = build_parser().format_help()
        for word in ("--config", "--with", "--outside", "--port-offset",
                     "--try-default-credentials", "--deployment", "--inventory",
                     "--dry-run", "prod-setup", "production", "[checks"):
            with self.subTest(word):
                self.assertNotIn(word, text)
        # --attest is shared: both tools call the file of accepted risks the attest
        # file; tlsscan's holds [findings] tables only
        self.assertIn("--attest", text)

    def test_knowledge_base_has_no_production_setup_data(self):
        for path in sorted(TLS_KB.glob("*.toml")):
            with self.subTest(path.name):
                data = tomllib.loads(path.read_text(encoding="utf-8"))
                self.assertFalse({"prod_setup", "prod_checks"} & set(data))
                ids = {fid for fx in data.get("fixes", []) for fid in fx.get("findings", [])}
                self.assertFalse({x for x in ids if x.startswith("prod-")})

    def test_a_production_table_in_a_tlsscan_file_points_to_prodscan(self):
        import tempfile

        from tlsscan.kb import KnowledgeBase
        with tempfile.TemporaryDirectory() as d:
            Path(d, "x.toml").write_text('[product]\nid = "x"\nname = "X"\n\n'
                                         '[prod_setup]\nbase_port = 9443\n', encoding="utf-8")
            errors = "\n".join(KnowledgeBase.load(dirs=[Path(d)]).errors)
        self.assertIn("belong in prodscan's knowledge base", errors)


class PackagingTests(unittest.TestCase):
    def test_both_commands_and_knowledge_bases_are_shipped(self):
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        scripts = data["project"]["scripts"]
        self.assertEqual(scripts["tlsscan"], "tlsscan.cli:main")
        self.assertEqual(scripts["prodscan"], "prodscan.cli:main")
        setuptools = data["tool"]["setuptools"]
        self.assertEqual(set(setuptools["packages"]), {"tlsscan", "prodscan"})
        self.assertIn("kb/*.toml", setuptools["package-data"]["prodscan"])

    def test_python_m_prodscan(self):
        out = subprocess.run([sys.executable, "-m", "prodscan", "--version"], cwd=ROOT,
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn(f"prodscan {prodscan.__version__} (tlsscan {tlsscan.__version__})",
                      out.stdout)


if __name__ == "__main__":
    unittest.main()
