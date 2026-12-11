"""Keep component source trees owned by the main repository instead of gitlinks."""
import importlib
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace
import tomllib
import unittest
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
components = importlib.import_module('unixnu.components')
feeds = importlib.import_module('unixnu.feeds')


def git(*args):
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith('GIT_')}
    return subprocess.run(['git', '--git-dir', str(ROOT / '.git'), '--work-tree', str(ROOT), *args],
                          check=True, stdout=subprocess.PIPE, text=True, env=environment).stdout


class VendoredComponentTests(unittest.TestCase):
    def test_repository_has_no_submodule_metadata_or_gitlinks(self):
        self.assertFalse((ROOT / '.gitmodules').exists())
        stages = git('ls-files', '--stage').splitlines()
        self.assertEqual([line for line in stages if line.startswith('160000 ')], [])

    def test_in_tree_component_paths_are_regular_tracked_trees(self):
        catalog = tomllib.loads((ROOT / 'components.toml').read_text(encoding='utf-8'))
        paths = []
        for component in catalog['component']:
            relative = component.get('path', f"{component['kind']}s/{component['id']}")
            if (ROOT / relative).is_dir():
                paths.append(relative)
        self.assertTrue(paths)
        for relative in paths:
            with self.subTest(path=relative):
                path = ROOT / relative
                self.assertFalse((path / '.git').exists(), path / '.git')
                self.assertTrue(git('ls-files', '--', relative).strip(), relative)

    def test_vendored_base_component_keeps_catalog_source_identity(self):
        module = feeds.Module('driver', 'ArmCpu', ROOT / 'drivers/ArmCpu', 'base')
        module.spec = {'repository': 'https://github.com/UniXNU/ArmCpu.git'}
        context = SimpleNamespace(root=ROOT, device=ROOT / 'device', soc=None)
        self.assertEqual(components.source_identity(context, module), 'github.com/unixnu/armcpu')


if __name__ == '__main__':
    unittest.main()
