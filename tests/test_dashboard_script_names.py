"""Dashboard feature scripts share a scope: duplicate function names silently override."""
from collections import defaultdict
from pathlib import Path
import re
import unittest


class DashboardNamesTests(unittest.TestCase):
    def test_top_level_functions_have_unique_names_across_features(self):
        root=Path(__file__).resolve().parents[1]/'src'
        names=defaultdict(list)
        for path in root.rglob('*.js'):
            for name in re.findall(r'^(?:async )?function (\w+)\(',path.read_text(encoding='utf-8'),re.M):
                names[name].append(str(path.relative_to(root)))
        duplicates={name:paths for name,paths in names.items() if len(paths)>1}
        self.assertEqual(duplicates,{})


if __name__=='__main__':unittest.main()
