"""Load only the exact committed qualification test file."""

import argparse
import importlib.util
from pathlib import Path
import sys
import unittest

from .workspace import inside


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--test-file', required=True)
    args = parser.parse_args()
    path = inside(Path.cwd(), args.test_file)
    spec = importlib.util.spec_from_file_location('_spec_relay_qualification_case', path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    sys.path.insert(0, str(Path.cwd()))
    spec.loader.exec_module(module)
    suite = unittest.defaultTestLoader.loadTestsFromModule(module)
    result = unittest.TextTestRunner(stream=sys.stderr).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == '__main__':
    main()
