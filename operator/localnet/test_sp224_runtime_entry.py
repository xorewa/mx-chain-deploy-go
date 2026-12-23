"""Run the package's offline SP2-24 checks in the frozen operator CI lane."""

import importlib.util
from pathlib import Path
import sys


PACKAGE = Path(__file__).with_name("package")
sys.path.insert(0, str(PACKAGE))
spec = importlib.util.spec_from_file_location("sp224_package_checks",
                                              PACKAGE / "test_sp224_runtime_check.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
SP224RuntimeCheckTest = module.SP224RuntimeCheckTest
