# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Magnus Sandin

import importlib.machinery
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "wg-punch.py"


def load_script():
    """Import wg-punch.py as a module (its name is not a valid identifier)."""
    loader = importlib.machinery.SourceFileLoader("wg_punch", str(SCRIPT))
    spec = importlib.util.spec_from_loader("wg_punch", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def wp():
    return load_script()
