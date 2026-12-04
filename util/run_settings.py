"""Build and driver settings of a pipeline run, read from the app manifest.

`defaults.toolchain` holds the compiler flags and driver settings of a run.
A name listed under `variants` takes that entry instead, and an app's own
`toolchain` keys override either.
"""
import json
import os
from typing import Any, Dict, List

from util.paths import GEN_DIR, LLVM_BIN

# The shipped manifest: defaults, variants and the research apps.
SHIPPED = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       'experiments', 'coverage_driver', 'tractor_manifest.json')
# A library directory carries its own: the shipped defaults and its one app.
MANIFEST = os.path.join(GEN_DIR, 'manifest.json') if GEN_DIR else SHIPPED


def load(path: str = MANIFEST) -> Dict[str, Any]:
    """The app manifest."""
    with open(path) as f:
        return json.load(f)


def toolchain(man: Dict[str, Any], variant: str, app: str) -> Dict[str, Any]:
    """Compiler flags and driver settings for *app* built as *variant*."""
    tc = dict(man.get('variants', {}).get(variant) or man['defaults']['toolchain'])
    tc.update(man['apps'].get(app, {}).get('toolchain', {}))
    tc['path'] = LLVM_BIN
    return tc


def driver_args(man: Dict[str, Any]) -> Dict[str, List[str]]:
    """Extra coverage-driver arguments per app."""
    return {app: list(cfg['driver_args'])
            for app, cfg in man['apps'].items() if cfg.get('driver_args')}
