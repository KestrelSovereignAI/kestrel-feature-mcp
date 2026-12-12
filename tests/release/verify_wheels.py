"""Verify the installed runtime bytes against each supplied distribution wheel."""

import hashlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path
import sys
from zipfile import ZipFile


def verify(wheel, distribution, module, other_files=()):
    installed = importlib.metadata.distribution(distribution)
    prefix = Path(sys.prefix).resolve()
    origin = Path(importlib.util.find_spec(module).origin).resolve()
    if not origin.is_relative_to(prefix) or origin != Path(installed.locate_file(module + '/__init__.py')).resolve():
        raise RuntimeError(f'{distribution} did not import from its installed wheel')
    with ZipFile(wheel) as archive:
        names = [item.filename for item in archive.infolist() if not item.is_dir()]
        metadata, = [name for name in names if name.endswith('.dist-info/METADATA')]
        if not names or len(set(names)) != len(names):
            raise RuntimeError(f'{distribution} wheel has a duplicate or empty inventory')
        if archive.read(metadata) != installed.read_text('METADATA').encode():
            raise RuntimeError(f'{distribution} installed metadata differs from the release wheel')
        runtime = [name for name in names if name.startswith(module + '/') or name in other_files]
        if module + '/__init__.py' not in runtime or not set(other_files) <= set(runtime):
            raise RuntimeError(f'{distribution} wheel has an incomplete runtime inventory')
        for name in runtime:
            if archive.read(name) != Path(installed.locate_file(name)).read_bytes():
                raise RuntimeError(f'{distribution} installed file differs from the release wheel: {name}')
    return {'name': distribution, 'version': installed.version, 'files': len(runtime),
            'wheel_sha256': hashlib.sha256(wheel.read_bytes()).hexdigest()}


if __name__ == '__main__':
    core, = Path('/work/wheels').glob('kestrel_sovereign-*.whl')
    feature, = Path('/work/wheels').glob('kestrel_feature_mcp-*.whl')
    print(json.dumps([verify(core, 'kestrel-sovereign', 'kestrel_sovereign'),
        verify(feature, 'kestrel-feature-mcp', 'kestrel_feature_mcp', ('kestrel_mcp_apps_sandbox.py', 'kestrel_mcp_recover.py'))]))
