"""Publishing depends on testing the same immutable distribution artifact."""

from pathlib import Path

import yaml


def test_publish_requires_the_installed_wheel_release_check():
    path = Path(__file__).resolve().parents[2] / '.github/workflows/publish.yml'
    jobs = yaml.safe_load(path.read_text())['jobs']
    build, check, publish = (jobs[job] for job in ('build', 'mcp-release-acceptance', 'publish'))
    assert check['needs'] == 'build' and publish['needs'] == 'mcp-release-acceptance'
    assert 'if' not in check and 'continue-on-error' not in check
    artifact = next(step['with']['name'] for step in build['steps'] if step.get('uses', '').startswith('actions/upload-artifact@'))
    download = next(step['with'] for step in check['steps'] if step.get('uses', '').startswith('actions/download-artifact@'))
    gate = next(step for step in check['steps'] if step.get('uses') == './.github/actions/release-mcp-check')
    assert download['name'] == artifact
    assert gate['with'] == {'candidate': 'feature', 'artifacts': download['path']}
    assert 'if' not in gate and 'continue-on-error' not in gate
    assert next(step['with']['name'] for step in publish['steps']
                if step.get('uses', '').startswith('actions/download-artifact@')) == artifact
