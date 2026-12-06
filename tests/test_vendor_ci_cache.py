"""The vendor job keeps verified artifacts across pipelines (catalog#224)."""

from pathlib import Path

import yaml

import test_verified_download_vendors as vendors

ROOT = Path(__file__).resolve().parents[1]


def test_vendor_job_persists_the_cache_used_by_playbooks(monkeypatch, tmp_path):
    config = yaml.safe_load((ROOT / '.gitlab-ci.yml').read_text())
    job = config['verified-downloads-vendors']
    cache = job['cache']
    assert cache['key']['prefix'] == 'verified-downloads-vendors'
    assert set(cache['key']['files']) == {
        'tests/test_verified_download_vendors.py',
        'roles/developer_workstation/tasks/verified-download.yml',
    }
    assert cache['paths'] == ['.ci-vendor-downloads/']
    assert job['variables']['VENDOR_DOWNLOAD_CACHE'] == '$CI_PROJECT_DIR/.ci-vendor-downloads'
    monkeypatch.setenv('VENDOR_DOWNLOAD_CACHE', str(tmp_path / '.ci-vendor-downloads'))
    assert vendors._vendor_cache(tmp_path) == tmp_path / '.ci-vendor-downloads'
    monkeypatch.delenv('VENDOR_DOWNLOAD_CACHE')
    assert vendors._vendor_cache(tmp_path) == tmp_path / 'cache'
