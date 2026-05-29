"""Tests for tenant CRUD added in v0.2.1.

Each test runs in an isolated temporary working directory so the real
data/twin/ folder is never touched.
"""

import os
import sys
from pathlib import Path

import pytest


@pytest.fixture
def isolated_tenant_storage(tmp_path, monkeypatch):
    """Run twin.storage with DATA_DIR pointing at a tmp directory.

    We reload the module so its module-level path constants pick up the new cwd.
    """
    monkeypatch.chdir(tmp_path)

    for module_name in [
        "twin.storage",
        "twin.tenant_registry",
        "twin.models",
    ]:
        sys.modules.pop(module_name, None)

    import twin.storage as storage  # noqa: WPS433

    storage.DATA_DIR = Path("data")
    storage.TWIN_DIR = storage.DATA_DIR / "twin"
    storage.SETTINGS_FILE = storage.TWIN_DIR / "tenant_settings.json"

    yield storage


def test_slugify_tenant_id_basic(isolated_tenant_storage):
    assert isolated_tenant_storage.slugify_tenant_id("Acme Bakery Pvt Ltd") == "acme-bakery-pvt-ltd"


def test_slugify_tenant_id_handles_punctuation(isolated_tenant_storage):
    assert isolated_tenant_storage.slugify_tenant_id("FOO!! &  Bar / Baz") == "foo-bar-baz"


def test_slugify_tenant_id_falls_back_when_empty(isolated_tenant_storage):
    assert isolated_tenant_storage.slugify_tenant_id("    ") == "client"
    assert isolated_tenant_storage.slugify_tenant_id("") == "client"


def test_create_tenant_persists_settings_and_snapshot(isolated_tenant_storage):
    storage = isolated_tenant_storage

    new_settings = storage.create_tenant(
        tenant_name="New Pilot Client",
        network_range="10.0.0.0/24",
        notes="Pilot customer #4",
    )

    assert new_settings.tenant_id == "new-pilot-client"
    assert new_settings.network_range == "10.0.0.0/24"

    settings_map = storage.load_all_settings()
    assert "new-pilot-client" in settings_map
    assert settings_map["new-pilot-client"].tenant_name == "New Pilot Client"

    snapshot = storage.load_snapshot("new-pilot-client")
    assert snapshot is not None
    assert snapshot.tenant_id == "new-pilot-client"
    assert snapshot.devices == []


def test_create_tenant_rejects_blank_name(isolated_tenant_storage):
    storage = isolated_tenant_storage

    with pytest.raises(ValueError):
        storage.create_tenant(tenant_name="   ")


def test_create_tenant_rejects_duplicate(isolated_tenant_storage):
    storage = isolated_tenant_storage

    storage.create_tenant(tenant_name="Duplicate Test")

    with pytest.raises(ValueError):
        storage.create_tenant(tenant_name="duplicate test")


def test_delete_tenant_removes_settings_and_snapshot(isolated_tenant_storage):
    storage = isolated_tenant_storage

    storage.create_tenant(tenant_name="To Be Removed")

    assert storage.delete_tenant("to-be-removed") is True

    settings_map = storage.load_all_settings()
    assert "to-be-removed" not in settings_map
    assert storage.load_snapshot("to-be-removed") is None


def test_delete_tenant_protects_seed_tenants(isolated_tenant_storage):
    storage = isolated_tenant_storage
    storage.load_all_settings()  # bootstraps seed tenants

    with pytest.raises(ValueError):
        storage.delete_tenant("acme-corp")


def test_delete_tenant_returns_false_for_unknown(isolated_tenant_storage):
    storage = isolated_tenant_storage
    storage.load_all_settings()

    assert storage.delete_tenant("never-existed") is False
