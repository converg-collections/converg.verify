"""Synthetic duplicate declarations must be rejected without showing values."""
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import categories, manifest
from ansible_collections.converg.verify.plugins.plugin_utils.kit.registration import (
    ManifestError,
    check_owners,
)


def test_current_owners_and_shared_read_consumers():
    check_owners(manifest.category_modules(), manifest.binding_modules(), manifest.platform_modules())


@pytest.mark.parametrize("kind", ["category", "action", "read"])
def test_planted_duplicate_owner(kind):
    private = "SYNTHETIC_PRIVATE_VALUE"
    category = SimpleNamespace(CATEGORY=SimpleNamespace(name=private))
    read = SimpleNamespace(read_id=private + ".read", cell=(), command=private)
    binding = SimpleNamespace(BINDING=SimpleNamespace(
        category=private, platform=private, adapters={private: object()}, reads=(read,)))
    category_modules, binding_modules = (category,), (binding,)
    if kind == "category":
        category_modules += (category,)
    elif kind == "action":
        binding_modules += (SimpleNamespace(BINDING=SimpleNamespace(
            category="consumer", platform=private, adapters={private: object()}, reads=())),)
    else:
        binding_modules += (SimpleNamespace(BINDING=SimpleNamespace(
            category="consumer", platform=private, adapters={},
            reads=(SimpleNamespace(**read.__dict__),))),)
    reason = {"category": "duplicate_category_owner", "action": "duplicate_action_owner",
              "read": "duplicate_read_identity"}[kind]
    with pytest.raises(ManifestError) as error:
        check_owners(category_modules, binding_modules, ())
    assert str(error.value) == reason
    assert private not in str(error.value)


def test_category_registry_itself_refuses_duplicates():
    module = manifest.category_modules()[0]
    private = replace(module.CATEGORY, name="SYNTHETIC_PRIVATE_VALUE", kinds=())
    duplicate = SimpleNamespace(CATEGORY=private)
    with pytest.raises(ValueError, match="^duplicate_category_owner$"):
        categories._build_registry((duplicate, duplicate))


def test_repeated_read_owner_is_not_a_consumer():
    read = SimpleNamespace(read_id="probe.read", cell=())
    binding = SimpleNamespace(BINDING=SimpleNamespace(
        category="probe", platform="synthetic", adapters={}, reads=(read, read)))
    with pytest.raises(ManifestError, match="^duplicate_read_owner$"):
        check_owners((), (binding,), ())


def test_read_without_a_namespace_owner_is_refused():
    read = SimpleNamespace(read_id="probe.read", cell=())
    binding = SimpleNamespace(BINDING=SimpleNamespace(
        category="consumer", platform="synthetic", adapters={}, reads=(read,)))
    with pytest.raises(ManifestError, match="^missing_read_owner$"):
        check_owners((), (binding,), ())


def test_platform_shared_read_identity_is_unique():
    read = SimpleNamespace(read_id="platform.read", cell=())
    platform = SimpleNamespace(PLATFORM=SimpleNamespace(
        platform="synthetic", shared_reads=(read, read), read_only_actions=()))
    with pytest.raises(ManifestError, match="^duplicate_read_owner$"):
        check_owners((), (), (platform,))
