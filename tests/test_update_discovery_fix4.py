"""Update discovery rejects symlinked client archive paths."""
import os

import pytest

from cvebeacon import update_state
from cvebeacon.private_storage import private_directory
from watch_support import write_config


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs POSIX")
def test_update_discovery_refuses_a_symlinked_archive_root(tmp_path):
    config = write_config(tmp_path, inventory=False)
    outside = tmp_path / "outside"
    private_directory(outside, owner_only=True)
    private_directory(config.inventory_directory, owner_only=True)
    (config.inventory_directory / ".archive").symlink_to(outside, target_is_directory=True)

    with pytest.raises(update_state.SnapshotError, match="must not contain symbolic links"):
        update_state.databases(config, tmp_path)


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs POSIX")
def test_update_discovery_refuses_a_symlink_to_the_archive_root(tmp_path):
    config = write_config(tmp_path, inventory=False)
    private_directory(config.inventory_directory / ".archive", owner_only=True)
    (tmp_path / "evil-link").symlink_to(
        config.inventory_directory / ".archive", target_is_directory=True)

    with pytest.raises(update_state.SnapshotError, match="must not contain symbolic links"):
        update_state.databases(config, tmp_path)
