#!/usr/bin/env python3
"""Unit tests for deploy/docker/smb/sync-smb.py (SMB 3.1.1 + FUSE3 permissions & writeback flags)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


SYNC_SMB_PATH = (
    Path(__file__).resolve().parent.parent / "deploy" / "docker" / "smb" / "sync-smb.py"
)
SPEC = importlib.util.spec_from_file_location("planefs_sync_smb", SYNC_SMB_PATH)
assert SPEC is not None and SPEC.loader is not None
SYNC_SMB = importlib.util.module_from_spec(SPEC)
import sys
sys.modules[SPEC.name] = SYNC_SMB
SPEC.loader.exec_module(SYNC_SMB)


class SyncSmbTests(unittest.TestCase):
    def _sample_spec(self) -> object:
        creds, _ = SYNC_SMB.parse_credentials(
            {
                "smbCredentials": [
                    {
                        "username": "arr_media",
                        "ntHashHex": "0123456789abcdef0123456789abcdef",
                        "bucket": "arr-media",
                        "prefix": "",
                        "readOnly": False,
                        "allowedCidrs": ["10.99.0.12/32"],
                    }
                ]
            }
        )
        specs = SYNC_SMB.build_share_specs(creds, "/srv/planefs")
        self.assertEqual(len(specs), 1)
        return specs[0]

    def test_render_shares_conf_enables_non_root_dos_times_and_modes_without_root_force_user(
        self,
    ) -> None:
        spec = self._sample_spec()
        rendered = SYNC_SMB.render_shares_conf([spec])

        self.assertIn("[arr-media]", rendered)
        self.assertIn("valid users = arr_media", rendered)
        self.assertIn("read only = no", rendered)
        self.assertIn("hosts allow = 10.99.0.12/32", rendered)
        self.assertIn("hosts deny = ALL", rendered)
        self.assertIn("create mask = 0666", rendered)
        self.assertIn("directory mask = 0777", rendered)
        self.assertIn("force create mode = 0666", rendered)
        self.assertIn("force directory mode = 0777", rendered)
        self.assertIn("dos filetimes = yes", rendered)
        self.assertIn("dos filemode = yes", rendered)
        self.assertIn("follow symlinks = no", rendered)
        # Default MUST NOT emit `force user = root`, keeping chmod 0000 unmounted mountpoints fail-closed!
        self.assertNotIn("force user =", rendered)

    def test_render_shares_conf_supports_optional_explicit_force_user(self) -> None:
        spec = self._sample_spec()
        rendered = SYNC_SMB.render_shares_conf([spec], force_user="planefs")
        self.assertIn("force user = planefs", rendered)

    def test_build_mount_command_and_env_include_gateway_permissions_and_writeback(self) -> None:
        cfg = SYNC_SMB.Config(
            api_url="http://127.0.0.1:9000",
            gateway_token="pfs_mgmt_testtoken",
            static_bundle_path="",
            sync_interval=15.0,
            http_timeout=30.0,
            mount_root="/srv/planefs",
            cache_dir="/var/cache/planefs-smb",
            shares_conf="/tmp/planefs-test-shares.conf",
            state_file="/tmp/planefs-test-sync-state.json",
            mount_bin="/nonexistent/planefs-mount",
            cache_mode="writes",
            max_cache_bytes=8 * 1024 * 1024 * 1024,
            max_readahead_mb=32,
            mount_dir_mode="0777",
            mount_file_mode="0666",
            writeback_delay_ms=1500,
            dry_run=True,
        )
        daemon = SYNC_SMB.SmbSyncDaemon(cfg)
        cmd = daemon._build_mount_command(
            "arr-media", "/srv/planefs/arr-media", "/var/cache/planefs-smb/arr-media"
        )
        self.assertIn("--allow-other", cmd)
        self.assertIn("--dir-mode", cmd)
        self.assertIn("0777", cmd)
        self.assertIn("--file-mode", cmd)
        self.assertIn("0666", cmd)
        self.assertIn("--writeback-delay-ms", cmd)
        self.assertIn("1500", cmd)
        self.assertIn("--cache-mode", cmd)
        self.assertIn("writes", cmd)

        env = daemon._build_mount_env(
            "arr-media",
            "/srv/planefs/arr-media",
            "/var/cache/planefs-smb/arr-media",
            SYNC_SMB.BundleExtras(),
        )
        self.assertEqual(env["PLANEFS_URL"], "http://127.0.0.1:9000")
        self.assertEqual(env["PLANEFS_TOKEN"], "pfs_mgmt_testtoken")
        self.assertEqual(env["PLANEFS_DIR_MODE"], "0777")
        self.assertEqual(env["PLANEFS_FILE_MODE"], "0666")
        self.assertEqual(env["PLANEFS_WRITEBACK_DELAY_MS"], "1500")
        self.assertEqual(env["PLANEFS_ALLOW_OTHER"], "1")


if __name__ == "__main__":
    unittest.main()
