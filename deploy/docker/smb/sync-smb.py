#!/usr/bin/env python3
"""PlaneFS SMB 3.1.1 Sidecar Credential, FUSE Mount & Share Sync Daemon.

Stdlib-only Python 3 daemon that reconciles Samba (`tdbsam` + `/etc/samba/shares.conf`)
and `planefs-mount` FUSE3 child processes against either:
  1. Live PlaneFS Control Plane API:
     GET ${PLANEFS_API_URL}/_planefs/api/v1/gateways/sync-bundle
     Authorization: Bearer ${PLANEFS_GATEWAY_TOKEN}
  2. Offline / airgapped static JSON bundle file:
     ${PLANEFS_SMB_STATIC_BUNDLE}

Security invariants:
  - Plaintext SMB passwords are NEVER handled, stored, passed, or logged.
  - Only pre-computed 32-hex-char NT hashes are injected into Samba `tdbsam`
    via `pdbedit --set-nt-hash=<ntHashHex>` (and redacted from all logs/errors).
  - Revoked or banned users are immediately deleted from `tdbsam`, removed from
    `/etc/samba/shares.conf` (atomic replace), reloaded, and forcefully
    disconnected via `smbcontrol smbd close-share <share>`.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import errno
import hashlib
import ipaddress
import json
import logging
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import signal
import ssl
import subprocess
import sys
import tempfile
import time
from typing import Any
import urllib.error
import urllib.request


LOG = logging.getLogger("planefs-sync-smb")

USERNAME_RE = re.compile(r"^[a-z0-9_][a-z0-9._-]{0,31}$")
NT_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$")
BUCKET_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$")
SHARE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")

RESERVED_USERS = frozenset(
    {
        "root",
        "bin",
        "daemon",
        "sys",
        "adm",
        "sync",
        "shutdown",
        "halt",
        "nobody",
        "nogroup",
        "sshd",
        "systemd",
        "www-data",
        "mail",
        "operator",
        "proxy",
        "backup",
        "list",
        "irc",
        "messagebus",
        "_apt",
    }
)

FORBIDDEN_SHARE_NAMES = frozenset(
    {"global", "homes", "printers", "print$", "ipc$"}
)

INACTIVE_STATUSES = frozenset(
    {"revoked", "banned", "disabled", "suspended", "deleted", "inactive"}
)


@dataclass(frozen=True)
class SmbCredential:
    username: str
    nt_hash_hex: str
    bucket: str
    prefix: str
    read_only: bool
    allowed_cidrs: tuple[str, ...]
    share_name: str

    @property
    def hash_fingerprint(self) -> str:
        # Never store raw NT hashes in state files; store a one-way SHA-256 digest
        # solely for detecting hash rotation across sync cycles and restarts.
        return hashlib.sha256(
            f"{self.username}:{self.nt_hash_hex}".encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True)
class ShareSpec:
    name: str
    bucket: str
    prefix: str
    path: str
    valid_users: tuple[str, ...]
    write_users: tuple[str, ...]
    read_only_all: bool
    allowed_cidrs: tuple[str, ...]

    def to_state_dict(self) -> dict[str, Any]:
        return {
            "bucket": self.bucket,
            "prefix": self.prefix,
            "validUsers": list(self.valid_users),
            "writeUsers": list(self.write_users),
            "readOnlyAll": self.read_only_all,
            "allowedCidrs": list(self.allowed_cidrs),
        }


@dataclass
class ManagedMount:
    bucket: str
    mountpoint: str
    cache_dir: str
    process: subprocess.Popen[bytes] | None = None
    last_spawn_monotonic: float = 0.0
    consecutive_failures: int = 0


@dataclass
class BundleExtras:
    s3_endpoint: str = ""
    engine_url: str = ""
    access_key_id: str = ""
    secret_access_key: str = ""


@dataclass
class Config:
    api_url: str
    gateway_token: str
    static_bundle_path: str
    sync_interval: float
    http_timeout: float
    mount_root: str
    cache_dir: str
    shares_conf: str
    state_file: str
    mount_bin: str
    cache_mode: str
    max_cache_bytes: int = 0
    max_readahead_mb: int = 32
    mount_dir_mode: str = "0777"
    mount_file_mode: str = "0666"
    writeback_delay_ms: int = 1500
    force_user: str = ""
    mount_extra_args: list[str] = field(default_factory=list)
    ca_bundle: str = ""
    disable_xattr_vfs: bool = False
    dry_run: bool = False
    once: bool = False


def redact_cmd(cmd: list[str]) -> str:
    redacted: list[str] = []
    redact_next = False
    for part in cmd:
        if redact_next:
            redacted.append("<redacted>")
            redact_next = False
            continue
        if part.startswith("--set-nt-hash="):
            redacted.append("--set-nt-hash=<redacted>")
        elif part in ("--set-nt-hash", "--token", "--secret-access-key"):
            redacted.append(part)
            redact_next = True
        elif part.startswith(("--token=", "--secret-access-key=")):
            key = part.split("=", 1)[0]
            redacted.append(f"{key}=<redacted>")
        else:
            redacted.append(part)
    return " ".join(shlex.quote(p) for p in redacted)


def run_cmd(
    cmd: list[str],
    *,
    timeout: float = 15.0,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={result.returncode}): {redact_cmd(cmd)} | "
            f"stderr={result.stderr.strip()!r}"
        )
    return result


def sanitize_prefix(raw_prefix: Any) -> str:
    if raw_prefix is None:
        return ""
    text = str(raw_prefix).strip().strip("/")
    if not text:
        return ""
    segments: list[str] = []
    for seg in text.split("/"):
        if not seg or seg in (".", ".."):
            raise ValueError(f"Unsafe path segment in prefix: {raw_prefix!r}")
        if any(ord(ch) < 32 or ch in ("\x7f", "\\") for ch in seg):
            raise ValueError(f"Control character or backslash in prefix: {raw_prefix!r}")
        segments.append(seg)
    return "/".join(segments)


def parse_allowed_cidrs(raw_cidrs: Any) -> tuple[str, ...]:
    if raw_cidrs is None:
        return ()
    if isinstance(raw_cidrs, str):
        tokens = [t.strip() for t in re.split(r"[\s,]+", raw_cidrs) if t.strip()]
    elif isinstance(raw_cidrs, list):
        tokens = [str(t).strip() for t in raw_cidrs if str(t).strip()]
    else:
        raise ValueError(f"Unsupported allowedCidrs type: {type(raw_cidrs).__name__}")

    canonical: set[str] = set()
    for token in tokens:
        net = ipaddress.ip_network(token, strict=False)
        canonical.add(str(net))
    return tuple(sorted(canonical))


def derive_share_name(bucket: str, prefix: str, explicit_name: Any) -> str:
    if explicit_name is not None and str(explicit_name).strip():
        candidate = str(explicit_name).strip()
    elif not prefix:
        candidate = bucket
    else:
        slug = re.sub(r"[^A-Za-z0-9._-]+", "-", prefix).strip("-")
        candidate = f"{bucket}-{slug}" if slug else bucket

    candidate = candidate[:63].rstrip("-.")
    if not SHARE_NAME_RE.match(candidate) or candidate.lower() in FORBIDDEN_SHARE_NAMES:
        raise ValueError(f"Invalid or forbidden SMB share name: {candidate!r}")
    return candidate


def parse_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off"):
        return False
    return default


def is_credential_active(item: dict[str, Any]) -> bool:
    if parse_bool(item.get("revoked"), False):
        return False
    if parse_bool(item.get("banned"), False):
        return False
    if parse_bool(item.get("disabled"), False):
        return False
    if "enabled" in item and not parse_bool(item.get("enabled"), True):
        return False
    if "active" in item and not parse_bool(item.get("active"), True):
        return False
    status = str(item.get("status", "")).strip().lower()
    if status and status in INACTIVE_STATUSES:
        return False
    return True


def extract_bundle_items(payload: Any) -> tuple[list[dict[str, Any]], BundleExtras]:
    extras = BundleExtras()
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)], extras
    if not isinstance(payload, dict):
        raise ValueError(f"Sync bundle must be a JSON object or array, got {type(payload).__name__}")

    # Unwrap standard API envelopes (`{ "ok": true, "data": { ... } }` or `{ "bundle": { ... } }`)
    root = payload
    for wrapper_key in ("data", "bundle"):
        if isinstance(root.get(wrapper_key), dict):
            root = root[wrapper_key]
            break

    extras.s3_endpoint = str(
        root.get("s3Endpoint") or root.get("s3_endpoint") or ""
    ).strip()
    extras.engine_url = str(
        root.get("engineUrl") or root.get("engine_url") or ""
    ).strip()
    extras.access_key_id = str(
        root.get("accessKeyId") or root.get("access_key_id") or ""
    ).strip()
    extras.secret_access_key = str(
        root.get("secretAccessKey") or root.get("secret_access_key") or ""
    ).strip()

    raw_items: Any = None
    smb_section = root.get("smb")
    if isinstance(smb_section, list):
        raw_items = smb_section
    elif isinstance(smb_section, dict):
        for subkey in ("credentials", "shares", "users", "items"):
            if isinstance(smb_section.get(subkey), list):
                raw_items = smb_section[subkey]
                break

    if raw_items is None:
        for key in (
            "smbUsers",
            "smb_users",
            "smbCredentials",
            "smb_credentials",
            "smbShares",
            "smb_shares",
            "credentials",
            "shares",
        ):
            if isinstance(root.get(key), list):
                raw_items = root[key]
                break

    if raw_items is None:
        return [], extras

    return [x for x in raw_items if isinstance(x, dict)], extras


def parse_credentials(payload: Any) -> tuple[list[SmbCredential], BundleExtras]:
    raw_items, extras = extract_bundle_items(payload)
    credentials: list[SmbCredential] = []

    for idx, item in enumerate(raw_items):
        protocol = str(item.get("protocol", "")).strip().lower()
        if protocol and protocol not in ("smb", "smb3", "cifs"):
            continue
        if not is_credential_active(item):
            continue

        username = str(item.get("username") or item.get("user") or "").strip()
        nt_hash_raw = str(
            item.get("ntHashHex")
            or item.get("nt_hash_hex")
            or item.get("ntHash")
            or item.get("nt_hash")
            or ""
        ).strip()
        bucket = str(
            item.get("bucket")
            or item.get("bucketName")
            or item.get("bucket_name")
            or ""
        ).strip()

        try:
            if (
                not USERNAME_RE.match(username)
                or username in RESERVED_USERS
                or username in (".", "..")
                or username.isdigit()
            ):
                raise ValueError(f"Invalid or reserved username: {username!r}")
            if not NT_HASH_RE.match(nt_hash_raw):
                raise ValueError("Invalid ntHashHex (must be 32 hexadecimal characters)")
            if not BUCKET_RE.match(bucket) or ".." in bucket:
                raise ValueError(f"Invalid bucket name: {bucket!r}")

            prefix = sanitize_prefix(
                item.get("prefix")
                if "prefix" in item
                else item.get("pathPrefix") or item.get("path_prefix")
            )
            read_only = parse_bool(
                item.get("readOnly")
                if "readOnly" in item
                else item.get("read_only"),
                default=False,
            )
            allowed_cidrs = parse_allowed_cidrs(
                item.get("allowedCidrs")
                if "allowedCidrs" in item
                else item.get("allowed_cidrs")
            )
            share_name = derive_share_name(
                bucket,
                prefix,
                item.get("shareName") or item.get("share_name") or item.get("name"),
            )
        except ValueError as exc:
            LOG.warning(
                "Skipping invalid SMB credential record #%d (user=%r, bucket=%r): %s",
                idx,
                username,
                bucket,
                exc,
            )
            continue

        credentials.append(
            SmbCredential(
                username=username,
                nt_hash_hex=nt_hash_raw.upper(),
                bucket=bucket,
                prefix=prefix,
                read_only=read_only,
                allowed_cidrs=allowed_cidrs,
                share_name=share_name,
            )
        )

    return credentials, extras


def build_share_specs(
    credentials: list[SmbCredential], mount_root: str
) -> list[ShareSpec]:
    """Group credentials into Samba shares without ever weakening allowedCidrs."""
    mount_root_norm = os.path.normpath(mount_root)
    grouped: dict[tuple[str, str, str, tuple[str, ...]], list[SmbCredential]] = {}

    for cred in credentials:
        key = (cred.share_name, cred.bucket, cred.prefix, cred.allowed_cidrs)
        grouped.setdefault(key, []).append(cred)

    # Detect share name collisions across differing buckets/prefixes/CIDRs
    name_counts: dict[str, int] = {}
    for share_name, _, _, _ in grouped:
        name_counts[share_name] = name_counts.get(share_name, 0) + 1

    specs: list[ShareSpec] = []
    used_names: set[str] = set()

    for (base_name, bucket, prefix, cidrs), members in sorted(grouped.items()):
        share_name = base_name
        if name_counts[base_name] > 1:
            suffix = members[0].username if len(members) == 1 else hashlib.sha256(
                f"{bucket}:{prefix}:{','.join(cidrs)}".encode("utf-8")
            ).hexdigest()[:8]
            share_name = f"{base_name[:50]}-{suffix}"[:63]
            while share_name.lower() in used_names:
                share_name = f"{share_name[:54]}-{len(used_names)}"

        used_names.add(share_name.lower())

        bucket_root = os.path.normpath(os.path.join(mount_root_norm, bucket))
        if not bucket_root.startswith(mount_root_norm + os.sep):
            raise ValueError(f"Bucket mountpoint escapes mount_root: {bucket!r}")

        if prefix:
            share_path = os.path.normpath(os.path.join(bucket_root, prefix))
            if not share_path.startswith(bucket_root + os.sep):
                raise ValueError(f"Share prefix escapes bucket mountpoint: {prefix!r}")
        else:
            share_path = bucket_root

        # If a user appears multiple times on the same share, readOnly=False only if
        # every entry for that user allows write (fail-closed on conflict).
        user_ro: dict[str, bool] = {}
        for m in members:
            if m.username not in user_ro:
                user_ro[m.username] = m.read_only
            else:
                user_ro[m.username] = user_ro[m.username] or m.read_only

        valid_users = tuple(sorted(user_ro.keys()))
        write_users = tuple(sorted(u for u, ro in user_ro.items() if not ro))
        read_only_all = len(write_users) == 0

        specs.append(
            ShareSpec(
                name=share_name,
                bucket=bucket,
                prefix=prefix,
                path=share_path,
                valid_users=valid_users,
                write_users=write_users,
                read_only_all=read_only_all,
                allowed_cidrs=cidrs,
            )
        )

    return sorted(specs, key=lambda s: s.name.lower())


def render_shares_conf(
    specs: list[ShareSpec],
    *,
    disable_xattr_vfs: bool = False,
    force_user: str = "",
) -> str:
    lines: list[str] = [
        "# Auto-generated by PlaneFS sync-smb.py — DO NOT EDIT MANUALLY.",
        "# Reconciled atomically from PlaneFS control plane sync-bundle.",
        "",
    ]
    for spec in specs:
        comment = (
            f"PlaneFS bucket {spec.bucket}/{spec.prefix}"
            if spec.prefix
            else f"PlaneFS bucket {spec.bucket}"
        )
        lines.append(f"[{spec.name}]")
        lines.append(f"    comment = {comment}")
        lines.append(f"    path = {spec.path}")
        lines.append("    browseable = yes")
        lines.append("    guest ok = no")
        lines.append(f"    valid users = {' '.join(spec.valid_users)}")

        if spec.read_only_all:
            lines.append("    read only = yes")
        elif len(spec.write_users) == len(spec.valid_users):
            lines.append("    read only = no")
        else:
            # Mixed RW + RO users on the same share: fail-closed default RO + explicit write list
            lines.append("    read only = yes")
            lines.append(f"    write list = {' '.join(spec.write_users)}")

        if spec.allowed_cidrs:
            lines.append(f"    hosts allow = {' '.join(spec.allowed_cidrs)}")
            lines.append("    hosts deny = ALL")

        if force_user:
            lines.append(f"    force user = {force_user}")

        # Align Samba creation masks & DOS timestamp/mode semantics with FUSE3 gateway mode
        # (0777 dirs / 0666 files) so non-root authenticated SMB users pass check_parent_access_fsp
        # and SetLastWriteTime while unmounted 0000 mountpoints remain 100% fail-closed!
        lines.append("    create mask = 0666")
        lines.append("    directory mask = 0777")
        lines.append("    force create mode = 0666")
        lines.append("    force directory mode = 0777")
        lines.append("    dos filetimes = yes")
        lines.append("    dos filemode = yes")
        lines.append("    follow symlinks = no")
        if disable_xattr_vfs:
            lines.append("    vfs objects =")
            lines.append("    ea support = no")
            lines.append("    store dos attributes = no")
        lines.append("")

    return "\n".join(lines)


def atomic_write_text(path: str, content: str, mode: int = 0o644) -> bool:
    """Atomically write `content` to `path` if changed. Returns True if modified."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        try:
            if target.read_text(encoding="utf-8") == content:
                return False
        except OSError:
            pass

    fd, tmp_path = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, str(target))
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return True


def list_active_mounts() -> set[str]:
    mounts: set[str] = set()
    try:
        with open("/proc/mounts", "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2:
                    # Decode octal escapes (e.g. \040 for spaces)
                    mp = parts[1].replace("\\040", " ")
                    mounts.add(os.path.normpath(mp))
    except OSError:
        pass
    return mounts


def is_mount_stale(mountpoint: str) -> bool:
    try:
        os.stat(mountpoint)
        return False
    except OSError as exc:
        return exc.errno in (errno.ENOTCONN, errno.EIO, errno.ESTALE)


def unmount_path(mountpoint: str) -> None:
    # Always attempt unmount even when os.path.exists(mountpoint) is False:
    # stale ENOTCONN FUSE mounts return False from stat()/exists() while still blocking mkdir() with EEXIST.
    for cmd in (
        ["fusermount3", "-u", mountpoint],
        ["fusermount3", "-uz", mountpoint],
        ["fusermount", "-uz", mountpoint],
        ["umount", "-l", mountpoint],
    ):
        try:
            res = run_cmd(cmd, timeout=10.0)
            if res.returncode == 0:
                return
        except FileNotFoundError:
            continue


def lock_mountpoint(mountpoint: str, *, dry_run: bool = False) -> None:
    """Create & lock an unmounted FUSE mountpoint to mode `0000` (fail-closed).

    Root (`CAP_SYS_ADMIN` / `CAP_DAC_OVERRIDE`) mounts FUSE cleanly onto a `0000` directory,
    and once mounted FUSE presents `0755`. If FUSE dies or unmounts, non-root `smbd` workers
    receive `EACCES` instead of serving an empty or writable underlying VPS root filesystem.
    """
    if dry_run:
        return
    try:
        os.makedirs(mountpoint, mode=0o000, exist_ok=True)
    except FileExistsError:
        pass
    try:
        os.chmod(mountpoint, 0o000)
    except OSError as exc:
        LOG.warning("Failed to chmod 0000 on unmounted mountpoint %s: %s", mountpoint, exc)


class SmbSyncDaemon:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.stop_requested = False
        self.mounts: dict[str, ManagedMount] = {}
        self.managed_users: dict[str, str] = {}
        self.managed_shares: dict[str, dict[str, Any]] = {}
        self.pending_reload = False
        self._mount_help_cache: str | None = None
        self._ssl_ctx: ssl.SSLContext | None = None
        if cfg.ca_bundle:
            self._ssl_ctx = ssl.create_default_context(cafile=cfg.ca_bundle)
        self._load_state()

    def request_stop(self, signum: int, _frame: Any) -> None:
        LOG.info("Received signal %d; shutting down cleanly...", signum)
        self.stop_requested = True

    def _load_state(self) -> None:
        path = Path(self.cfg.state_file)
        if not path.exists():
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                users = data.get("managedUsers")
                shares = data.get("managedShares")
                if isinstance(users, dict):
                    self.managed_users = {
                        str(k): str(v) for k, v in users.items() if isinstance(k, str)
                    }
                if isinstance(shares, dict):
                    self.managed_shares = {
                        str(k): v for k, v in shares.items() if isinstance(v, dict)
                    }
        except Exception as exc:
            LOG.warning("Failed to load sync state file %s: %s", path, exc)

    def _save_state(self) -> None:
        if self.cfg.dry_run:
            return
        state_obj = {
            "managedUsers": self.managed_users,
            "managedShares": self.managed_shares,
        }
        atomic_write_text(
            self.cfg.state_file,
            json.dumps(state_obj, indent=2, sort_keys=True) + "\n",
            mode=0o600,
        )

    def fetch_bundle(self) -> Any:
        if self.cfg.static_bundle_path:
            raw = Path(self.cfg.static_bundle_path).read_text(encoding="utf-8")
            return json.loads(raw)

        url = f"{self.cfg.api_url.rstrip('/')}/_planefs/api/v1/gateways/sync-bundle"
        headers = {
            "Accept": "application/json",
            "User-Agent": "planefs-smb-sync/1.0",
        }
        if self.cfg.gateway_token:
            headers["Authorization"] = f"Bearer {self.cfg.gateway_token}"

        req = urllib.request.Request(url, headers=headers, method="GET")
        with urllib.request.urlopen(
            req, timeout=self.cfg.http_timeout, context=self._ssl_ctx
        ) as resp:
            if resp.status != 200:
                raise RuntimeError(f"Unexpected HTTP status {resp.status} from sync-bundle")
            body = resp.read().decode("utf-8")
            return json.loads(body)

    def list_tdbsam_users(self) -> set[str]:
        if self.cfg.dry_run:
            return set(self.managed_users.keys())
        res = run_cmd(["pdbedit", "-L"], timeout=15.0)
        if res.returncode != 0:
            LOG.warning("pdbedit -L returned rc=%d: %s", res.returncode, res.stderr.strip())
            return set()
        users: set[str] = set()
        for line in res.stdout.splitlines():
            if ":" in line:
                name = line.split(":", 1)[0].strip()
                if name:
                    users.add(name)
        return users

    def ensure_linux_user(self, username: str) -> None:
        try:
            entry = pwd.getpwnam(username)
            if entry.pw_uid == 0:
                raise RuntimeError(f"Refusing to manage UID 0 account {username!r}")
            return
        except KeyError:
            pass

        cmd = [
            "useradd",
            "--system",
            "--no-create-home",
            "--shell",
            "/usr/sbin/nologin",
            username,
        ]
        if self.cfg.dry_run:
            LOG.info("[dry-run] Would create Linux system user: %s", username)
            return
        LOG.info("Creating Linux system account for SMB user %r", username)
        run_cmd(cmd, check=True)

    def sync_tdbsam_user(
        self,
        username: str,
        nt_hash_hex: str,
        fingerprint: str,
        existing_tdbsam_users: set[str],
    ) -> bool:
        """Ensure `username` exists in Samba tdbsam with the exact NT hash.

        Returns True if the user was created or its NT hash was updated.
        """
        self.ensure_linux_user(username)

        already_in_tdb = username in existing_tdbsam_users
        prev_fp = self.managed_users.get(username)
        if already_in_tdb and prev_fp == fingerprint:
            return False

        if self.cfg.dry_run:
            action = "update NT hash for" if already_in_tdb else "add"
            LOG.info("[dry-run] Would %s Samba tdbsam user %r", action, username)
            return True

        if not already_in_tdb:
            LOG.info("Adding SMB user %r to Samba tdbsam via NT hash", username)
            # Samba 4.23+ rejects `pdbedit -a --set-nt-hash` without stdin password prompts.
            # Provision the tdbsam entry first with an ephemeral random stdin password (never in argv/logs),
            # then immediately overwrite its credential with the authoritative NT hash (fail-closed rollback on error).
            tmp_pw = secrets.token_hex(16)
            create_res = subprocess.run(
                ["pdbedit", "-a", "-t", "-u", username],
                input=f"{tmp_pw}\n{tmp_pw}\n",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=15.0,
                check=False,
            )
            res = run_cmd(
                ["pdbedit", "-u", username, f"--set-nt-hash={nt_hash_hex}"],
                timeout=15.0,
            )
            if res.returncode != 0:
                # Fallback for older Samba builds that support single-step -a --set-nt-hash
                res_direct = run_cmd(
                    ["pdbedit", "-a", "-u", username, f"--set-nt-hash={nt_hash_hex}"],
                    timeout=15.0,
                )
                if res_direct.returncode != 0:
                    if create_res.returncode == 0:
                        # Roll back temporary account so a throwaway password never lingers in tdbsam
                        run_cmd(["pdbedit", "-x", "-u", username], timeout=10.0)
                    raise RuntimeError(
                        f"Failed to add/update Samba tdbsam user {username!r}: "
                        f"{res.stderr.strip() or res_direct.stderr.strip() or create_res.stderr.strip()}"
                    )
        else:
            LOG.info("Updating NT hash for SMB user %r in Samba tdbsam", username)
            run_cmd(
                ["pdbedit", "-u", username, f"--set-nt-hash={nt_hash_hex}"],
                timeout=15.0,
                check=True,
            )

        return True

    def remove_tdbsam_user(self, username: str) -> None:
        if self.cfg.dry_run:
            LOG.info("[dry-run] Would delete Samba tdbsam user %r", username)
            return
        LOG.info("Revoking SMB user %r from Samba tdbsam", username)
        res = run_cmd(["pdbedit", "-x", "-u", username], timeout=15.0)
        if res.returncode != 0:
            LOG.warning(
                "pdbedit -x -u %r returned rc=%d: %s",
                username,
                res.returncode,
                res.stderr.strip(),
            )

    def _get_mount_help(self) -> str:
        if self._mount_help_cache is not None:
            return self._mount_help_cache
        if not os.path.exists(self.cfg.mount_bin):
            self._mount_help_cache = ""
            return ""
        try:
            res = run_cmd([self.cfg.mount_bin, "--help"], timeout=5.0)
            self._mount_help_cache = f"{res.stdout}\n{res.stderr}"
        except Exception:
            self._mount_help_cache = ""
        return self._mount_help_cache

    def _build_mount_command(
        self, bucket: str, mountpoint: str, bucket_cache_dir: str
    ) -> list[str]:
        help_text = self._get_mount_help()
        cmd = [self.cfg.mount_bin]

        uses_bucket_flag = "--bucket" in help_text
        uses_mountpoint_flag = "--mountpoint" in help_text or "--mount-point" in help_text

        if uses_bucket_flag and uses_mountpoint_flag:
            mp_flag = "--mountpoint" if "--mountpoint" in help_text else "--mount-point"
            cmd.extend(["--bucket", bucket, mp_flag, mountpoint])
        elif uses_bucket_flag:
            cmd.extend(["--bucket", bucket, mountpoint])
        elif help_text:
            cmd.extend([bucket, mountpoint])
        else:
            # Default when binary help isn't available (e.g. dry-run outside container)
            cmd.extend(["--bucket", bucket, "--mountpoint", mountpoint])

        if self.cfg.api_url:
            if "--url" in help_text or not help_text:
                cmd.extend(["--url", self.cfg.api_url])
            elif "--api-url" in help_text:
                cmd.extend(["--api-url", self.cfg.api_url])

        cmd.extend(["--cache-mode", self.cfg.cache_mode, "--cache-dir", bucket_cache_dir])

        if self.cfg.max_cache_bytes > 0 and ("--max-cache-bytes" in help_text or not help_text):
            cmd.extend(["--max-cache-bytes", str(self.cfg.max_cache_bytes)])

        if self.cfg.max_readahead_mb > 0 and ("--max-readahead-mb" in help_text or not help_text):
            cmd.extend(["--max-readahead-mb", str(self.cfg.max_readahead_mb)])

        if "--allow-other" in help_text or not help_text:
            cmd.append("--allow-other")

        if self.cfg.mount_dir_mode and ("--dir-mode" in help_text or not help_text):
            cmd.extend(["--dir-mode", self.cfg.mount_dir_mode])

        if self.cfg.mount_file_mode and ("--file-mode" in help_text or not help_text):
            cmd.extend(["--file-mode", self.cfg.mount_file_mode])

        if "--writeback-delay-ms" in help_text or not help_text:
            cmd.extend(["--writeback-delay-ms", str(self.cfg.writeback_delay_ms)])

        if self.cfg.mount_extra_args:
            cmd.extend(self.cfg.mount_extra_args)

        return cmd

    def _build_mount_env(
        self, bucket: str, mountpoint: str, bucket_cache_dir: str, extras: BundleExtras
    ) -> dict[str, str]:
        env = os.environ.copy()
        if self.cfg.api_url:
            env["PLANEFS_API_URL"] = self.cfg.api_url
            env["PLANEFS_URL"] = self.cfg.api_url
        if self.cfg.gateway_token:
            env["PLANEFS_GATEWAY_TOKEN"] = self.cfg.gateway_token
            env["PLANEFS_TOKEN"] = self.cfg.gateway_token
        env["PLANEFS_ALLOW_OTHER"] = "1"
        if self.cfg.mount_dir_mode:
            env["PLANEFS_DIR_MODE"] = self.cfg.mount_dir_mode
        if self.cfg.mount_file_mode:
            env["PLANEFS_FILE_MODE"] = self.cfg.mount_file_mode
        env["PLANEFS_WRITEBACK_DELAY_MS"] = str(self.cfg.writeback_delay_ms)
        env["PLANEFS_BUCKET"] = bucket
        env["PLANEFS_MOUNTPOINT"] = mountpoint
        env["PLANEFS_CACHE_MODE"] = self.cfg.cache_mode
        env["PLANEFS_CACHE_DIR"] = bucket_cache_dir
        env["PLANEFS_MAX_CACHE_BYTES"] = str(self.cfg.max_cache_bytes)
        env["PLANEFS_MAX_READAHEAD_MB"] = str(self.cfg.max_readahead_mb)
        if extras.s3_endpoint and not env.get("PLANEFS_S3_ENDPOINT"):
            env["PLANEFS_S3_ENDPOINT"] = extras.s3_endpoint
        if extras.engine_url and not env.get("PLANEFS_ENGINE_URL"):
            env["PLANEFS_ENGINE_URL"] = extras.engine_url
        if extras.access_key_id and not env.get("PLANEFS_ACCESS_KEY_ID"):
            env["PLANEFS_ACCESS_KEY_ID"] = extras.access_key_id
        if extras.secret_access_key and not env.get("PLANEFS_SECRET_ACCESS_KEY"):
            env["PLANEFS_SECRET_ACCESS_KEY"] = extras.secret_access_key
        return env

    def ensure_bucket_mount(self, bucket: str, extras: BundleExtras) -> bool:
        """Ensure the FUSE mount for `bucket` is alive and healthy.

        Returns True iff the mount is verified active and ready for `smbd`, or False on failure/backoff
        (in which case the underlying mountpoint is locked down to `0000` fail-closed).
        """
        mount_root_norm = os.path.normpath(self.cfg.mount_root)
        cache_root_norm = os.path.normpath(self.cfg.cache_dir)
        mountpoint = os.path.normpath(os.path.join(mount_root_norm, bucket))
        bucket_cache_dir = os.path.normpath(os.path.join(cache_root_norm, bucket))

        if not mountpoint.startswith(mount_root_norm + os.sep):
            raise ValueError(f"Unsafe mountpoint derived for bucket {bucket!r}")
        if not bucket_cache_dir.startswith(cache_root_norm + os.sep):
            raise ValueError(f"Unsafe cache_dir derived for bucket {bucket!r}")

        active_mounts = list_active_mounts()
        managed = self.mounts.get(bucket)

        if managed is not None and managed.process is not None:
            rc = managed.process.poll()
            if rc is None and mountpoint in active_mounts and not is_mount_stale(mountpoint):
                managed.consecutive_failures = 0
                return True
            if rc is not None:
                LOG.warning(
                    "planefs-mount for bucket %r exited unexpectedly (rc=%d); will respawn",
                    bucket,
                    rc,
                )
                managed.process = None
                managed.consecutive_failures += 1
                if not self.cfg.dry_run:
                    unmount_path(mountpoint)
                    lock_mountpoint(mountpoint)
            elif is_mount_stale(mountpoint):
                LOG.warning(
                    "Detected stale FUSE mount at %s for bucket %r; recycling",
                    mountpoint,
                    bucket,
                )
                self._stop_mount_process(managed)
                managed.consecutive_failures += 1
            else:
                LOG.warning(
                    "FUSE mount at %s for bucket %r disappeared from /proc/mounts; recycling",
                    mountpoint,
                    bucket,
                )
                self._stop_mount_process(managed)
                managed.consecutive_failures += 1

        if managed is None:
            managed = ManagedMount(
                bucket=bucket,
                mountpoint=mountpoint,
                cache_dir=bucket_cache_dir,
            )
            self.mounts[bucket] = managed

        # Exponential backoff on rapid crash loops (cap 60s)
        if managed.consecutive_failures > 0:
            backoff = min(60.0, float(2 ** min(managed.consecutive_failures, 6)))
            elapsed = time.monotonic() - managed.last_spawn_monotonic
            if elapsed < backoff:
                if not self.cfg.dry_run and mountpoint not in list_active_mounts():
                    lock_mountpoint(mountpoint)
                return False

        if self.cfg.dry_run:
            cmd = self._build_mount_command(bucket, mountpoint, bucket_cache_dir)
            LOG.info("[dry-run] Would spawn FUSE mount: %s", redact_cmd(cmd))
            return True

        if mountpoint in active_mounts or is_mount_stale(mountpoint):
            LOG.info("Cleaning up pre-existing/stale FUSE mount at %s", mountpoint)
            unmount_path(mountpoint)

        lock_mountpoint(mountpoint)
        os.makedirs(bucket_cache_dir, mode=0o750, exist_ok=True)

        cmd = self._build_mount_command(bucket, mountpoint, bucket_cache_dir)
        env = self._build_mount_env(bucket, mountpoint, bucket_cache_dir, extras)
        LOG.info("Spawning FUSE mount for bucket %r: %s", bucket, redact_cmd(cmd))

        managed.last_spawn_monotonic = time.monotonic()
        managed.process = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            env=env,
        )

        # Wait briefly for FUSE mount to appear in /proc/mounts
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline and not self.stop_requested:
            if managed.process.poll() is not None:
                LOG.error(
                    "planefs-mount for bucket %r exited during startup (rc=%d)",
                    bucket,
                    managed.process.returncode,
                )
                managed.consecutive_failures += 1
                managed.process = None
                unmount_path(mountpoint)
                lock_mountpoint(mountpoint)
                return False
            if mountpoint in list_active_mounts() and not is_mount_stale(mountpoint):
                LOG.info("FUSE mount ready for bucket %r at %s", bucket, mountpoint)
                managed.consecutive_failures = 0
                return True
            time.sleep(0.2)

        LOG.error(
            "planefs-mount for bucket %r did not mount at %s within startup window; cleaning up",
            bucket,
            mountpoint,
        )
        self._stop_mount_process(managed)
        managed.consecutive_failures += 1
        return False

    def _stop_mount_process(self, managed: ManagedMount) -> None:
        if self.cfg.dry_run:
            LOG.info("[dry-run] Would unmount and stop %r", managed.mountpoint)
            managed.process = None
            return

        unmount_path(managed.mountpoint)
        proc = managed.process
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=25.0)
            except subprocess.TimeoutExpired:
                LOG.warning(
                    "planefs-mount for bucket %r did not exit after SIGTERM; sending SIGKILL",
                    managed.bucket,
                )
                proc.kill()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass
        managed.process = None
        unmount_path(managed.mountpoint)
        lock_mountpoint(managed.mountpoint)

    def _enforce_existing_mounts_fail_closed(self) -> None:
        """Even if the control-plane sync-bundle fetch fails/times out, tear down any SMB
        shares whose underlying FUSE mount died so `smbd` never serves the VPS rootfs."""
        if self.cfg.dry_run or not self.mounts:
            return
        active_mounts = list_active_mounts()
        dead_buckets: set[str] = set()
        for bucket, managed in list(self.mounts.items()):
            dead = (
                managed.process is None
                or managed.process.poll() is not None
                or managed.mountpoint not in active_mounts
                or is_mount_stale(managed.mountpoint)
            )
            if dead:
                LOG.warning(
                    "Detected dead/stale FUSE mount for bucket %r during offline cycle; locking mountpoint fail-closed",
                    bucket,
                )
                self._stop_mount_process(managed)
                dead_buckets.add(bucket)

        if not dead_buckets:
            return
        for share_name, meta in list(self.managed_shares.items()):
            if meta.get("bucket") in dead_buckets:
                self.smbcontrol_close_share(share_name)

    def unmount_unused_buckets(self, required_buckets: set[str]) -> None:
        stale_buckets = [b for b in list(self.mounts.keys()) if b not in required_buckets]
        for bucket in stale_buckets:
            managed = self.mounts.pop(bucket)
            LOG.info("Unmounting no-longer-referenced bucket %r (%s)", bucket, managed.mountpoint)
            self._stop_mount_process(managed)

    def smbcontrol_reload(self) -> bool:
        if self.cfg.dry_run:
            LOG.info("[dry-run] Would run: smbcontrol smbd reload-config")
            return True
        res = run_cmd(["smbcontrol", "smbd", "reload-config"], timeout=10.0)
        if res.returncode == 0:
            LOG.info("Reloaded Samba configuration gracefully via smbcontrol")
            self.pending_reload = False
            return True
        LOG.warning(
            "smbcontrol smbd reload-config failed (rc=%d, smbd may still be starting): %s",
            res.returncode,
            res.stderr.strip(),
        )
        self.pending_reload = True
        return False

    def smbcontrol_close_share(self, share_name: str) -> None:
        if self.cfg.dry_run:
            LOG.info("[dry-run] Would run: smbcontrol smbd close-share %s", share_name)
            return
        LOG.info("Closing active SMB sessions on share %r", share_name)
        res = run_cmd(["smbcontrol", "smbd", "close-share", share_name], timeout=10.0)
        if res.returncode != 0:
            LOG.warning(
                "smbcontrol smbd close-share %r returned rc=%d: %s",
                share_name,
                res.returncode,
                res.stderr.strip(),
            )

    def reconcile_once(self) -> None:
        try:
            payload = self.fetch_bundle()
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                LOG.error(
                    "Sync-bundle rate-limited (HTTP 429); ensure PLANEFS_GATEWAY_TOKEN is an instance_admin API token with rate limiting disabled"
                )
            elif exc.code in (401, 403):
                LOG.error(
                    "Sync-bundle authentication failed (HTTP %d); check PLANEFS_GATEWAY_TOKEN",
                    exc.code,
                )
            else:
                LOG.warning("Sync-bundle HTTP error (HTTP %d): %s", exc.code, exc.reason)
            return
        except FileNotFoundError:
            LOG.warning("Static SMB bundle file not found: %s", self.cfg.static_bundle_path)
            return
        except Exception as exc:
            LOG.warning("Failed to fetch/parse SMB sync-bundle (keeping existing state): %s", exc)
            self._enforce_existing_mounts_fail_closed()
            return

        credentials, extras = parse_credentials(payload)
        share_specs = build_share_specs(credentials, self.cfg.mount_root)

        # Deduplicate users (latest valid NT hash wins if user appears on multiple shares)
        desired_users: dict[str, SmbCredential] = {}
        for cred in credentials:
            desired_users[cred.username] = cred

        desired_buckets = {spec.bucket for spec in share_specs}
        desired_shares_map = {spec.name: spec for spec in share_specs}

        # 1. Determine users & shares that were revoked, removed, or tightened
        removed_users = sorted(set(self.managed_users.keys()) - set(desired_users.keys()))
        shares_to_close: set[str] = set()

        for old_share_name, old_meta in self.managed_shares.items():
            new_spec = desired_shares_map.get(old_share_name)
            if new_spec is None:
                shares_to_close.add(old_share_name)
                continue
            old_valid = set(old_meta.get("validUsers", []))
            old_write = set(old_meta.get("writeUsers", []))
            old_cidrs = tuple(old_meta.get("allowedCidrs", []))
            new_valid = set(new_spec.valid_users)
            new_write = set(new_spec.write_users)
            # Close active connections if access shrank, write privileges dropped, or CIDRs changed
            if (
                (old_valid - new_valid)
                or (old_write - new_write)
                or (old_cidrs != new_spec.allowed_cidrs)
                or old_meta.get("bucket") != new_spec.bucket
                or old_meta.get("prefix") != new_spec.prefix
            ):
                shares_to_close.add(old_share_name)

        # Also close shares belonging to any user whose NT hash rotated
        rotated_users: set[str] = set()
        for username, cred in desired_users.items():
            prev_fp = self.managed_users.get(username)
            if prev_fp is not None and prev_fp != cred.hash_fingerprint:
                rotated_users.add(username)
        if rotated_users:
            for spec in share_specs:
                if rotated_users.intersection(spec.valid_users):
                    shares_to_close.add(spec.name)

        # 2. Revoke removed/banned users from tdbsam IMMEDIATELY (closes auth window first)
        for username in removed_users:
            self.remove_tdbsam_user(username)
            self.managed_users.pop(username, None)

        # 3. Provision / update active Linux + Samba tdbsam users via NT hash
        existing_tdbsam_users = self.list_tdbsam_users()
        for username, cred in sorted(desired_users.items()):
            try:
                self.sync_tdbsam_user(
                    username,
                    cred.nt_hash_hex,
                    cred.hash_fingerprint,
                    existing_tdbsam_users,
                )
                self.managed_users[username] = cred.hash_fingerprint
            except Exception as exc:
                LOG.error("Failed to sync Samba user %r: %s", username, exc)

        # 4. Ensure FUSE mounts are running & healthy for every active bucket
        healthy_buckets: set[str] = set()
        for bucket in sorted(desired_buckets):
            try:
                if self.ensure_bucket_mount(bucket, extras):
                    healthy_buckets.add(bucket)
            except Exception as exc:
                LOG.error("Failed to ensure FUSE mount for bucket %r: %s", bucket, exc)

        # Fail-closed: only publish SMB shares whose underlying FUSE mount is verified active;
        # close any open SMB sessions on shares whose FUSE mount failed so `smbd` never exposes
        # the empty underlying VPS root filesystem.
        active_share_specs: list[ShareSpec] = []
        for spec in share_specs:
            if spec.bucket in healthy_buckets:
                active_share_specs.append(spec)
            else:
                LOG.warning(
                    "Withholding SMB share %r while FUSE mount for bucket %r is unhealthy",
                    spec.name,
                    spec.bucket,
                )
                shares_to_close.add(spec.name)

        # 5. Render and atomically replace /etc/samba/shares.conf
        rendered_conf = render_shares_conf(
            active_share_specs,
            disable_xattr_vfs=self.cfg.disable_xattr_vfs,
            force_user=self.cfg.force_user,
        )
        conf_changed = False
        if self.cfg.dry_run:
            LOG.info(
                "[dry-run] Rendered %d share(s) for %s",
                len(active_share_specs),
                self.cfg.shares_conf,
            )
        else:
            conf_changed = atomic_write_text(self.cfg.shares_conf, rendered_conf, mode=0o644)

        # 6. Reload Samba config BEFORE closing sessions so revoked/unhealthy clients cannot race back in
        if conf_changed or shares_to_close or self.pending_reload:
            self.smbcontrol_reload()

        # 7. Immediately disconnect active sessions on removed/tightened/rotated/unhealthy shares
        for share_name in sorted(shares_to_close):
            self.smbcontrol_close_share(share_name)

        # 8. Unmount buckets no longer referenced by any active share
        self.unmount_unused_buckets(desired_buckets)

        # 9. Persist reconciled state (never contains plaintext passwords or raw NT hashes)
        self.managed_shares = {
            spec.name: spec.to_state_dict() for spec in active_share_specs
        }
        self._save_state()

    def shutdown(self) -> None:
        # Close active SMB shares before unmounting FUSE so smbd releases open handles cleanly
        for share_name in sorted(self.managed_shares.keys()):
            self.smbcontrol_close_share(share_name)
        for bucket, managed in list(self.mounts.items()):
            LOG.info("Stopping FUSE mount for bucket %r (%s)", bucket, managed.mountpoint)
            self._stop_mount_process(managed)
        self.mounts.clear()

    def run(self) -> int:
        LOG.info(
            "Starting PlaneFS SMB sync daemon (mode=%s, interval=%.1fs, shares_conf=%s)",
            f"static:{self.cfg.static_bundle_path}" if self.cfg.static_bundle_path else f"api:{self.cfg.api_url}",
            self.cfg.sync_interval,
            self.cfg.shares_conf,
        )
        try:
            while not self.stop_requested:
                self.reconcile_once()
                if self.cfg.once or self.stop_requested:
                    break
                # Responsive sleep that wakes promptly on SIGTERM/SIGINT
                deadline = time.monotonic() + self.cfg.sync_interval
                while not self.stop_requested and time.monotonic() < deadline:
                    time.sleep(min(0.5, max(0.05, deadline - time.monotonic())))
        finally:
            if not self.cfg.once:
                self.shutdown()
        return 0


def load_config(argv: list[str] | None = None) -> Config:
    parser = argparse.ArgumentParser(
        description="PlaneFS SMB 3.1.1 credential, FUSE mount & share sync daemon"
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single reconciliation pass and exit",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate bundle and log planned actions without mutating OS or Samba state",
    )
    args = parser.parse_args(argv)

    interval_raw = os.environ.get("PLANEFS_SMB_SYNC_INTERVAL", "15").strip() or "15"
    try:
        sync_interval = max(2.0, float(interval_raw))
    except ValueError:
        sync_interval = 15.0

    timeout_raw = os.environ.get("PLANEFS_SMB_HTTP_TIMEOUT", "30").strip() or "30"
    try:
        http_timeout = max(2.0, float(timeout_raw))
    except ValueError:
        http_timeout = 30.0

    max_cache_raw = os.environ.get("PLANEFS_MAX_CACHE_BYTES", "0").strip() or "0"
    try:
        max_cache_bytes = max(0, int(max_cache_raw))
    except ValueError:
        max_cache_bytes = 0

    max_readahead_raw = os.environ.get("PLANEFS_MAX_READAHEAD_MB", "32").strip() or "32"
    try:
        max_readahead_mb = max(1, int(max_readahead_raw))
    except ValueError:
        max_readahead_mb = 32

    wb_delay_raw = os.environ.get("PLANEFS_WRITEBACK_DELAY_MS", "1500").strip() or "1500"
    try:
        writeback_delay_ms = max(0, int(wb_delay_raw))
    except ValueError:
        writeback_delay_ms = 1500

    extra_raw = os.environ.get("PLANEFS_MOUNT_EXTRA_ARGS", "").strip()
    extra_args = shlex.split(extra_raw) if extra_raw else []

    return Config(
        api_url=os.environ.get("PLANEFS_API_URL", "http://planefs:9000").strip(),
        gateway_token=os.environ.get("PLANEFS_GATEWAY_TOKEN", "").strip(),
        static_bundle_path=os.environ.get("PLANEFS_SMB_STATIC_BUNDLE", "").strip(),
        sync_interval=sync_interval,
        http_timeout=http_timeout,
        mount_root=os.environ.get("PLANEFS_SMB_MOUNT_ROOT", "/srv/planefs").strip(),
        cache_dir=os.environ.get("PLANEFS_SMB_CACHE_DIR", "/var/cache/planefs-smb").strip(),
        shares_conf=os.environ.get("PLANEFS_SMB_SHARES_CONF", "/etc/samba/shares.conf").strip(),
        state_file=os.environ.get(
            "PLANEFS_SMB_STATE_FILE", "/var/lib/samba/planefs-sync-state.json"
        ).strip(),
        mount_bin=os.environ.get("PLANEFS_MOUNT_BIN", "/usr/local/bin/planefs-mount").strip(),
        cache_mode=os.environ.get("PLANEFS_MOUNT_CACHE_MODE", "writes").strip() or "writes",
        max_cache_bytes=max_cache_bytes,
        max_readahead_mb=max_readahead_mb,
        mount_dir_mode=os.environ.get("PLANEFS_MOUNT_DIR_MODE", "0777").strip() or "0777",
        mount_file_mode=os.environ.get("PLANEFS_MOUNT_FILE_MODE", "0666").strip() or "0666",
        writeback_delay_ms=writeback_delay_ms,
        force_user=os.environ.get("PLANEFS_SMB_FORCE_USER", "").strip(),
        mount_extra_args=extra_args,
        ca_bundle=os.environ.get("PLANEFS_SMB_CA_BUNDLE", "").strip(),
        disable_xattr_vfs=os.environ.get("PLANEFS_SMB_DISABLE_XATTR_VFS", "").strip().lower()
        in ("1", "true", "yes"),
        dry_run=bool(args.dry_run),
        once=bool(args.once),
    )


def main(argv: list[str] | None = None) -> int:
    log_level_name = os.environ.get("PLANEFS_SMB_SYNC_LOG_LEVEL", "INFO").upper()
    log_level = getattr(logging, log_level_name, logging.INFO)
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stdout,
    )

    cfg = load_config(argv)
    daemon = SmbSyncDaemon(cfg)
    signal.signal(signal.SIGTERM, daemon.request_stop)
    signal.signal(signal.SIGINT, daemon.request_stop)
    return daemon.run()


if __name__ == "__main__":
    sys.exit(main())
