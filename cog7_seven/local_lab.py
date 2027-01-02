"""Local (non-Docker) WordPress lab provider for EchoSpider.

Snapshot/restore callbacks for run_echospider_pipeline plus local
activation replacing the daemon docker-exec path. WordPress runs
under PHP built-in server with SQLite, so mutable state is the
.ht.sqlite DB file plus uploads and installed plugin directories.
snapshot() copies DB + uploads and records plugin dirs.
restore() copies back, removes plugin dirs added after snapshot,
and verifies the restored DB hash.
activate() safely extracts a plugin ZIP into wp-content/plugins
and activates it via a PHP bootstrap helper (no Docker, no WP-CLI).
"""
from __future__ import annotations
import hashlib
import json
import os
import shutil
import subprocess
import zipfile
from pathlib import Path

# Item 3/10: local_lab executes plugin code on the host under the PHP
# built-in server. It is a Class-P door, not the runtime_lab door, so
# activation requires an explicit opt-in. Snapshot/restore (file ops)
# stay available without it.
def require_local_lab_enabled() -> None:
    if os.environ.get("WP_AUDIT_LOCAL_LAB_ENABLED") != "1":
        raise PermissionError(
            "LocalWordPressLab activation is disabled by default; "
            "set WP_AUDIT_LOCAL_LAB_ENABLED=1 to authorize host plugin execution."
        )

SQLITE_PLUGIN_DIR = "sqlite-database-integration"

def _sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def _safe_extract(zip_path, dest):
    dest_resolved = dest.resolve()
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.infolist():
            target = (dest / member.filename).resolve()
            if not str(target).startswith(str(dest_resolved)):
                raise ValueError("zip entry escapes target: " + member.filename)
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member) as src, target.open("wb") as out:
                    shutil.copyfileobj(src, out)

def _find_plugin_root(staging: Path, prefer_slug: str) -> Path:
    """Return the extracted dir containing the plugin main file.

    Prefers staging/<prefer_slug> when it directly holds a header file;
    otherwise breadth-first search (depth <= 3) for a dir whose .php
    files carry a Plugin Name header. Falls back to staging itself.
    """
    def _has_header(d: Path) -> bool:
        try:
            for f in sorted(d.glob("*.php")):
                try:
                    head = f.read_bytes()[:8192].decode("utf-8", "replace")
                except OSError:
                    continue
                if "Plugin Name:" in head:
                    return True
        except OSError:
            pass
        return False

    preferred = staging / prefer_slug
    if preferred.is_dir() and _has_header(preferred):
        return preferred
    queue = [staging]
    depth = 0
    while queue and depth < 3:
        nxt = []
        for d in queue:
            if _has_header(d):
                return d
            try:
                nxt.extend(p for p in sorted(d.iterdir()) if p.is_dir())
            except OSError:
                pass
        queue = nxt
        depth += 1
    return preferred if preferred.is_dir() else staging


class LocalWordPressLab:
    def __init__(self, wp_root, php_bin="php", keep_snapshots=False):
        self.wp_root = Path(wp_root)
        self.php_bin = php_bin
        self.keep_snapshots = keep_snapshots
        self.snapshots_dir = self.wp_root.parent / ".snapshots"
        self.db_file = self._find_db_file()
        if not self.db_file.is_file():
            raise FileNotFoundError("SQLite DB not found: " + str(self.db_file))
    @property
    def plugins_dir(self):
        return self.wp_root / "wp-content" / "plugins"
    @property
    def uploads_dir(self):
        return self.wp_root / "wp-content" / "uploads"
    def _find_db_file(self):
        wp_content = self.wp_root / "wp-content"
        found = sorted(wp_content.rglob("*.sqlite")) if wp_content.exists() else []
        return found[0] if found else wp_content / "database" / ".ht.sqlite"
    def list_plugin_dirs(self):
        if not self.plugins_dir.is_dir():
            return []
        return sorted(p.name for p in self.plugins_dir.iterdir() if p.is_dir())
    def snapshot(self):
        seed = str(self.db_file) + ":" + str(self.db_file.stat().st_mtime_ns)
        snap_id = hashlib.sha256(seed.encode()).hexdigest()[:16]
        snap_dir = self.snapshots_dir / snap_id
        if snap_dir.exists():
            shutil.rmtree(snap_dir)
        snap_dir.mkdir(parents=True)
        db_copy = snap_dir / self.db_file.name
        shutil.copy2(self.db_file, db_copy)
        if self.uploads_dir.exists():
            shutil.copytree(self.uploads_dir, snap_dir / "uploads")
        plugins_before = self.list_plugin_dirs()
        h = hashlib.sha256()
        h.update(_sha256_file(db_copy).encode())
        h.update(json.dumps(plugins_before).encode())
        return {"snapshot_id": snap_id, "state_hash": h.hexdigest(),
                "db_sha256": _sha256_file(db_copy), "snap_dir": str(snap_dir),
                "plugins_before": plugins_before, "provider": "local_filesystem"}
    def restore(self, snapshot):
        import time
        snap_dir = Path(snapshot["snap_dir"])
        src = snap_dir / self.db_file.name
        # The PHP built-in server keeps the WAL open during requests; copy2
        # can hit WinError 32. Retry a few times, then fall back to truncating
        # the DB file in place (same inode, safe for the open handle).
        last_exc = None
        for _attempt in range(5):
            try:
                shutil.copy2(src, self.db_file)
                last_exc = None
                break
            except PermissionError as exc:
                last_exc = exc
                time.sleep(0.5)
        if last_exc is not None:
            with open(src, "rb") as fh:
                data = fh.read()
            with open(self.db_file, "r+b") as fh:
                fh.seek(0)
                fh.write(data)
                fh.truncate(len(data))
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = self.db_file.with_name(self.db_file.name + suffix)
            if sidecar.exists():
                try:
                    sidecar.unlink()
                except PermissionError:
                    pass  # server still holds it; stale WAL is truncated by SQLite on next open
        uploads_copy = snap_dir / "uploads"
        if uploads_copy.exists():
            if self.uploads_dir.exists():
                shutil.rmtree(self.uploads_dir)
            shutil.copytree(uploads_copy, self.uploads_dir)
        before = set(snapshot.get("plugins_before") or [])
        for name in self.list_plugin_dirs():
            if name not in before and name != SQLITE_PLUGIN_DIR:
                shutil.rmtree(self.plugins_dir / name, ignore_errors=True)
        verified = _sha256_file(self.db_file) == snapshot.get("db_sha256")
        if not self.keep_snapshots:
            shutil.rmtree(snap_dir, ignore_errors=True)
        return {"restored": True, "verified": verified,
                "snapshot_id": snapshot["snapshot_id"],
                "state_hash": snapshot["state_hash"],
                "provider": "local_filesystem"}
    def activate(self, plugin_zip, slug, version=""):
        require_local_lab_enabled()
        plugin_dir = self.plugins_dir / slug
        if plugin_dir.exists():
            shutil.rmtree(plugin_dir)
        staging = self.wp_root.parent / ".staging" / slug
        if staging.exists():
            shutil.rmtree(staging)
        _safe_extract(Path(plugin_zip), staging)
        source = _find_plugin_root(staging, slug)
        shutil.copytree(source, plugin_dir)
        shutil.rmtree(staging, ignore_errors=True)
        helper = self.wp_root.parent / "activate_plugin.php"
        proc = subprocess.run([self.php_bin, str(helper), slug],
                              capture_output=True, text=True, timeout=120,
                              cwd=str(self.wp_root))
        output = (proc.stdout + proc.stderr).strip()
        success = proc.returncode == 0 and "activated" in output.lower()
        return {"success": success, "slug": slug, "version": version,
                "output_excerpt": output[-600:], "returncode": proc.returncode}
    def deactivate(self, slug):
        require_local_lab_enabled()
        helper = self.wp_root.parent / "deactivate_plugin.php"
        if helper.is_file():
            proc = subprocess.run([self.php_bin, str(helper), slug],
                                  capture_output=True, text=True, timeout=120,
                                  cwd=str(self.wp_root))
            return {"success": proc.returncode == 0,
                    "output_excerpt": (proc.stdout + proc.stderr).strip()[-300:]}
        return {"success": False, "output_excerpt": "deactivate helper missing"}
