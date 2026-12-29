import os
import re
import stat
import json
import time
import uuid
import shutil
import zipfile
import logging
import threading
import sqlite3
import tempfile
import hashlib
from datetime import datetime
from typing import Optional, List, Dict, Any, Tuple

from config import paths
from core.config_manager import ConfigManager
from core.settings_manager import SettingsManager
from core.uid_generator import is_valid_agent_uid
from core.file_utils import atomic_json_write

_backup_targets_lock = threading.RLock()

DISALLOWED_SYSTEM_DIRS = (
    "/", "/etc", "/usr", "/boot", "/sys", "/proc", "/dev",
    "/bin", "/sbin", "/lib", "/lib64", "/var"
)

DISALLOWED_SENSITIVE_HOME_ENTRIES = (
    ".ssh",
    ".bashrc",
    ".bash_profile",
    ".bash_history",
    ".zshrc",
    ".profile",
    ".gnupg",
    ".config",
    ".local",
    ".var",
)

EXCLUDED_DIR_NAMES = {
    "node_modules", "puppeteer_cache", ".wwebjs_cache", "__pycache__",
    "browser_data", "audio_cache", "generated_media", "media", "web_cache",
    "whatsapp_data", "whatsapp_bridge"
}
EXCLUDED_FILE_NAMES = {
    "SingletonLock", "SingletonCookie", "SingletonSocket",
    "daemon.pid", "daemon.port", ".last_engine_update",
    "chat_history.db", "session_cache.json", "somatic_state.json"
}
EXCLUDED_FILE_SUFFIXES = {".db-wal", ".db-shm", ".sqlite3-wal", ".sqlite3-shm"}
EXCLUDED_EXTERNAL_DIR_NAMES = {
    "node_modules", "puppeteer_cache", ".wwebjs_cache", "__pycache__",
    ".git", ".venv", "venv", ".cache", "audio_cache", "generated_media",
    "browser_data", "media", "web_cache", "whatsapp_data", "whatsapp_bridge"
}

PRECOMPRESSED_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".webp", ".mp4", ".opus", ".ogg",
    ".mp3", ".wav", ".gz", ".zip", ".oaa", ".tar", ".tgz"
}

REQUIRED_INVENTORY = [
    "settings.json", "identity.txt", "trajectory.json", "pulses.db"
]

CORE_MEMORY_INVENTORY = [
    "mempalace/identity.txt", "mempalace/mirrors.json", "mempalace/short_term_mem.json",
    "mempalace/short_term_archive.json", "mempalace/identity_approvals.json",
    "mempalace/identity_delta_journal.json", "mempalace/corpus_meta.json",
    "mempalace/morpho_graph.db", "mempalace/chroma.sqlite3", "trajectory.db"
]


def format_bytes(b: float) -> str:
    """Formats a byte count into a human-readable string."""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if b < 1024.0:
            return f"{b:.1f} {unit}" if unit != 'B' else f"{int(b)} B"
        b /= 1024.0
    return f"{b:.1f} PB"



def _is_strictly_within(base_dir: str, candidate: str) -> bool:
    """Returns True if candidate is strictly contained inside base_dir using commonpath."""
    try:
        common = os.path.commonpath([base_dir, candidate])
    except ValueError:
        return False
    return common == base_dir and candidate != base_dir


def _has_symlink_component(base_dir: str, target_path: str) -> bool:
    """Returns True if any path segment from base_dir (exclusive) through target_path (inclusive) is a symlink."""
    rel = os.path.relpath(target_path, base_dir)
    if rel in ("", "."):
        return False
    cur = base_dir
    for part in rel.split(os.sep):
        if not part or part == ".":
            continue
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return True
    return False


def _safe_makedirs_under(base_dir: str, dir_path: str) -> None:
    """
    Creates dir_path segment by segment under base_dir, rejecting any symlink
    component along the way and verifying realpath containment.
    """
    base_real = os.path.realpath(base_dir)
    dir_abs = os.path.abspath(dir_path)
    if dir_abs == base_real:
        return
    if not _is_strictly_within(base_real, dir_abs):
        raise ValueError(f"Refusing to create directory outside base '{base_real}': {dir_path}")

    rel = os.path.relpath(dir_abs, base_real)
    cur = base_real
    for part in rel.split(os.sep):
        if not part or part == ".":
            continue
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise ValueError(f"Refusing to traverse symlink directory: {cur}")
        if not os.path.exists(cur):
            try:
                os.mkdir(cur)
            except FileExistsError:
                pass
        if os.path.islink(cur) or not os.path.isdir(cur):
            raise ValueError(f"Refusing to use non-directory or symlink path: {cur}")

    resolved_dir = os.path.realpath(dir_abs)
    if resolved_dir != base_real and not _is_strictly_within(base_real, resolved_dir):
        raise ValueError(f"Directory escaped base after creation: {dir_path}")


def _open_file_no_symlink(file_path: str, mode: int = 0o644):
    """Opens file_path for binary writing without following symlinks."""
    if os.path.islink(file_path):
        raise ValueError(f"Refusing to write through symlink: {file_path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(file_path, flags, mode)
    try:
        return os.fdopen(fd, "wb")
    except Exception:
        os.close(fd)
        raise


def _apply_safe_zip_permissions(file_obj: Any, file_path: str, external_attr: int) -> None:
    """Applies masked POSIX rwx permissions (stripping setuid/setgid/sticky bits)."""
    raw_mode = (external_attr >> 16) & 0xFFFF
    safe_mode = raw_mode & 0o777
    if not safe_mode:
        return
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(file_obj.fileno(), safe_mode)
        else:
            if os.path.islink(file_path):
                raise ValueError(f"Refusing to chmod symlink: {file_path}")
            os.chmod(file_path, safe_mode)
    except Exception as chmod_err:
        logging.debug(f"BackupManager: Could not set permissions on {file_path}: {chmod_err}")


def is_safe_external_backup_path(path: str) -> bool:
    """
    Validates that a path is safe for external backup target flagging or restoration.
    The path MUST be strictly within the user's home directory after symlink resolution,
    cannot contain symlink components between the home directory and the target,
    cannot reside in root/system directories, and cannot contain hidden dotfile/dot-directory
    components under the home directory.
    """
    if not path or not isinstance(path, str) or "\x00" in path:
        return False

    stripped = path.strip()
    if not stripped:
        return False

    expanded = os.path.expanduser(stripped)
    if not expanded:
        return False

    home_abs = os.path.abspath(os.path.expanduser("~"))
    home_real = os.path.realpath(home_abs)
    raw_abs = os.path.abspath(expanded)
    real_p = os.path.realpath(expanded)

    # Canonicalized target MUST be strictly within canonicalized user's home directory
    if not _is_strictly_within(home_real, real_p):
        return False

    # Lexical target must also be strictly within home_abs or home_real
    if _is_strictly_within(home_abs, raw_abs):
        base_for_raw = home_abs
    elif _is_strictly_within(home_real, raw_abs):
        base_for_raw = home_real
    else:
        return False

    # Reject any symlink component between home_dir and the target (including broken symlinks)
    if _has_symlink_component(base_for_raw, raw_abs) or _has_symlink_component(home_real, real_p):
        return False

    # Disallow root and system directories
    for sys_dir in DISALLOWED_SYSTEM_DIRS:
        sys_real = os.path.realpath(sys_dir) if sys_dir != "/" else "/"
        if real_p == sys_real:
            return False
        if sys_real != "/" and _is_strictly_within(sys_real, real_p):
            return False

    # Reject any hidden dotfiles or dot-directories under home_dir (e.g. .zshenv, .gitconfig, .ssh)
    rel_real = os.path.relpath(real_p, home_real)
    rel_raw = os.path.relpath(raw_abs, base_for_raw)
    for rel_candidate in (rel_real, rel_raw):
        parts = [p for p in rel_candidate.split(os.sep) if p]
        if not parts or any(part.startswith(".") for part in parts):
            return False

    return True


def _validate_external_manifest_and_members(
    zf: zipfile.ZipFile,
    archive_names: List[str],
    settings_prefix: str
) -> Optional[str]:
    """
    Validates _external_manifest.json and all _external_targets/ members in a backup zip
    before any extraction occurs. Returns an error message string if invalid, or None if valid.
    """
    ext_manifest_member = None
    ext_target_rel_names: List[str] = []

    for name in archive_names:
        if settings_prefix and name.startswith(settings_prefix):
            rel_name = name[len(settings_prefix):]
        else:
            rel_name = name
        if rel_name == "_external_manifest.json":
            ext_manifest_member = name
        elif rel_name.startswith("_external_targets/"):
            ext_target_rel_names.append(rel_name)

    if not ext_manifest_member and not ext_target_rel_names:
        return None

    if ext_target_rel_names and not ext_manifest_member:
        return "Archive contains _external_targets/ entries without _external_manifest.json"

    try:
        with zf.open(ext_manifest_member) as mf:
            ext_manifest = json.load(mf)
    except Exception as exc:
        return f"Invalid _external_manifest.json: {exc}"

    if not isinstance(ext_manifest, dict) or not isinstance(ext_manifest.get("targets"), list):
        return "Invalid _external_manifest.json structure: expected object with 'targets' list"

    ext_target_map: Dict[str, Dict[str, Any]] = {}
    for target in ext_manifest["targets"]:
        if not isinstance(target, dict):
            return "Invalid external target entry in _external_manifest.json"
        prefix = str(target.get("archive_prefix", "")).replace("\\", "/").strip("/")
        portable_dest = target.get("portable_path", "")
        target_type = target.get("target_type", "file")

        if not prefix or not prefix.startswith("_external_targets/") or ".." in prefix.split("/"):
            return f"Unsafe external target archive_prefix: {prefix}"
        if target_type not in ("file", "directory"):
            return f"Unsupported external target_type: {target_type}"
        if not isinstance(portable_dest, str) or not is_safe_external_backup_path(portable_dest):
            return f"Unsafe external backup target path: {portable_dest}"

        ext_target_map[prefix] = target

    for rel_name in ext_target_rel_names:
        matched_target = None
        matched_prefix = None
        for pfx, tgt in ext_target_map.items():
            if rel_name == pfx or rel_name.startswith(pfx + "/"):
                matched_target = tgt
                matched_prefix = pfx
                break

        if not matched_target or not matched_prefix:
            return f"Undeclared external target archive member: {rel_name}"

        dest_base = from_portable_path(matched_target["portable_path"])
        if not is_safe_external_backup_path(dest_base):
            return f"Unsafe external backup destination: {matched_target['portable_path']}"

        if matched_target.get("target_type", "file") == "directory":
            if rel_name == matched_prefix:
                return f"Invalid directory external target member: {rel_name}"
            sub_rel = rel_name[len(matched_prefix) + 1:]
            out_path = os.path.join(dest_base, sub_rel)
            if not is_safe_external_backup_path(out_path):
                return f"Unsafe external target member path: {rel_name}"
            dest_base_real = os.path.realpath(dest_base)
            out_real = os.path.realpath(out_path)
            if out_real != dest_base_real and not _is_strictly_within(dest_base_real, out_real):
                return f"External target member escapes destination: {rel_name}"

    return None


def to_portable_path(path: str) -> str:
    """Normalizes a filesystem path and converts user home references to ~ for portability."""
    if not path:
        return ""
    expanded = os.path.abspath(os.path.expanduser(path.strip()))
    home_dir = os.path.abspath(os.path.expanduser("~"))
    if expanded == home_dir:
        return "~"
    if expanded.startswith(home_dir + os.sep):
        return "~" + expanded[len(home_dir):]
    return expanded


def from_portable_path(portable_path: str) -> str:
    """Expands a portable path (e.g. starting with ~) to an absolute host filesystem path."""
    if not portable_path:
        return ""
    return os.path.abspath(os.path.expanduser(portable_path.strip()))


def load_backup_targets(agent_id: str) -> List[Dict[str, Any]]:
    """Loads and returns the list of flagged backup target objects for an agent."""
    with _backup_targets_lock:
        if not agent_id:
            return []
        targets_file = paths.get_backup_targets_file(agent_id)
        if not os.path.exists(targets_file):
            return []
        try:
            with open(targets_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            raw_targets = data.get("targets", []) if isinstance(data, dict) else data
            normalized = []
            if isinstance(raw_targets, list):
                for item in raw_targets:
                    if isinstance(item, str):
                        p = to_portable_path(item)
                        normalized.append({
                            "path": p,
                            "type": "directory" if os.path.isdir(from_portable_path(p)) else "file",
                            "added_at": datetime.now().isoformat()
                        })
                    elif isinstance(item, dict) and "path" in item:
                        p = to_portable_path(item["path"])
                        normalized.append({
                            "path": p,
                            "type": item.get("type", "directory" if os.path.isdir(from_portable_path(p)) else "file"),
                            "added_at": item.get("added_at", datetime.now().isoformat())
                        })
            return normalized
        except Exception as e:
            logging.error(f"BackupManager: Error reading backup targets for agent {agent_id}: {e}")
            return []


def save_backup_targets(agent_id: str, targets: List[Dict[str, Any]]) -> None:
    """Atomically saves the list of flagged backup targets for an agent."""
    with _backup_targets_lock:
        if not agent_id:
            return
        targets_file = paths.get_backup_targets_file(agent_id)
        payload = {
            "version": 1,
            "targets": targets,
            "last_updated": datetime.now().isoformat()
        }
        atomic_json_write(targets_file, payload)


def sync_and_clean_backup_targets(
    agent_id: str,
    candidate_path: Optional[str] = None,
    action: str = "add"
) -> Tuple[bool, str, List[Dict[str, str]], List[Dict[str, Any]]]:
    """
    Validates, synchronizes, and prunes the flagged backup targets list for an agent.
    Checks for existence (prunes missing) and subsumption within flagged directories (prunes redundant).

    Args:
        agent_id: Agent identifier.
        candidate_path: Optional path to add or remove.
        action: 'add', 'remove', or 'list'.

    Returns:
        Tuple of (success: bool, message: str, removals: List[Dict[str, str]], current_targets: List[Dict[str, Any]])
    """
    with _backup_targets_lock:
        if not agent_id:
            return False, "Error: Agent ID is required.", [], []

        existing = load_backup_targets(agent_id)
        removals: List[Dict[str, str]] = []
        agent_data_dir = os.path.abspath(paths.get_agent_data_dir(agent_id))
        act = (action or "add").strip().lower()

        candidate_abs = None
        candidate_raw = None
        candidate_portable = None
        if candidate_path:
            c_strip = candidate_path.strip()
            c_expanded = os.path.expanduser(c_strip)
            if not os.path.isabs(c_expanded):
                # Relative path resolved against ~/Documents (standard agent workdir)
                candidate_raw = os.path.join(os.path.expanduser("~/Documents"), c_strip)
                candidate_abs = os.path.abspath(candidate_raw)
            else:
                candidate_raw = c_expanded
                candidate_abs = os.path.abspath(c_expanded)
            candidate_portable = to_portable_path(candidate_abs)

        success = True
        msg = ""

        if act == "remove":
            if not candidate_portable:
                return False, "Error: Missing path parameter to remove.", [], existing
            found = False
            new_existing = []
            for t in existing:
                if t["path"] == candidate_portable or from_portable_path(t["path"]) == candidate_abs:
                    found = True
                else:
                    new_existing.append(t)
            existing = new_existing
            msg = f"Path '{candidate_portable}' was removed from backup targets." if found else f"Path '{candidate_path}' was not found in backup targets."
            success = found

        elif act == "list":
            msg = "Backup targets verified."
            success = True

        elif act == "add":
            if not candidate_path:
                return False, "Error: Missing required path parameter for action='add'.", [], existing

            is_inside_agent_dir = (candidate_abs == agent_data_dir or candidate_abs.startswith(agent_data_dir + os.sep))
            if not is_inside_agent_dir and not (
                is_safe_external_backup_path(candidate_raw) and is_safe_external_backup_path(candidate_abs)
            ):
                msg = f"Cannot flag '{candidate_path}': Path is protected or unsafe."
                success = False
            elif not os.path.exists(candidate_abs):
                msg = f"Cannot flag '{candidate_path}': Path does not exist on filesystem."
                success = False
            else:
                cand_type = "directory" if os.path.isdir(candidate_abs) else "file"
                existing.append({
                    "path": candidate_portable,
                    "type": cand_type,
                    "added_at": datetime.now().isoformat()
                })
                msg = f"Path '{candidate_portable}' ({cand_type}) flagged for backup."
                success = True

        else:
            return False, f"Unknown action: '{action}'. Expected 'add', 'remove', or 'list'.", [], existing

        # --- Verification and Pruning Pass ---
        # 1. Existence check ("missing")
        surviving_step1 = []
        for item in existing:
            abs_p = from_portable_path(item["path"])
            if not os.path.exists(abs_p):
                removals.append({
                    "path": item["path"],
                    "reason": "missing",
                    "detail": f"Path no longer exists on filesystem ('{abs_p}')"
                })
            else:
                item["type"] = "directory" if os.path.isdir(abs_p) else "file"
                surviving_step1.append(item)

        # 2. Self-containment check (inside agent's stateful data directory)
        surviving_step2 = []
        for item in surviving_step1:
            abs_p = from_portable_path(item["path"])
            if abs_p == agent_data_dir or abs_p.startswith(agent_data_dir + os.sep):
                removals.append({
                    "path": item["path"],
                    "reason": "redundant",
                    "detail": "Path is inside agent state directory, which is already backed up automatically"
                })
            else:
                surviving_step2.append(item)

        # 3. Deduplicate exact paths
        surviving_step3 = []
        seen_abs = set()
        for item in surviving_step2:
            abs_p = from_portable_path(item["path"])
            if abs_p in seen_abs:
                removals.append({
                    "path": item["path"],
                    "reason": "redundant",
                    "detail": "Duplicate path already flagged"
                })
            else:
                seen_abs.add(abs_p)
                surviving_step3.append(item)

        # 4. Subsumption within flagged directories ("redundant")
        # Identify directories and sort by path length ascending so parents precede children
        dir_entries = [t for t in surviving_step3 if t["type"] == "directory"]
        dir_entries.sort(key=lambda d: len(from_portable_path(d["path"])))

        redundant_dirs = set()
        for i in range(len(dir_entries)):
            parent_abs = from_portable_path(dir_entries[i]["path"])
            if dir_entries[i]["path"] in redundant_dirs:
                continue
            for j in range(i + 1, len(dir_entries)):
                child_abs = from_portable_path(dir_entries[j]["path"])
                if child_abs.startswith(parent_abs + os.sep):
                    redundant_dirs.add(dir_entries[j]["path"])
                    removals.append({
                        "path": dir_entries[j]["path"],
                        "reason": "redundant",
                        "detail": f"Subsumed by flagged parent directory '{dir_entries[i]['path']}'"
                    })

        active_dirs = [d for d in dir_entries if d["path"] not in redundant_dirs]

        final_targets = []
        for item in surviving_step3:
            if item["type"] == "directory":
                if item["path"] not in redundant_dirs:
                    final_targets.append(item)
            else:
                f_abs = from_portable_path(item["path"])
                subsumed_by = None
                for d in active_dirs:
                    d_abs = from_portable_path(d["path"])
                    if f_abs.startswith(d_abs + os.sep):
                        subsumed_by = d["path"]
                        break
                if subsumed_by:
                    removals.append({
                        "path": item["path"],
                        "reason": "redundant",
                        "detail": f"Subsumed by flagged directory '{subsumed_by}'"
                    })
                else:
                    final_targets.append(item)

        # If candidate path itself was pruned during verification, update message accordingly
        if act == "add" and candidate_portable:
            for r in removals:
                if r["path"] == candidate_portable:
                    if r["reason"] == "redundant":
                        msg = f"Path '{candidate_portable}' is redundant ({r['detail']}) and was not added."
                        success = True
                    elif r["reason"] == "missing":
                        msg = f"Path '{candidate_portable}' is missing and was not added."
                        success = False
                    break

        save_backup_targets(agent_id, final_targets)
        return success, msg, removals, final_targets


def get_default_backup_location() -> str:
    """Returns the expanded absolute path for the configured backup location."""
    config = ConfigManager()
    loc = config.get("backup-location", "~/Documents/OpenAmity/Backups")
    return os.path.expanduser(loc.strip())


def sanitize_agent_name(name: str) -> str:
    """Sanitizes an agent name for safe use in filenames."""
    if not name:
        return "Agent"
    # Replace illegal filesystem characters and path separators with underscores
    sanitized = re.sub(r'[\\/*?:"<>|\r\n\t]+', '_', name).strip()
    return sanitized if sanitized else "Agent"


def get_backup_filename(agent_name: str, datestamp: Optional[str] = None) -> str:
    """Generates a standard .oaa backup filename: <AgentName>-<datestamp>.oaa"""
    safe_name = sanitize_agent_name(agent_name)
    if not datestamp:
        datestamp = datetime.now().strftime("%Y-%m-%d")
    return f"{safe_name}-{datestamp}.oaa"


def _stream_file_to_zip(
    zip_file: zipfile.ZipFile,
    file_path: str,
    arcname: str,
    cancel_event: Optional[threading.Event] = None,
    chunk_size: int = 65536
) -> str:
    """
    Streams a file from disk into a ZipFile archive in chunks,
    computing its SHA-256 checksum incrementally without buffering the entire file into RAM.
    Selects ZIP_STORED for precompressed extensions, ZIP_DEFLATED otherwise.
    Preserves POSIX file permissions and mtime.
    Returns the SHA-256 hex digest.
    """
    ext = os.path.splitext(file_path)[1].lower()
    compress_type = zipfile.ZIP_STORED if ext in PRECOMPRESSED_EXTENSIONS else zipfile.ZIP_DEFLATED

    st = os.stat(file_path)
    mtime_tuple = datetime.fromtimestamp(st.st_mtime).timetuple()[:6]
    zinfo = zipfile.ZipInfo(arcname, date_time=mtime_tuple)
    zinfo.compress_type = compress_type
    zinfo.external_attr = (st.st_mode & 0xFFFF) << 16  # Preserve POSIX file permissions

    hasher = hashlib.sha256()
    with open(file_path, "rb") as src_f:
        with zip_file.open(zinfo, mode="w") as dst_z:
            while True:
                if cancel_event and cancel_event.is_set():
                    raise InterruptedError("Backup cancelled by request.")
                chunk = src_f.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
                dst_z.write(chunk)
    return hasher.hexdigest()


def reap_stale_backup_artifacts(directories: Optional[List[str]] = None, max_age_hours: float = 24.0) -> int:
    """
    Reaps stale temporary backup files (.tmp_* and .snap_*) older than max_age_hours.
    """
    if directories is None:
        directories = [get_default_backup_location()]
    now = time.time()
    max_age_sec = max_age_hours * 3600.0
    reaped_count = 0
    for d in directories:
        if not d or not os.path.exists(d):
            continue
        try:
            for entry in os.scandir(d):
                if entry.is_file() and (".tmp_" in entry.name or ".snap_" in entry.name):
                    try:
                        st = entry.stat()
                        if (now - st.st_mtime) > max_age_sec:
                            os.remove(entry.path)
                            reaped_count += 1
                            logging.info(f"BackupManager: Reaped stale backup artifact '{entry.path}'")
                    except Exception as e:
                        logging.debug(f"BackupManager: Failed to reap {entry.path}: {e}")
        except Exception as e:
            logging.debug(f"BackupManager: Error scanning directory {d} for stale artifacts: {e}")
    return reaped_count


class BackupTask:
    def __init__(
        self,
        task_id: str,
        target: str,
        agent_id: Optional[str],
        destination_dir: str,
        call_id: Optional[str] = None
    ):
        self.task_id = task_id
        self.target = target
        self.agent_id = agent_id
        self.destination_dir = destination_dir
        self.call_id = call_id
        self.status = "in_progress"  # "in_progress", "completed", "failed", "cancelled"
        self.start_time = time.time()
        self.end_time: Optional[float] = None
        self.current_file: str = "Initializing..."
        self.current_file_index: int = 0
        self.total_files: int = 0
        self.percent: float = 0.0
        self.created_paths: List[str] = []
        self.error: Optional[str] = None
        self.cancel_event = threading.Event()
        self.thread: Optional[threading.Thread] = None

    def cancel(self):
        self.cancel_event.set()
        self.status = "cancelled"
        self.end_time = time.time()

    def is_active(self) -> bool:
        return self.status == "in_progress" and self.thread is not None and self.thread.is_alive()

    def get_elapsed_seconds(self) -> float:
        end = self.end_time if self.end_time else time.time()
        return max(0.0, end - self.start_time)

    def to_status_summary(self) -> str:
        elapsed = self.get_elapsed_seconds()
        if self.status == "in_progress":
            file_info = f" ({self.current_file_index}/{self.total_files})" if self.total_files > 0 else ""
            return (
                f"Backup Task '{self.task_id}' is IN PROGRESS:\n"
                f"- Target: '{self.target}'\n"
                f"- Elapsed Time: {elapsed:.1f}s\n"
                f"- Progress: {self.percent:.1f}%{file_info}\n"
                f"- Current File: {self.current_file}\n"
                f"- Destination: {self.destination_dir}"
            )
        elif self.status == "completed":
            lines = [
                f"Backup Task '{self.task_id}' is COMPLETED:",
                f"- Target: '{self.target}'",
                f"- Elapsed Time: {elapsed:.1f}s",
                f"- Total Files Backed Up: {self.total_files}",
                "- Created Archive(s):"
            ]
            for p in self.created_paths:
                sz = format_bytes(os.path.getsize(p)) if os.path.exists(p) else "0 B"
                lines.append(f"  • {os.path.basename(p)} ({sz}) -> {p}")
            return "\n".join(lines)
        elif self.status == "cancelled":
            return (
                f"Backup Task '{self.task_id}' was TERMINATED / CANCELLED.\n"
                f"- Elapsed Time before cancel: {elapsed:.1f}s\n"
                f"- Temporary files have been cleaned up."
            )
        elif self.status == "failed":
            return (
                f"Backup Task '{self.task_id}' FAILED:\n"
                f"- Target: '{self.target}'\n"
                f"- Elapsed Time: {elapsed:.1f}s\n"
                f"- Error: {self.error}"
            )
        return f"Backup Task '{self.task_id}' status: {self.status}"


class BackupTaskManager:
    """Thread-safe manager for tracking background backup tasks."""
    _instance = None
    _lock = threading.RLock()

    def __init__(self):
        self._tasks: Dict[str, BackupTask] = {}
        self._task_counter = 0

    @classmethod
    def get_instance(cls) -> "BackupTaskManager":
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def create_task(
        self,
        target: str,
        agent_id: Optional[str],
        destination_dir: str,
        call_id: Optional[str] = None
    ) -> BackupTask:
        with self._lock:
            self._task_counter += 1
            task_id = f"backup_{self._task_counter}"
            task = BackupTask(
                task_id=task_id,
                target=target,
                agent_id=agent_id,
                destination_dir=destination_dir,
                call_id=call_id
            )
            self._tasks[task_id] = task
            return task

    def get_task(self, task_id: Optional[str] = None) -> Optional[BackupTask]:
        with self._lock:
            if task_id:
                return self._tasks.get(task_id)
            if not self._tasks:
                return None
            return list(self._tasks.values())[-1]

    def get_active_task(self) -> Optional[BackupTask]:
        with self._lock:
            for task in reversed(list(self._tasks.values())):
                if task.is_active():
                    return task
            return None

    def list_tasks(self) -> List[BackupTask]:
        with self._lock:
            return list(self._tasks.values())


def create_agent_backup(agent_id, destination_dir=None, agent_manager=None,
                        progress_callback=None, cancel_event=None):
    """Capture coherent participating state under barrier; archive outside it."""
    from core.state_barrier import state_barrier
    source = paths.get_agent_data_dir(agent_id)
    if not os.path.isdir(source):
        raise FileNotFoundError(f"Agent data directory not found: {source}")
    with tempfile.TemporaryDirectory(prefix="openamity_snapshot_stage_") as temporary:
        stage = os.path.join(temporary, "state")
        os.makedirs(stage)
        with state_barrier(source):
            for directory, dirs, files in os.walk(source):
                dirs[:] = [d for d in dirs if d not in EXCLUDED_DIR_NAMES]
                relative = os.path.relpath(directory, source)
                target = os.path.join(stage, relative)
                os.makedirs(target, exist_ok=True)
                for name in files:
                    if cancel_event and cancel_event.is_set():
                        raise InterruptedError("Backup cancelled during capture")
                    if name in EXCLUDED_FILE_NAMES or name.endswith(tuple(EXCLUDED_FILE_SUFFIXES)) or name.endswith(".lock"):
                        continue
                    original = os.path.join(directory, name)
                    if os.path.islink(original):
                        if not os.path.exists(original):
                            continue
                        raise RuntimeError(f"State symlink requires explicit policy: {original}")
                    if not os.path.isfile(original):
                        continue
                    copied = os.path.join(target, name)
                    if name.endswith((".db", ".sqlite3")):
                        try:
                            with sqlite3.connect(f"file:{os.path.abspath(original)}?mode=ro", uri=True, timeout=10) as src:
                                with sqlite3.connect(copied) as dst:
                                    src.backup(dst)
                                    if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                                        raise RuntimeError(f"Snapshot database integrity failed: {original}")
                        except sqlite3.Error as exc:
                            raise RuntimeError(f"Snapshot failure on database {name}: {exc}") from exc
                    else:
                        with open(original, "rb") as src, open(copied, "wb") as dst:
                            while True:
                                if cancel_event and cancel_event.is_set():
                                    raise InterruptedError("Backup cancelled during capture")
                                chunk = src.read(1024 * 1024)
                                if not chunk: break
                                dst.write(chunk)
                        shutil.copystat(original, copied)
            capture = {"barrier": "cooperative-state-v1", "captured_at": datetime.now().isoformat(),
                       "external_writers": "must be quiesced; not covered"}
            atomic_json_write(os.path.join(stage, "_state_capture.json"), capture)
        return _create_agent_backup_from_source(agent_id, destination_dir, agent_manager,
                                               progress_callback, cancel_event, source_dir=stage)


def _create_agent_backup_from_source(
    agent_id: str,
    destination_dir: Optional[str] = None,
    agent_manager: Optional[Any] = None,
    progress_callback: Optional[Any] = None,
    cancel_event: Optional[threading.Event] = None,
    source_dir: Optional[str] = None
) -> str:
    """
    Creates a single compressed .oaa snapshot of an entire agent directory.

    Args:
        agent_id: The ID of the agent to backup.
        destination_dir: Optional custom destination directory. Defaults to configured location.
        agent_manager: Optional AgentManager instance.
        progress_callback: Optional callback receiving (filename: str, current_file_index: int, total_files: int)
        cancel_event: Optional threading.Event to cooperatively abort backup execution.

    Returns:
        The absolute path to the created .oaa backup file.
    """
    if cancel_event and cancel_event.is_set():
        raise InterruptedError("Backup cancelled by request.")

    agent_dir = source_dir or paths.get_agent_data_dir(agent_id)
    if not os.path.exists(agent_dir):
        raise FileNotFoundError(f"Agent data directory not found for agent '{agent_id}' at {agent_dir}")

    # Determine agent name
    agent_name = "Agent"
    if agent_manager and hasattr(agent_manager, 'get_agent_name'):
        agent_name = agent_manager.get_agent_name(agent_id)
    else:
        try:
            settings = SettingsManager(agent_id=agent_id)
            agent_name = settings.get("core.agent.name", agent_id)
        except Exception:
            agent_name = agent_id

    # Resolve destination directory
    dest_dir = destination_dir or get_default_backup_location()
    dest_dir = os.path.expanduser(dest_dir.strip())
    os.makedirs(dest_dir, exist_ok=True)

    # Clean up any stale staging artifacts from previous interrupted runs
    reap_stale_backup_artifacts([dest_dir, agent_dir])

    filename = get_backup_filename(agent_name)
    backup_path = os.path.join(dest_dir, filename)

    logging.info(f"BackupManager: Creating backup for agent '{agent_name}' ({agent_id}) at {backup_path}...")

    # Synchronize and clean backup targets before archiving
    sync_and_clean_backup_targets(agent_id, action="list")
    backup_targets = load_backup_targets(agent_id)

    eligible_internal_files = []
    for root, dirs, files in os.walk(agent_dir):
        if cancel_event and cancel_event.is_set():
            raise InterruptedError("Backup cancelled by request.")

        # Prune excluded directories in-place so os.walk does not traverse them
        dirs[:] = [d for d in dirs if d not in EXCLUDED_DIR_NAMES]

        for file in files:
            if file in EXCLUDED_FILE_NAMES:
                continue
            if any(file.endswith(sfx) for sfx in EXCLUDED_FILE_SUFFIXES):
                continue

            full_file_path = os.path.join(root, file)

            # Check for broken symlink
            if os.path.islink(full_file_path) and not os.path.exists(full_file_path):
                continue

            eligible_internal_files.append(full_file_path)

    # Discover external flagged targets
    eligible_external_files: List[Tuple[str, str]] = []  # (full_path, arcname)
    external_manifest: Dict[str, Any] = {"version": 1, "targets": []}

    for idx, target in enumerate(backup_targets):
        if cancel_event and cancel_event.is_set():
            raise InterruptedError("Backup cancelled by request.")

        t_path = from_portable_path(target["path"])
        if not is_safe_external_backup_path(t_path):
            logging.warning(f"BackupManager: Skipping unsafe external backup target '{target['path']}'")
            continue
        t_type = target.get("type", "file")
        archive_prefix = f"_external_targets/target_{idx}"
        manifest_entry = {
            "target_id": idx,
            "archive_prefix": archive_prefix,
            "target_type": t_type,
            "portable_path": target["path"]
        }

        if t_type == "file":
            if os.path.isfile(t_path) and not os.path.islink(t_path):
                basename = os.path.basename(t_path)
                manifest_entry["basename"] = basename
                arcname = f"{archive_prefix}/{basename}"
                eligible_external_files.append((t_path, arcname))
                external_manifest["targets"].append(manifest_entry)
            else:
                logging.warning(f"BackupManager: Flagged file '{t_path}' does not exist during backup, skipping.")
        elif t_type == "directory":
            if os.path.isdir(t_path) and not os.path.islink(t_path):
                manifest_entry["dir_name"] = os.path.basename(t_path.rstrip("/\\"))
                for root, dirs, files in os.walk(t_path):
                    if cancel_event and cancel_event.is_set():
                        raise InterruptedError("Backup cancelled by request.")
                    dirs[:] = [
                        d for d in dirs
                        if d not in EXCLUDED_EXTERNAL_DIR_NAMES
                        and not d.startswith(".")
                        and not os.path.islink(os.path.join(root, d))
                    ]
                    for f in files:
                        if f in EXCLUDED_FILE_NAMES or f.startswith("."):
                            continue
                        fpath = os.path.join(root, f)
                        if os.path.islink(fpath):
                            continue
                        rel = os.path.relpath(fpath, t_path).replace("\\", "/")
                        arcname = f"{archive_prefix}/{rel}"
                        eligible_external_files.append((fpath, arcname))
                external_manifest["targets"].append(manifest_entry)
            else:
                logging.warning(f"BackupManager: Flagged directory '{t_path}' does not exist during backup, skipping.")

    total_files = len(eligible_internal_files) + len(eligible_external_files)
    if external_manifest["targets"]:
        total_files += 1

    # BP2: Cross-store point-in-time coherence & store versions
    store_versions = {}
    for db_rel, db_key in [
        ("pulses.db", "pulses_db"),
        ("trajectory.db", "trajectory_db"),
        ("mempalace/chroma.sqlite3", "chroma_db"),
        ("mempalace/morpho_graph.db", "morpho_graph_db"),
    ]:
        db_f = os.path.join(agent_dir, db_rel)
        if os.path.exists(db_f):
            try:
                with sqlite3.connect(f"file:{os.path.abspath(db_f)}?mode=ro", uri=True, timeout=2.0) as conn:
                    cur = conn.cursor()
                    u_ver = cur.execute("PRAGMA user_version").fetchone()[0]
                    p_cnt = cur.execute("PRAGMA page_count").fetchone()[0]
                    store_versions[db_key] = {"user_version": u_ver, "page_count": p_cnt}
            except Exception as e:
                store_versions[db_key] = {"error": str(e)}

    # MemPalace corpus revision
    morpho_f = os.path.join(agent_dir, "mempalace", "morpho_graph.db")
    if os.path.exists(morpho_f):
        try:
            with sqlite3.connect(f"file:{os.path.abspath(morpho_f)}?mode=ro", uri=True, timeout=2.0) as conn:
                cur = conn.cursor()
                row = cur.execute("SELECT value FROM morpho_meta WHERE key = 'corpus_revision'").fetchone()
                if row:
                    store_versions["corpus_revision"] = int(row[0])
        except Exception:
            pass

    # Mirrors empathy schema state
    mirrors_f = os.path.join(agent_dir, "mempalace", "mirrors.json")
    if os.path.exists(mirrors_f):
        try:
            with open(mirrors_f, "rb") as mf:
                raw_m = mf.read()
                store_versions["mirrors_hash"] = hashlib.sha256(raw_m).hexdigest()
                m_obj = json.loads(raw_m.decode("utf-8"))
                if isinstance(m_obj, dict):
                    store_versions["mirrors_count"] = len(m_obj)
                    has_v2 = any(
                        isinstance(v, dict) and ("sphere_level" in v or "perspective_cone" in v)
                        for v in m_obj.values()
                    )
                    store_versions["mirrors_schema_version"] = 2 if has_v2 else 1
        except Exception:
            pass

    # Settings hash
    settings_f = os.path.join(agent_dir, "settings.json")
    if os.path.exists(settings_f):
        try:
            with open(settings_f, "rb") as sf:
                store_versions["settings_hash"] = hashlib.sha256(sf.read()).hexdigest()
        except Exception:
            pass

    # Write compressed ZIP archive with .oaa extension
    temp_backup_path = backup_path + f".tmp_{uuid.uuid4().hex[:8]}"
    skipped_files = []
    try:
        with zipfile.ZipFile(temp_backup_path, 'w') as zip_file:
            cur_file_idx = 1
            file_hashes = {}

            # Write external manifest if targets exist
            if external_manifest["targets"]:
                ext_manifest_bytes = json.dumps(external_manifest, indent=2).encode("utf-8")
                zip_file.writestr("_external_manifest.json", ext_manifest_bytes)
                file_hashes["_external_manifest.json"] = hashlib.sha256(ext_manifest_bytes).hexdigest()
                if progress_callback:
                    progress_callback("_external_manifest.json", cur_file_idx, total_files)
                cur_file_idx += 1

            # Write internal agent data files
            for full_file_path in eligible_internal_files:
                if cancel_event and cancel_event.is_set():
                    raise InterruptedError("Backup cancelled by request.")

                try:
                    st = os.stat(full_file_path)
                    # Skip special files like sockets or FIFOs
                    if stat.S_ISSOCK(st.st_mode) or stat.S_ISFIFO(st.st_mode):
                        logging.debug(f"BackupManager: Skipping non-regular file: {full_file_path}")
                        continue

                    arcname = os.path.relpath(full_file_path, agent_dir)

                    # M3: Consistent SQLite database snapshotting (fail closed)
                    if full_file_path.endswith((".db", ".sqlite3")):
                        stage_snap = f"{full_file_path}.snap_{uuid.uuid4().hex[:8]}"
                        try:
                            if cancel_event and cancel_event.is_set():
                                raise InterruptedError("Backup cancelled by request.")
                            src_conn = sqlite3.connect(f"file:{os.path.abspath(full_file_path)}?mode=ro", uri=True, timeout=5.0)
                            dst_conn = sqlite3.connect(stage_snap)
                            with dst_conn:
                                src_conn.backup(dst_conn)
                            src_conn.close()
                            dst_conn.close()

                            sha = _stream_file_to_zip(zip_file, stage_snap, arcname, cancel_event=cancel_event)
                            file_hashes[arcname] = sha
                        except Exception as snap_err:
                            logging.error(f"BackupManager: SQLite snapshot failed for {full_file_path}: {snap_err}")
                            raise RuntimeError(f"Snapshot failure on database {os.path.basename(full_file_path)}: {snap_err}") from snap_err
                        finally:
                            if os.path.exists(stage_snap):
                                try:
                                    os.remove(stage_snap)
                                except Exception:
                                    pass
                    else:
                        sha = _stream_file_to_zip(zip_file, full_file_path, arcname, cancel_event=cancel_event)
                        file_hashes[arcname] = sha

                    if progress_callback:
                        progress_callback(os.path.basename(full_file_path), cur_file_idx, total_files)
                    cur_file_idx += 1
                except InterruptedError:
                    raise
                except (FileNotFoundError, PermissionError, OSError) as write_err:
                    logging.warning(
                        f"BackupManager: Skipping transient or unreadable file '{full_file_path}': {write_err}"
                    )
                    skipped_files.append({
                        "path": full_file_path,
                        "arcname": os.path.relpath(full_file_path, agent_dir),
                        "reason": str(write_err)
                    })

            # Determine actual present required inventory
            if not os.path.isfile(os.path.join(agent_dir, "settings.json")):
                raise RuntimeError("Required settings.json missing before snapshot")
            present_required = [item for item in REQUIRED_INVENTORY if os.path.exists(os.path.join(agent_dir, item))]
            for item in CORE_MEMORY_INVENTORY:
                if os.path.exists(os.path.join(agent_dir, item)):
                    present_required.append(item)

            # Write snapshot manifest with cryptographic file hashes and BP1-BP3 metadata
            snapshot_manifest = {
                "manifest_version": 3,
                "created_at": datetime.now().isoformat(),
                "agent_id": agent_id,
                "agent_name": agent_name,
                "total_eligible_files": total_files,
                "file_hashes": file_hashes,
                "store_versions": store_versions,
                "excluded": sorted(list(EXCLUDED_DIR_NAMES)),
                "restore_notes": {
                    "whatsapp": "WhatsApp session data is excluded by default. Re-pair via QR code upon agent restore."
                },
                "required_inventory": present_required,
                "skipped": skipped_files
            }

            # Write external flagged files
            for full_file_path, arcname in eligible_external_files:
                if cancel_event and cancel_event.is_set():
                    raise InterruptedError("Backup cancelled by request.")

                try:
                    st = os.stat(full_file_path)
                    if stat.S_ISSOCK(st.st_mode) or stat.S_ISFIFO(st.st_mode):
                        continue

                    sha = _stream_file_to_zip(zip_file, full_file_path, arcname, cancel_event=cancel_event)
                    file_hashes[arcname] = sha

                    if progress_callback:
                        progress_callback(os.path.basename(full_file_path), cur_file_idx, total_files)
                    cur_file_idx += 1
                except InterruptedError:
                    raise
                except (FileNotFoundError, PermissionError, OSError) as write_err:
                    logging.warning(
                        f"BackupManager: Skipping transient or unreadable external file '{full_file_path}': {write_err}"
                    )
                    skipped_files.append({
                        "path": full_file_path,
                        "arcname": arcname,
                        "reason": str(write_err)
                    })
            snapshot_manifest["file_hashes"] = file_hashes
            snapshot_manifest["skipped"] = skipped_files
            zip_file.writestr("_snapshot_manifest.json", json.dumps(snapshot_manifest, indent=2))

        # Atomically replace or move into destination
        os.replace(temp_backup_path, backup_path)
    except Exception as e:
        if os.path.exists(temp_backup_path):
            try:
                os.remove(temp_backup_path)
            except Exception:
                pass
        raise e

    logging.info(f"BackupManager: Successfully created backup {backup_path} ({os.path.getsize(backup_path)} bytes)")
    return os.path.abspath(backup_path)


def create_all_backups(
    destination_dir: Optional[str] = None,
    agent_manager: Optional[Any] = None,
    progress_callback: Optional[Any] = None,
    cancel_event: Optional[threading.Event] = None
) -> List[str]:
    """
    Creates .oaa backups for all active agents in the Open Amity framework.

    Returns:
        List of absolute paths to created .oaa backup files.
    """
    if agent_manager is None:
        from core.agent_manager import AgentManager
        agent_manager = AgentManager()

    agent_ids = agent_manager.get_all_agents()
    created_backups = []

    for aid in agent_ids:
        if cancel_event and cancel_event.is_set():
            logging.info("BackupManager: create_all_backups cancelled.")
            break
        try:
            path = create_agent_backup(
                aid,
                destination_dir=destination_dir,
                agent_manager=agent_manager,
                progress_callback=progress_callback,
                cancel_event=cancel_event
            )
            created_backups.append(path)
        except InterruptedError:
            logging.info("BackupManager: create_all_backups interrupted.")
            break
        except Exception as e:
            logging.error(f"BackupManager: Failed to backup agent {aid}: {e}", exc_info=True)

    return created_backups


def inspect_backup(backup_path: str) -> Dict[str, Any]:
    """
    Inspects an .oaa archive and returns metadata and validation info without fully extracting it.

    Returns:
        Dictionary containing:
        - valid: bool
        - uid: str
        - name: str
        - archetype: str
        - creation_date: str
        - file_count: int
        - archive_size: int
        - settings: dict (if found)
        - error: str (if invalid)
    """
    if not os.path.exists(backup_path):
        return {"valid": False, "error": f"File does not exist: {backup_path}"}

    if not zipfile.is_zipfile(backup_path):
        return {"valid": False, "error": "File is not a valid zip archive (.oaa)"}

    try:
        with zipfile.ZipFile(backup_path, 'r') as zip_file:
            namelist = zip_file.namelist()
            if not namelist:
                return {"valid": False, "error": "Archive is empty"}

            # Locate settings.json
            settings_entry = None
            for name in namelist:
                norm = name.replace("\\", "/").strip("/")
                if norm == "settings.json" or norm.endswith("/settings.json"):
                    settings_entry = name
                    break

            if not settings_entry:
                return {"valid": False, "error": "Archive does not contain settings.json"}

            with zip_file.open(settings_entry) as f:
                settings_data = json.load(f)

            agent_info = settings_data.get("core", {}).get("agent", {})
            uid = agent_info.get("uid", "")
            name = agent_info.get("name", "Unknown Agent")
            archetype = agent_info.get("archetype", "")
            creation_date = agent_info.get("creation-date", "")

            if not uid:
                return {"valid": False, "error": "settings.json is missing core.agent.uid"}

            # Check for _external_manifest.json
            external_manifest = None
            for entry_name in namelist:
                norm = entry_name.replace("\\", "/").strip("/")
                if norm == "_external_manifest.json" or norm.endswith("/_external_manifest.json"):
                    try:
                        with zip_file.open(entry_name) as mf:
                            external_manifest = json.load(mf)
                    except Exception:
                        pass
                    break

            ext_targets = external_manifest.get("targets", []) if external_manifest else []

            return {
                "valid": True,
                "uid": uid,
                "name": name,
                "archetype": archetype,
                "creation_date": creation_date,
                "file_count": len(namelist),
                "archive_size": os.path.getsize(backup_path),
                "settings": settings_data,
                "external_targets": ext_targets,
                "external_targets_count": len(ext_targets)
            }
    except Exception as e:
        return {"valid": False, "error": f"Failed to read backup archive: {str(e)}"}


def restore_agent_backup(
    backup_path: str,
    agent_manager: Optional[Any] = None
) -> Tuple[bool, str, Dict[str, Any]]:
    """
    Restores an agent from an .oaa backup archive.

    If the agent's UID matches an existing agent, performs a rollback restore
    (fully deleting all existing stateful files before extracting).
    Otherwise, restores the agent as a new instance.

    Returns:
        Tuple of (success: bool, message: str, details: dict)
    """
    if agent_manager is None:
        from core.agent_manager import AgentManager
        agent_manager = AgentManager()

    info = inspect_backup(backup_path)
    if not info.get("valid"):
        return False, info.get("error", "Invalid backup archive"), {}

    # Validate snapshot before attempting any destructive teardown
    val_res = verify_snapshot_restore(backup_path)
    if not val_res.get("valid"):
        return False, f"Backup validation failed: {val_res.get('error', 'Integrity check failed')}", {"validation": val_res}

    uid = info["uid"]
    agent_name = info.get("name", "Agent")

    # Check if an agent with this UID already exists in the framework
    existing_agent_id = agent_manager.get_agent_id_by_uid(uid)
    is_rollback = (existing_agent_id is not None)

    target_agent_id = existing_agent_id if is_rollback else str(uuid.uuid4())
    target_dir = paths.get_agent_data_dir(target_agent_id)
    staging_dir = os.path.abspath(target_dir + f".restore_staging_{uuid.uuid4().hex[:8]}")

    logging.info(
        f"BackupManager: Restoring agent '{agent_name}' ({uid}) -> target_id='{target_agent_id}', "
        f"is_rollback={is_rollback}, staging_dir='{staging_dir}', target_dir='{target_dir}'"
    )

    try:
        os.makedirs(staging_dir, exist_ok=True)

        # Extract archive contents into staging directory first (canary restore)
        with zipfile.ZipFile(backup_path, 'r') as zip_file:
            # Check if there is a common root directory prefix in the zip
            namelist = [n.replace("\\", "/") for n in zip_file.namelist()]

            # Find the path prefix of settings.json
            settings_prefix = ""
            for n in namelist:
                if n == "settings.json":
                    settings_prefix = ""
                    break
                elif n.endswith("/settings.json"):
                    settings_prefix = n[:-len("settings.json")]
                    break

            # Find _external_manifest.json if present
            external_manifest = None
            for n in namelist:
                norm = n.strip("/")
                if norm == "_external_manifest.json" or norm.endswith("/_external_manifest.json"):
                    try:
                        with zip_file.open(n) as mf:
                            external_manifest = json.load(mf)
                    except Exception as me:
                        logging.warning(f"BackupManager: Could not read _external_manifest.json: {me}")
                    break

            ext_target_map = {}
            if external_manifest and "targets" in external_manifest:
                for t in external_manifest["targets"]:
                    prefix = t.get("archive_prefix", "").strip("/")
                    if prefix:
                        ext_target_map[prefix] = t

            for member in zip_file.infolist():
                norm_name = member.filename.replace("\\", "/")

                # Strip prefix if needed
                if settings_prefix and norm_name.startswith(settings_prefix):
                    rel_name = norm_name[len(settings_prefix):]
                else:
                    rel_name = norm_name

                if not rel_name or rel_name.endswith("/"):
                    continue

                if rel_name == "_external_manifest.json":
                    continue

                # Check if this member is an external target
                if rel_name.startswith("_external_targets/"):
                    matched_target = None
                    matched_prefix = None
                    for pfx, tgt in ext_target_map.items():
                        if rel_name == pfx or rel_name.startswith(pfx + "/"):
                            matched_target = tgt
                            matched_prefix = pfx
                            break

                    if not matched_target or not matched_prefix:
                        raise ValueError(f"Unknown external target archive path: {member.filename}")

                    portable_dest = matched_target.get("portable_path", "")
                    if not is_safe_external_backup_path(portable_dest):
                        raise ValueError(f"Disallowed or unsafe external target path: {portable_dest}")

                    dest_base = os.path.realpath(from_portable_path(portable_dest))
                    if not is_safe_external_backup_path(dest_base):
                        raise ValueError(f"Disallowed or unsafe resolved external destination: {dest_base}")

                    target_type = matched_target.get("target_type", "file")

                    if target_type == "directory":
                        if rel_name == matched_prefix:
                            raise ValueError(f"Invalid directory external target member: {member.filename}")
                        sub_rel = rel_name[len(matched_prefix) + 1:]
                        raw_out_path = os.path.join(dest_base, sub_rel)
                        if not is_safe_external_backup_path(raw_out_path):
                            raise ValueError(f"Disallowed or unsafe external target path: {raw_out_path}")
                        out_path = os.path.realpath(raw_out_path)
                        # Prevent Zip Slip / symlink escaping dest_base
                        if out_path != dest_base and not _is_strictly_within(dest_base, out_path):
                            raise ValueError(f"Unsafe path {member.filename} escaping {dest_base}")
                    else:  # file
                        out_path = dest_base

                    # Re-validate after symlink resolution before creating directories or writing
                    if not is_safe_external_backup_path(out_path):
                        raise ValueError(f"Refusing restoration to disallowed or unsafe path: {out_path}")

                    home_real = os.path.realpath(os.path.expanduser("~"))
                    _safe_makedirs_under(home_real, os.path.dirname(out_path))

                    if not is_safe_external_backup_path(out_path):
                        raise ValueError(f"Refusing restoration to disallowed or unsafe path: {out_path}")

                    with zip_file.open(member) as src, _open_file_no_symlink(out_path) as dst:
                        shutil.copyfileobj(src, dst)
                        _apply_safe_zip_permissions(dst, out_path, member.external_attr)
                    continue

                # Ensure safe target path for internal state files inside staging_dir
                abs_staging = os.path.realpath(staging_dir)
                out_path = os.path.abspath(os.path.join(abs_staging, rel_name))
                if not _is_strictly_within(abs_staging, out_path):
                    raise ValueError(f"Unsafe archive path escaping staging directory: {member.filename}")

                _safe_makedirs_under(abs_staging, os.path.dirname(out_path))
                with zip_file.open(member) as src, _open_file_no_symlink(out_path) as dst:
                    shutil.copyfileobj(src, dst)
                    _apply_safe_zip_permissions(dst, out_path, member.external_attr)

        # Ensure .env exists in staging
        env_path = os.path.join(staging_dir, ".env")
        if not os.path.exists(env_path):
            with open(env_path, "w") as f:
                f.write("")

        # Ensure settings.json was successfully extracted into staging before proceeding
        if not os.path.exists(os.path.join(staging_dir, "settings.json")):
            raise RuntimeError("Restoration staging validation failed: settings.json missing from extracted files")

        # BP4: Teardown & Cutover — only executed after successful extraction and verification into staging
        if is_rollback:
            if hasattr(agent_manager, 'orchestrators') and target_agent_id in agent_manager.orchestrators:
                orch = agent_manager.orchestrators.pop(target_agent_id)
                try:
                    if hasattr(orch, 'shutdown'):
                        orch.shutdown(force_sleep=False)
                except Exception as shutdown_err:
                    logging.warning(f"BackupManager: Warning during agent shutdown: {shutdown_err}")

            if os.path.exists(target_dir):
                logging.info(f"BackupManager: Fully deleting existing agent state at {target_dir} before cutover...")
                shutil.rmtree(target_dir, ignore_errors=True)

        from core.settings_manager import SettingsManager
        SettingsManager.remove_instance(target_agent_id)

        os.replace(staging_dir, target_dir)

        ext_count = len(external_manifest.get("targets", [])) if external_manifest else 0
        details = {
            "agent_id": target_agent_id,
            "is_rollback": is_rollback,
            "uid": uid,
            "name": agent_name,
            "target_dir": target_dir,
            "external_targets_restored": ext_count
        }

        action_word = "rolled back and restored" if is_rollback else "restored as a new agent instance"
        msg = f"Agent '{agent_name}' ({uid}) was successfully {action_word}."
        if ext_count > 0:
            msg += f" (Restored {ext_count} external backup target(s))."
        logging.info(f"BackupManager: {msg}")
        return True, msg, details

    except Exception as e:
        logging.error(f"BackupManager: Restore failed: {e}", exc_info=True)
        return False, f"Restore failed: {str(e)}", {}
    finally:
        if os.path.exists(staging_dir):
            try:
                shutil.rmtree(staging_dir, ignore_errors=True)
            except Exception:
                pass


def verify_snapshot_restore(backup_path: str, target_dir: Optional[str] = None) -> dict:
    """
    M3 & BP3: Test restores a .oaa backup snapshot into target_dir (or isolated temp dir)
    to verify archive integrity, required inventory completeness, SQLite database consistency,
    and JSON state validity.
    """
    if not os.path.exists(backup_path):
        return {"valid": False, "error": f"Backup file not found: {backup_path}"}

    use_temp = target_dir is None
    extract_dir = target_dir or tempfile.mkdtemp(prefix="openamity_verify_restore_")
    try:
        with zipfile.ZipFile(backup_path, 'r') as zf:
            bad_crc = zf.testzip()
            if bad_crc:
                return {"valid": False, "error": f"Corrupt archive CRC in {bad_crc}"}
            archive_names = []
            for item in zf.infolist():
                name = item.filename.replace("\\", "/")
                if name.startswith("/") or ".." in name.split("/") or ":" in name.split("/")[0]:
                    return {"valid": False, "error": f"Unsafe archive path: {name}"}
                if stat.S_ISLNK(item.external_attr >> 16):
                    return {"valid": False, "error": f"Archive symlink not allowed: {name}"}
                if not item.is_dir(): archive_names.append(name)
            if len(archive_names) != len(set(archive_names)):
                return {"valid": False, "error": "Duplicate archive members"}

            # Validate external target manifest and portable_path safety BEFORE extraction starts
            settings_prefix = ""
            for name in archive_names:
                if name == "settings.json":
                    settings_prefix = ""
                    break
                if name.endswith("/settings.json"):
                    settings_prefix = name[:-len("settings.json")]
                    break
            ext_err = _validate_external_manifest_and_members(zf, archive_names, settings_prefix)
            if ext_err:
                return {"valid": False, "error": ext_err}

            zf.extractall(extract_dir)

        # Check for top-level folder wrapper if present
        actual_root = extract_dir
        for root, dirs, files in os.walk(extract_dir):
            if "settings.json" in files:
                actual_root = root
                break

        # Verify SQLite databases
        dbs_checked = 0
        for root, _, files in os.walk(actual_root):
            for file in files:
                if file.endswith((".db", ".sqlite3")):
                    db_path = os.path.join(root, file)
                    try:
                        conn = sqlite3.connect(f"file:{os.path.abspath(db_path)}?mode=ro", uri=True)
                        res = conn.execute("PRAGMA integrity_check").fetchone()
                        conn.close()
                        if not res or res[0] != "ok":
                            return {"valid": False, "error": f"SQLite integrity check failed on {file}: {res}"}
                        dbs_checked += 1
                    except Exception as exc:
                        return {"valid": False, "error": f"Failed reading database {file}: {exc}"}

        # Verify critical JSON files
        json_checked = 0
        for root, _, files in os.walk(actual_root):
            for file in files:
                if file.endswith(".json") and not file.startswith("."):
                    j_path = os.path.join(root, file)
                    try:
                        with open(j_path, "r", encoding="utf-8") as f:
                            json.load(f)
                        json_checked += 1
                    except Exception as j_exc:
                        return {"valid": False, "error": f"Failed parsing JSON file {file}: {j_exc}"}

        # Verify cryptographic manifest hashes and required inventory if present
        manifest_path = os.path.join(actual_root, "_snapshot_manifest.json")
        hashes_verified = 0
        if os.path.exists(manifest_path):
            try:
                with open(manifest_path, "r", encoding="utf-8") as mf:
                    m_data = json.load(mf)
                file_hashes = m_data.get("file_hashes", {})
                for rel_path, expected_hash in file_hashes.items():
                    extracted_file = os.path.join(actual_root, rel_path)
                    if not os.path.exists(extracted_file):
                        return {"valid": False, "error": f"Manifest file missing from extraction: {rel_path}"}
                    hasher = hashlib.sha256()
                    with open(extracted_file, "rb") as ef:
                        while True:
                            chunk = ef.read(65536)
                            if not chunk:
                                break
                            hasher.update(chunk)
                    actual_hash = hasher.hexdigest()
                    if actual_hash != expected_hash:
                        return {"valid": False, "error": f"Cryptographic checksum mismatch for {rel_path}"}
                    hashes_verified += 1

                # BP3: Check required inventory defined in manifest
                required_inventory = set(m_data.get("required_inventory", [])) | {"settings.json"}
                if m_data.get("manifest_version", 0) >= 3:
                    with open(os.path.join(actual_root, "settings.json"), encoding="utf-8") as sf:
                        uid = json.load(sf).get("core", {}).get("agent", {}).get("uid")
                    if not is_valid_agent_uid(uid):
                        return {"valid": False, "error": "Invalid agent UID in settings.json"}
                    wrapper = os.path.relpath(actual_root, extract_dir)
                    prefix = "" if wrapper == "." else wrapper.replace(os.sep, "/") + "/"
                    actual_files = {
                        name[len(prefix):] for name in archive_names
                        if name.startswith(prefix) and name[len(prefix):] != "_snapshot_manifest.json"
                    }
                    if actual_files != set(file_hashes.keys()):
                        return {"valid": False, "error": "Archive contents differ from manifest inventory"}
                missing_required = []
                for req_item in required_inventory:
                    req_path = os.path.join(actual_root, req_item)
                    if not os.path.exists(req_path) or os.path.getsize(req_path) == 0:
                        missing_required.append(req_item)
                if missing_required:
                    return {"valid": False, "error": f"Required inventory missing from backup: {', '.join(missing_required)}"}
            except Exception as m_err:
                return {"valid": False, "error": f"Corrupt snapshot manifest: {m_err}"}
        else:
            # Baseline required inventory for archives without manifest: settings.json with valid UID
            settings_path = os.path.join(actual_root, "settings.json")
            if not os.path.exists(settings_path):
                return {"valid": False, "error": "Required inventory missing: settings.json not found in archive"}
            try:
                with open(settings_path, "r", encoding="utf-8") as sf:
                    s_data = json.load(sf)
                uid = s_data.get("core", {}).get("agent", {}).get("uid")
                if not is_valid_agent_uid(uid):
                    return {"valid": False, "error": f"Invalid agent UID in settings.json: {uid}"}
            except Exception as se:
                return {"valid": False, "error": f"Invalid settings.json in archive: {se}"}

        # Verify empathy & mind structures (mempalace/mirrors.json, trajectory.db) when present
        empathy_verified = True
        mirrors_check_path = os.path.join(actual_root, "mempalace", "mirrors.json")
        if os.path.exists(mirrors_check_path):
            try:
                with open(mirrors_check_path, "r", encoding="utf-8") as mf:
                    mirrors_data = json.load(mf)
                if not isinstance(mirrors_data, dict):
                    return {"valid": False, "error": "Invalid mempalace/mirrors.json root type: expected dict"}
                for p_key, p_val in mirrors_data.items():
                    if not isinstance(p_val, dict):
                        return {"valid": False, "error": f"Invalid mirror entry for '{p_key}' in mempalace/mirrors.json"}
            except Exception as me:
                return {"valid": False, "error": f"Failed validating mempalace/mirrors.json: {me}"}

        traj_db_check_path = os.path.join(actual_root, "trajectory.db")
        if os.path.exists(traj_db_check_path):
            try:
                with sqlite3.connect(f"file:{os.path.abspath(traj_db_check_path)}?mode=ro", uri=True) as conn:
                    cols = {row[1] for row in conn.execute("PRAGMA table_info(aspirations)").fetchall()}
                    if cols and not {"id", "description", "why", "sphere_level"}.issubset(cols):
                        return {
                            "valid": False,
                            "error": f"trajectory.db aspirations table missing required columns: {cols}",
                        }
            except Exception as te:
                return {"valid": False, "error": f"Failed validating trajectory.db schema: {te}"}

        return {
            "valid": True,
            "databases_checked": dbs_checked,
            "json_files_checked": json_checked,
            "hashes_verified": hashes_verified,
            "empathy_structures_verified": empathy_verified,
            "extract_path": extract_dir
        }
    finally:
        if use_temp and os.path.exists(extract_dir):
            shutil.rmtree(extract_dir, ignore_errors=True)
