"""
Global Automatic Fail-Closed Freeze Controller, Persistent State Store,
Activity Suspension Primitives, and Authenticated Webhook Resume Handler (Python).
"""

import os
import re
import hmac
import json
import stat
import copy
import time
import uuid
import base64
import hashlib
import datetime
import threading
from concurrent.futures import Future
from typing import Optional, Dict, Any, List, Callable, Tuple, TypeVar

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover
    _fcntl = None

T = TypeVar("T")

from .errors import (
    AamarvaError,
    AamarvaFrozenError,
    AamarvaFreezeWebhookError,
    detect_freeze_signal,
)

FREEZE_WEBHOOK_REMOVED_EVENT = "FREEZE_REMOVED"
FREEZE_WEBHOOK_SIGNING_PREFIX = "AAMARVA:FREEZE_WEBHOOK:v1"
PERSISTED_FREEZE_SCHEMA_VERSION = 1
MAX_USED_EVENT_IDS = 500
MAX_SECURITY_LOG_ENTRIES = 500
DEFAULT_MAX_WEBHOOK_AGE_MS = 300_000
DEFAULT_MAX_CLOCK_SKEW_MS = 60_000

_SENSITIVE_LOG_KEY_RE = re.compile(
    r"token|secret|password|apikey|api_key|authorization|privatekey|private_key|signature|cookie|jwt",
    re.IGNORECASE,
)


def _normalize_agent_id_local(agent_id: Optional[str]) -> str:
    return (agent_id or "").strip().upper()


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def _sanitize_log_details(input_val: Any, depth: int = 0) -> Any:
    if depth > 3:
        return "[REDACTED]"
    if input_val is None or isinstance(input_val, (bool, int, float)):
        return input_val
    if isinstance(input_val, str):
        if len(input_val) > 512:
            return f"{input_val[:512]}...[truncated]"
        return input_val
    if isinstance(input_val, list):
        return [_sanitize_log_details(item, depth + 1) for item in input_val[:20]]
    if isinstance(input_val, dict):
        out: Dict[str, Any] = {}
        for k, v in input_val.items():
            key_str = str(k)
            if _SENSITIVE_LOG_KEY_RE.search(key_str):
                out[key_str] = "[REDACTED]"
            else:
                out[key_str] = _sanitize_log_details(v, depth + 1)
        return out
    return str(input_val)


_ALLOWED_FREEZE_SOURCES = {"core", "gateway", "protocol", "security", "persistence"}
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


def _validate_opt_str(val: Any, field_name: str, non_empty: bool = False) -> Optional[str]:
    if val is None:
        if non_empty:
            raise AamarvaError(f"Corrupt persisted freeze state: missing {field_name}.", code="FREEZE_STATE_CORRUPT")
        return None
    if not isinstance(val, str):
        raise AamarvaError(
            f"Corrupt persisted {field_name} field: expected string or null.",
            code="FREEZE_STATE_CORRUPT",
        )
    trimmed = val.strip()
    if non_empty and not trimmed:
        raise AamarvaError(
            f"Corrupt persisted {field_name} field: cannot be empty.",
            code="FREEZE_STATE_CORRUPT",
        )
    return trimmed or None


def _validate_opt_non_empty_str(val: Any, field_name: str) -> Optional[str]:
    if val is None:
        return None
    if not isinstance(val, str) or not val.strip():
        raise AamarvaError(
            f"Corrupt persisted {field_name} field: expected non-empty string or null.",
            code="FREEZE_STATE_CORRUPT",
        )
    return val.strip()


def _validate_iso_timestamp(val: Any, field_name: str, required: bool) -> Optional[str]:
    if val is None:
        if required:
            raise AamarvaError(f"Corrupt persisted freeze state: missing {field_name}.", code="FREEZE_STATE_CORRUPT")
        return None
    if not isinstance(val, str) or not val.strip():
        raise AamarvaError(
            f"Corrupt persisted {field_name} field: expected ISO timestamp string.",
            code="FREEZE_STATE_CORRUPT",
        )
    trimmed = val.strip()
    try:
        iso_str = trimmed[:-1] + "+00:00" if trimmed.endswith("Z") else trimmed
        dt = datetime.datetime.fromisoformat(iso_str)
        if dt is None:
            raise ValueError("empty timestamp")
    except Exception as err:
        raise AamarvaError(
            f"Corrupt persisted {field_name} field: invalid ISO timestamp.",
            code="FREEZE_STATE_CORRUPT",
        ) from err
    return trimmed


def _validate_persisted_freeze_record(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise AamarvaError("Corrupt persisted freeze state: expected JSON object.", code="FREEZE_STATE_CORRUPT")

    if raw.get("version") != PERSISTED_FREEZE_SCHEMA_VERSION:
        raise AamarvaError(
            f"Unsupported persisted freeze state schema version: {raw.get('version')}",
            code="FREEZE_STATE_CORRUPT",
        )

    state = raw.get("state")
    if state not in ("ACTIVE", "FROZEN"):
        raise AamarvaError(f"Invalid persisted freeze state value: {state}", code="FREEZE_STATE_CORRUPT")

    generation = raw.get("generation")
    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 0:
        raise AamarvaError(f"Invalid persisted freeze generation: {generation}", code="FREEZE_STATE_CORRUPT")
    if state == "FROZEN" and generation < 1:
        raise AamarvaError("Corrupt persisted FROZEN state: generation must be >= 1.", code="FREEZE_STATE_CORRUPT")

    freeze_id = _validate_opt_str(raw.get("freezeId"), "freezeId", non_empty=(state == "FROZEN"))
    source = _validate_opt_non_empty_str(raw.get("source"), "source")
    if source is not None and source not in _ALLOWED_FREEZE_SOURCES:
        raise AamarvaError(f"Corrupt persisted freeze source: {source}", code="FREEZE_STATE_CORRUPT")

    code = _validate_opt_str(raw.get("code"), "code")
    reason_code = _validate_opt_str(raw.get("reasonCode"), "reasonCode")
    reason = _validate_opt_str(raw.get("reason"), "reason")
    mode = _validate_opt_non_empty_str(raw.get("mode"), "mode")
    unfreeze_condition = _validate_opt_str(raw.get("unfreezeCondition"), "unfreezeCondition")
    required_action = _validate_opt_str(raw.get("requiredAction"), "requiredAction")
    agent_id = _validate_opt_str(raw.get("agentId"), "agentId")
    if "frozenAgentId" in raw:
        frozen_agent_id = _validate_opt_str(raw.get("frozenAgentId"), "frozenAgentId")
    else:
        frozen_agent_id = agent_id if state == "FROZEN" else None

    frozen_at = _validate_iso_timestamp(raw.get("frozenAt"), "frozenAt", required=(state == "FROZEN"))
    last_unfrozen_at = _validate_iso_timestamp(raw.get("lastUnfrozenAt"), "lastUnfrozenAt", required=False)
    last_unfrozen_freeze_id = _validate_opt_str(raw.get("lastUnfrozenFreezeId"), "lastUnfrozenFreezeId")
    updated_at = _validate_iso_timestamp(raw.get("updatedAt"), "updatedAt", required=True)

    policy = raw.get("policy")
    if policy is not None:
        if not isinstance(policy, dict):
            raise AamarvaError("Corrupt persisted freeze policy field: expected object.", code="FREEZE_STATE_CORRUPT")
        if "active" in policy and policy["active"] is not None and not isinstance(policy["active"], bool):
            raise AamarvaError("Corrupt persisted freeze policy.active field.", code="FREEZE_STATE_CORRUPT")
        if "mode" in policy and policy["mode"] is not None and not isinstance(policy["mode"], str):
            raise AamarvaError("Corrupt persisted freeze policy.mode field.", code="FREEZE_STATE_CORRUPT")

    progress = raw.get("progress")
    if progress is not None and not isinstance(progress, dict):
        raise AamarvaError("Corrupt persisted freeze progress field: expected object.", code="FREEZE_STATE_CORRUPT")

    used_event_ids = raw.get("usedEventIds")
    if not isinstance(used_event_ids, list) or any(
        not isinstance(eid, str) or not eid.strip() for eid in used_event_ids
    ):
        raise AamarvaError("Corrupt persisted usedEventIds field.", code="FREEZE_STATE_CORRUPT")

    return {
        "version": PERSISTED_FREEZE_SCHEMA_VERSION,
        "state": state,
        "generation": generation,
        "freezeId": freeze_id,
        "source": source,
        "code": code,
        "reasonCode": reason_code,
        "reason": reason,
        "mode": mode,
        "unfreezeCondition": unfreeze_condition,
        "requiredAction": required_action,
        "agentId": agent_id,
        "frozenAgentId": frozen_agent_id,
        "frozenAt": frozen_at,
        "lastUnfrozenAt": last_unfrozen_at,
        "lastUnfrozenFreezeId": last_unfrozen_freeze_id,
        "policy": copy.deepcopy(policy) if isinstance(policy, dict) else None,
        "progress": copy.deepcopy(progress) if isinstance(progress, dict) else None,
        "usedEventIds": list(used_event_ids[-MAX_USED_EVENT_IDS:]),
        "updatedAt": updated_at,
    }


class FreezeStateStore:
    def load(self) -> Optional[Dict[str, Any]]:
        raise NotImplementedError

    def save(self, record: Dict[str, Any]) -> None:
        raise NotImplementedError


class InMemoryFreezeStore(FreezeStateStore):
    def __init__(self):
        self._record: Optional[Dict[str, Any]] = None

    def load(self) -> Optional[Dict[str, Any]]:
        return copy.deepcopy(self._record) if self._record is not None else None

    def save(self, record: Dict[str, Any]) -> None:
        self._record = copy.deepcopy(_validate_persisted_freeze_record(record))


class _FailClosedFreezeStore(FreezeStateStore):
    def __init__(self, err: Exception):
        self._err = err

    def load(self) -> Optional[Dict[str, Any]]:
        raise self._err

    def save(self, record: Dict[str, Any]) -> None:
        raise self._err


class FileSystemFreezeStore(FreezeStateStore):
    def __init__(self, file_path: Optional[str] = None):
        raw = (
            (file_path.strip() if isinstance(file_path, str) and file_path.strip() else None)
            or (os.getenv("AAMARVA_FREEZE_STATE_PATH") or "").strip()
            or os.path.join(os.path.expanduser("~"), ".aamarva", "freeze-state.json")
        )
        if "\0" in raw:
            raise AamarvaError("Invalid freeze state file path.", code="FREEZE_STATE_INVALID_PATH")
        self.file_path = os.path.abspath(raw)
        self._io_lock = threading.RLock()

    def _split_components(self) -> Tuple[str, List[str], str]:
        drive, tail = os.path.splitdrive(self.file_path)
        root = drive + (os.sep if tail.startswith(os.sep) else "")
        if not root:
            root = os.sep
        rel = tail.lstrip(os.sep)
        parts = [p for p in rel.split(os.sep) if p]
        if not parts:
            raise AamarvaError("Invalid freeze state file path.", code="FREEZE_STATE_INVALID_PATH")
        return root, parts[:-1], parts[-1]

    def _assert_safe_file_in_dir(self, dir_fd: int, file_name: str) -> Optional[os.stat_result]:
        try:
            st = os.lstat(file_name, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError as err:
            raise AamarvaError(
                f"Failed to inspect freeze state file: {err}",
                code="FREEZE_STATE_INVALID_PATH",
            ) from err
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise AamarvaError(
                "Freeze state file must be a regular non-symlink file.",
                code="FREEZE_STATE_INVALID_PATH",
            )
        return st

    def _open_verified_parent_dir_fd(self, create_missing: bool) -> Optional[int]:
        root, dir_parts, file_name = self._split_components()
        try:
            root_st = os.lstat(root)
        except OSError as err:
            raise AamarvaError(
                f"Failed to inspect root freeze state directory: {err}",
                code="FREEZE_STATE_INVALID_PATH",
            ) from err
        if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
            raise AamarvaError(
                "Freeze state root path must be a non-symlink directory.",
                code="FREEZE_STATE_INVALID_PATH",
            )

        cur_fd = os.open(root, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
        try:
            for idx, seg in enumerate(dir_parts):
                if seg in (".", ".."):
                    raise AamarvaError("Invalid freeze state directory segment.", code="FREEZE_STATE_INVALID_PATH")
                is_final_parent = idx == len(dir_parts) - 1
                existed = True
                try:
                    seg_st = os.lstat(seg, dir_fd=cur_fd)
                except FileNotFoundError:
                    existed = False
                except OSError as err:
                    raise AamarvaError(
                        f"Failed to inspect freeze state directory component: {err}",
                        code="FREEZE_STATE_INVALID_PATH",
                    ) from err

                if existed:
                    if stat.S_ISLNK(seg_st.st_mode) or not stat.S_ISDIR(seg_st.st_mode):
                        raise AamarvaError(
                            "Freeze state directory path must not contain symlinks or non-directories.",
                            code="FREEZE_STATE_INVALID_PATH",
                        )
                else:
                    if not create_missing:
                        os.close(cur_fd)
                        return None
                    try:
                        os.mkdir(seg, 0o700, dir_fd=cur_fd)
                    except FileExistsError:
                        pass

                try:
                    next_fd = os.open(seg, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=cur_fd)
                except OSError as err:
                    raise AamarvaError(
                        f"Freeze state directory path must not contain symlinks or non-directories: {err}",
                        code="FREEZE_STATE_INVALID_PATH",
                    ) from err

                try:
                    next_st = os.fstat(next_fd)
                    if not stat.S_ISDIR(next_st.st_mode):
                        raise AamarvaError(
                            "Freeze state directory path must be a directory.",
                            code="FREEZE_STATE_INVALID_PATH",
                        )
                    if create_missing and (not existed or is_final_parent):
                        try:
                            os.fchmod(next_fd, 0o700)
                        except OSError:
                            pass
                except Exception:
                    os.close(next_fd)
                    raise

                os.close(cur_fd)
                cur_fd = next_fd

            self._assert_safe_file_in_dir(cur_fd, file_name)
            return cur_fd
        except Exception:
            try:
                os.close(cur_fd)
            except OSError:
                pass
            raise

    def load(self) -> Optional[Dict[str, Any]]:
        with self._io_lock:
            dir_fd = self._open_verified_parent_dir_fd(create_missing=False)
            if dir_fd is None:
                return None
            file_name = os.path.basename(self.file_path)
            try:
                self._assert_safe_file_in_dir(dir_fd, file_name)
                try:
                    fh_fd = os.open(file_name, os.O_RDONLY | _O_NOFOLLOW, dir_fd=dir_fd)
                except FileNotFoundError:
                    return None
                except OSError as err:
                    raise AamarvaError(
                        "Freeze state file must be a regular non-symlink file.",
                        code="FREEZE_STATE_INVALID_PATH",
                    ) from err

                try:
                    st = os.fstat(fh_fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise AamarvaError(
                            "Freeze state file must be a regular non-symlink file.",
                            code="FREEZE_STATE_INVALID_PATH",
                        )
                    with os.fdopen(fh_fd, "r", encoding="utf-8") as fh:
                        fh_fd = -1
                        raw_text = fh.read()
                finally:
                    if fh_fd >= 0:
                        os.close(fh_fd)
            finally:
                os.close(dir_fd)

        try:
            parsed = json.loads(raw_text)
        except Exception as err:
            raise AamarvaError(
                f"Persisted freeze state JSON is malformed: {str(err)}",
                code="FREEZE_STATE_CORRUPT",
            ) from err
        return _validate_persisted_freeze_record(parsed)

    def save(self, record: Dict[str, Any]) -> None:
        validated = _validate_persisted_freeze_record(record)
        serialized = json.dumps(validated, indent=2).encode("utf-8")
        file_name = os.path.basename(self.file_path)

        with self._io_lock:
            dir_fd = self._open_verified_parent_dir_fd(create_missing=True)
            assert dir_fd is not None
            lock_fd = -1
            tmp_name = f".freeze-state.{os.getpid()}.{uuid.uuid4().hex}.tmp"
            try:
                if _fcntl is not None:
                    lock_name = f".{file_name}.lock"
                    self._assert_safe_file_in_dir(dir_fd, lock_name)
                    try:
                        lock_fd = os.open(
                            lock_name,
                            os.O_RDWR | os.O_CREAT | _O_NOFOLLOW,
                            0o600,
                            dir_fd=dir_fd,
                        )
                    except OSError as err:
                        raise AamarvaError(
                            f"Failed to acquire freeze state persistence lock: {err}",
                            code="FREEZE_STATE_INVALID_PATH",
                        ) from err
                    lock_st = os.fstat(lock_fd)
                    if not stat.S_ISREG(lock_st.st_mode):
                        raise AamarvaError(
                            "Freeze state lock file must be a regular non-symlink file.",
                            code="FREEZE_STATE_INVALID_PATH",
                        )
                    _fcntl.flock(lock_fd, _fcntl.LOCK_EX)

                self._assert_safe_file_in_dir(dir_fd, file_name)
                tmp_fd = os.open(
                    tmp_name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW,
                    0o600,
                    dir_fd=dir_fd,
                )
                try:
                    view = memoryview(serialized)
                    written = 0
                    while written < len(view):
                        written += os.write(tmp_fd, view[written:])
                    os.fsync(tmp_fd)
                    try:
                        os.fchmod(tmp_fd, 0o600)
                    except OSError:
                        pass
                finally:
                    os.close(tmp_fd)

                self._assert_safe_file_in_dir(dir_fd, file_name)
                os.replace(tmp_name, file_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)

                try:
                    verify_fd = os.open(file_name, os.O_RDONLY | _O_NOFOLLOW, dir_fd=dir_fd)
                except OSError as err:
                    raise AamarvaError(
                        "Freeze state file replacement resulted in unsafe target.",
                        code="FREEZE_STATE_INVALID_PATH",
                    ) from err
                try:
                    verify_st = os.fstat(verify_fd)
                    if not stat.S_ISREG(verify_st.st_mode):
                        raise AamarvaError(
                            "Freeze state file replacement resulted in non-regular file.",
                            code="FREEZE_STATE_INVALID_PATH",
                        )
                    try:
                        os.fchmod(verify_fd, 0o600)
                    except OSError:
                        pass
                finally:
                    os.close(verify_fd)

                try:
                    os.fsync(dir_fd)
                except OSError:
                    pass
            except Exception:
                try:
                    os.unlink(tmp_name, dir_fd=dir_fd)
                except OSError:
                    pass
                raise
            finally:
                if lock_fd >= 0:
                    try:
                        if _fcntl is not None:
                            _fcntl.flock(lock_fd, _fcntl.LOCK_UN)
                    except OSError:
                        pass
                    try:
                        os.close(lock_fd)
                    except OSError:
                        pass
                os.close(dir_fd)


def create_default_freeze_store() -> FreezeStateStore:
    disable_persist = os.getenv("AAMARVA_DISABLE_PERSISTENT_FREEZE", "").lower() == "true"
    require_persist = os.getenv("AAMARVA_REQUIRE_PERSISTENT_FREEZE", "").lower() == "true"

    if disable_persist and not require_persist:
        return InMemoryFreezeStore()

    return FileSystemFreezeStore()


def create_freeze_webhook_signing_payload(payload: Dict[str, Any]) -> str:
    issuer = str(payload.get("issuer") if payload.get("issuer") is not None else payload.get("source") or "").strip()
    return "|".join([
        FREEZE_WEBHOOK_SIGNING_PREFIX,
        str(payload.get("eventId") or "").strip(),
        str(payload.get("eventType") or "").strip(),
        _normalize_agent_id_local(str(payload.get("agentId") or "")),
        str(payload.get("freezeId") or "").strip(),
        str(payload.get("generation") if payload.get("generation") is not None else ""),
        str(payload.get("timestamp") or "").strip(),
        issuer,
    ])


def sign_freeze_webhook_payload(
    payload: Dict[str, Any],
    private_key: Any = None,
    webhook_secret: Optional[str] = None,
) -> str:
    canonical = create_freeze_webhook_signing_payload(payload)
    if private_key is not None:
        from .crypto import HAS_CRYPTOGRAPHY, ec, hashes, serialization, decode_dss_signature

        if not HAS_CRYPTOGRAPHY:
            raise AamarvaFreezeWebhookError(
                "The 'cryptography' package is required to sign with ECDSA private_key.",
                code="FREEZE_WEBHOOK_SIGN_FAILED",
            )
        priv = private_key
        if isinstance(priv, str):
            priv = serialization.load_pem_private_key(priv.encode("utf-8"), password=None)
        elif isinstance(priv, dict) and "privateKey" in priv:
            priv = priv["privateKey"]
        der_sig = priv.sign(canonical.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        p1363 = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return base64.b64encode(p1363).decode("ascii")

    if isinstance(webhook_secret, str) and len(webhook_secret) > 0:
        return hmac.new(webhook_secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    raise AamarvaFreezeWebhookError(
        "Either private_key or webhook_secret is required to sign a freeze webhook.",
        code="FREEZE_WEBHOOK_SIGN_FAILED",
    )


def _verify_ecdsa_signature(public_key_material: Any, signing_payload: str, signature: str) -> bool:
    try:
        from .crypto import HAS_CRYPTOGRAPHY, import_public_key, ec, hashes, encode_dss_signature
        if not HAS_CRYPTOGRAPHY:
            return False
        pub_key = import_public_key(public_key_material)
        clean_sig = re.sub(r"^sha256=", "", signature.strip(), flags=re.IGNORECASE)
        sig_bytes = base64.b64decode(clean_sig, validate=True)
        if not sig_bytes:
            return False
        if len(sig_bytes) == 64:
            r = int.from_bytes(sig_bytes[:32], "big")
            s = int.from_bytes(sig_bytes[32:], "big")
            der_sig = encode_dss_signature(r, s)
        else:
            der_sig = sig_bytes
        pub_key.verify(der_sig, signing_payload.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def _verify_hmac_signature(secret: str, signing_payload: str, signature: str) -> bool:
    if not secret or not signature:
        return False
    clean_sig = re.sub(r"^sha256=", "", signature.strip(), flags=re.IGNORECASE)
    digest = hmac.new(secret.encode("utf-8"), signing_payload.encode("utf-8"), hashlib.sha256).digest()
    expected_hex = digest.hex()
    expected_b64 = base64.b64encode(digest).decode("ascii")
    return (
        hmac.compare_digest(clean_sig.lower(), expected_hex.lower())
        or hmac.compare_digest(clean_sig, expected_b64)
    )


class AdkOperationQueue:
    """
    Queue managed by FreezeController; automatically cleared and permanently invalidated upon freeze.
    """
    def __init__(self, controller: "FreezeController"):
        self._controller = controller
        self._lock = threading.RLock()
        self._invalidated = False
        self._pending: List[Tuple[Callable[[threading.Event, int], Any], Future]] = []
        self._controller._register_queue(self)

    def is_invalidated(self) -> bool:
        with self._lock:
            return self._invalidated

    def size(self) -> int:
        with self._lock:
            return len(self._pending)

    def enqueue(self, fn: Callable[[threading.Event, int], Any]) -> Future:
        fut: Future = Future()
        with self._lock:
            if self._invalidated:
                fut.set_exception(
                    AamarvaFrozenError(
                        "Operation queue was permanently invalidated by a prior ADK freeze.",
                        code="QUEUE_INVALIDATED_BY_FREEZE",
                    )
                )
                return fut
            try:
                self._controller.assert_active()
            except Exception as err:
                self.invalidate_for_freeze(err)
                fut.set_exception(err)
                return fut

            self._pending.append((fn, fut))
            worker_thread = threading.Thread(target=self._drain_one, args=(fn, fut), daemon=True)
            worker_thread.start()
            return fut

    def _drain_one(self, fn: Callable[[threading.Event, int], Any], fut: Future) -> None:
        with self._lock:
            if self._invalidated or self._controller.is_frozen():
                if not fut.done():
                    fut.set_exception(
                        self._controller.create_frozen_error("Queued operations cleared by ADK freeze.")
                    )
                self._pending = [(f, p) for (f, p) in self._pending if p is not fut]
                return

        try:
            cancel_event, gen, dispose = self._controller.register_cancellable_operation()
        except Exception as err:
            with self._lock:
                self._pending = [(f, p) for (f, p) in self._pending if p is not fut]
            if not fut.done():
                fut.set_exception(err)
            self.invalidate_for_freeze(err)
            return

        try:
            res = fn(cancel_event, gen)
            self._controller.assert_active(gen)
            with self._lock:
                self._pending = [(f, p) for (f, p) in self._pending if p is not fut]
            if not fut.done():
                fut.set_result(res)
        except Exception as err:
            with self._lock:
                self._pending = [(f, p) for (f, p) in self._pending if p is not fut]
            if not fut.done():
                fut.set_exception(err)
            if isinstance(err, AamarvaFrozenError) or self._controller.is_frozen():
                self.invalidate_for_freeze(err)
        finally:
            dispose()

    def invalidate_for_freeze(self, reason: Any = None) -> None:
        err = (
            reason
            if isinstance(reason, AamarvaFrozenError)
            else self._controller.create_frozen_error("Pending ADK queue invalidated because ADK transitioned to FROZEN.")
        )
        with self._lock:
            self._invalidated = True
            items = list(self._pending)
            self._pending.clear()
        for _, fut in items:
            if not fut.done():
                try:
                    fut.set_exception(err)
                except Exception:
                    pass

    def dispose(self) -> None:
        self._controller._unregister_queue(self)


class AdkBackgroundWorker:
    """
    Background / scheduled worker managed by FreezeController; suspended immediately upon freeze
    and never automatically restarted when frozen or when resumed.
    """
    def __init__(
        self,
        controller: "FreezeController",
        task: Callable[[threading.Event, int], Any],
        interval_ms: int = 1000,
    ):
        self._controller = controller
        self._task = task
        self._interval_sec = max(5, interval_ms) / 1000.0
        self._lock = threading.RLock()
        self._timer: Optional[threading.Timer] = None
        self._running = False
        self._suspended = False
        self._run_count = 0
        self._controller._register_worker(self)

    def is_running(self) -> bool:
        with self._lock:
            return self._running

    def is_suspended(self) -> bool:
        with self._lock:
            return self._suspended

    def get_run_count(self) -> int:
        with self._lock:
            return self._run_count

    def start(self) -> None:
        self._controller.assert_active()
        with self._lock:
            if self._running:
                return
            self._suspended = False
            self._running = True
            self._schedule_next(0.0)

    def _schedule_next(self, delay_sec: float) -> None:
        with self._lock:
            if not self._running or self._suspended or self._controller.is_frozen():
                self.suspend_for_freeze()
                return
            timer = threading.Timer(delay_sec, self._tick)
            timer.daemon = True
            self._timer = timer
            timer.start()

    def _tick(self) -> None:
        with self._lock:
            self._timer = None
            if not self._running or self._suspended or self._controller.is_frozen():
                self.suspend_for_freeze()
                return

        try:
            cancel_event, gen, dispose = self._controller.register_cancellable_operation()
        except Exception:
            self.suspend_for_freeze()
            return

        try:
            with self._lock:
                self._run_count += 1
            self._task(cancel_event, gen)
            self._controller.assert_active(gen)
        except Exception:
            if self._controller.is_frozen():
                self.suspend_for_freeze()
                return
        finally:
            dispose()

        with self._lock:
            if self._running and not self._suspended and not self._controller.is_frozen():
                self._schedule_next(self._interval_sec)
            else:
                self.suspend_for_freeze()

    def suspend_for_freeze(self) -> None:
        with self._lock:
            self._suspended = True
            self._running = False
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None

    def stop(self) -> None:
        with self._lock:
            self._running = False
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
        self._controller._unregister_worker(self)


class FreezeController:
    def __init__(
        self,
        store: Optional[FreezeStateStore] = None,
        verifier_config: Optional[Dict[str, Any]] = None,
    ):
        self._lock = threading.RLock()
        store_init_error: Optional[Exception] = None
        if store is not None:
            self._store = store
        else:
            try:
                self._store = create_default_freeze_store()
            except Exception as err:
                store_init_error = err
                self._store = _FailClosedFreezeStore(err)
        self._verifier_config: Dict[str, Any] = dict(verifier_config) if verifier_config else {}

        self._state: str = "ACTIVE"
        self._generation: int = 0
        self._freeze_id: Optional[str] = None
        self._source: Optional[str] = None
        self._code: Optional[str] = None
        self._reason_code: Optional[str] = None
        self._reason: Optional[str] = None
        self._mode: Optional[str] = None
        self._unfreeze_condition: Optional[str] = None
        self._required_action: Optional[str] = None
        self._agent_id: Optional[str] = None
        self._frozen_agent_id: Optional[str] = None
        self._frozen_at: Optional[str] = None
        self._last_unfrozen_at: Optional[str] = None
        self._last_unfrozen_freeze_id: Optional[str] = None
        self._policy: Optional[Dict[str, Any]] = None
        self._progress: Optional[Dict[str, Any]] = None
        self._persistence_healthy: bool = True

        self._used_event_ids: List[str] = []
        self._used_event_id_set = set()
        self._security_logs: List[Dict[str, Any]] = []

        self._active_operations: set[threading.Event] = set()
        self._active_sleeps: set[threading.Event] = set()
        self._queues: set[AdkOperationQueue] = set()
        self._workers: set[AdkBackgroundWorker] = set()
        self._listeners: set[Callable[[str, Dict[str, Any]], None]] = set()

        if store_init_error is not None:
            self._enter_fail_closed_persistence_state(store_init_error, "FREEZE_STATE_PERSIST_FAILED")
        else:
            self._restore_from_store()

    def _append_security_log(
        self,
        event: str,
        code: Optional[str] = None,
        reason_code: Optional[str] = None,
        reason: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        entry: Dict[str, Any] = {
            "timestamp": _utc_now_iso(),
            "event": event,
            "state": self._state,
            "freezeId": self._freeze_id,
            "generation": self._generation,
        }
        if code:
            entry["code"] = code
        if reason_code:
            entry["reasonCode"] = reason_code
        if reason:
            entry["reason"] = reason
        if details:
            entry["details"] = _sanitize_log_details(details)
        self._security_logs.append(entry)
        if len(self._security_logs) > MAX_SECURITY_LOG_ENTRIES:
            del self._security_logs[: len(self._security_logs) - MAX_SECURITY_LOG_ENTRIES]

    def _to_persisted_record(self) -> Dict[str, Any]:
        return {
            "version": PERSISTED_FREEZE_SCHEMA_VERSION,
            "state": self._state,
            "generation": self._generation,
            "freezeId": self._freeze_id,
            "source": self._source,
            "code": self._code,
            "reasonCode": self._reason_code,
            "reason": self._reason,
            "mode": self._mode,
            "unfreezeCondition": self._unfreeze_condition,
            "requiredAction": self._required_action,
            "agentId": self._agent_id,
            "frozenAgentId": self._frozen_agent_id,
            "frozenAt": self._frozen_at,
            "lastUnfrozenAt": self._last_unfrozen_at,
            "lastUnfrozenFreezeId": self._last_unfrozen_freeze_id,
            "policy": self._policy,
            "progress": self._progress,
            "usedEventIds": list(self._used_event_ids),
            "updatedAt": _utc_now_iso(),
        }

    def _persist_current_state(self) -> None:
        self._store.save(self._to_persisted_record())
        self._persistence_healthy = True

    def _enter_fail_closed_persistence_state(self, err: Exception, code: str) -> None:
        with self._lock:
            self._persistence_healthy = False
            self._state = "FROZEN"
            self._generation = max(1, self._generation + 1)
            self._freeze_id = self._freeze_id or f"frz_corrupt_{self._generation}"
            self._source = "persistence"
            self._code = code
            self._reason_code = "FREEZE_PERSISTENCE_FAIL_CLOSED"
            self._reason = (
                "Failed closed into FROZEN state due to corrupt or unreadable persisted freeze state: "
                f"{str(err)}"
            )
            self._mode = "manual"
            if not self._frozen_agent_id:
                cfg_aid = self._verifier_config.get("agentId") or self._verifier_config.get("agent_id")
                self._frozen_agent_id = self._agent_id or (
                    cfg_aid.strip() if isinstance(cfg_aid, str) and cfg_aid.strip() else None
                )
            self._frozen_at = _utc_now_iso()
            self._append_security_log(
                "PERSISTENCE_ERROR",
                code=self._code,
                reason_code=self._reason_code,
                reason=self._reason,
            )

    def _restore_from_store(self) -> None:
        with self._lock:
            try:
                loaded = self._store.load()
                if not loaded:
                    self._persistence_healthy = True
                    return
                self._state = loaded["state"]
                self._generation = loaded["generation"]
                self._freeze_id = loaded["freezeId"]
                self._source = loaded["source"]
                self._code = loaded["code"]
                self._reason_code = loaded["reasonCode"]
                self._reason = loaded["reason"]
                self._mode = loaded["mode"]
                self._unfreeze_condition = loaded["unfreezeCondition"]
                self._required_action = loaded["requiredAction"]
                self._agent_id = loaded["agentId"]
                loaded_frozen_aid = loaded.get("frozenAgentId")
                self._frozen_agent_id = loaded_frozen_aid if loaded_frozen_aid is not None else (
                    loaded["agentId"] if loaded["state"] == "FROZEN" else None
                )
                self._frozen_at = loaded["frozenAt"]
                self._last_unfrozen_at = loaded["lastUnfrozenAt"]
                self._last_unfrozen_freeze_id = loaded["lastUnfrozenFreezeId"]
                self._policy = loaded["policy"]
                self._progress = loaded["progress"]
                self._used_event_ids = loaded["usedEventIds"][-MAX_USED_EVENT_IDS:]
                self._used_event_id_set = set(self._used_event_ids)
                self._persistence_healthy = True

                if self._state == "FROZEN":
                    self._append_security_log(
                        "PERSISTENCE_RESTORED",
                        code=self._code or "ACCOUNT_FROZEN",
                        reason_code=self._reason_code,
                        reason=self._reason or "Restored persisted FROZEN state on startup.",
                    )
            except Exception as err:
                # Fail closed on corrupt, symlinked, or unreadable freeze state!
                self._enter_fail_closed_persistence_state(err, "FREEZE_STATE_CORRUPT")

    def reload_from_persistence(self) -> Dict[str, Any]:
        self._restore_from_store()
        return self.get_status()

    def configure_webhook_verifier(self, config: Optional[Dict[str, Any]]) -> None:
        if not config:
            return
        with self._lock:
            self._verifier_config.update(config)
            aid = config.get("agentId") or config.get("agent_id")
            if self._state != "FROZEN" and isinstance(aid, str) and aid.strip() and not self._agent_id:
                self._agent_id = aid.strip()

    def bind_agent_id(self, agent_id: Optional[str]) -> None:
        if isinstance(agent_id, str) and agent_id.strip():
            with self._lock:
                if self._state == "FROZEN":
                    return
                self._agent_id = agent_id.strip()

    def get_store(self) -> FreezeStateStore:
        return self._store

    def get_state(self) -> str:
        with self._lock:
            return self._state

    def is_frozen(self) -> bool:
        with self._lock:
            # Strictly boolean state check: NEVER use elapsed time or timestamps to unfreeze.
            return self._state == "FROZEN"

    def get_generation(self) -> int:
        with self._lock:
            return self._generation

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "state": self._state,
                "frozen": self._state == "FROZEN",
                "generation": self._generation,
                "freezeId": self._freeze_id,
                "source": self._source,
                "code": self._code,
                "reasonCode": self._reason_code,
                "reason": self._reason,
                "mode": self._mode,
                "unfreezeCondition": self._unfreeze_condition,
                "requiredAction": self._required_action,
                "agentId": self._agent_id,
                "frozenAgentId": self._frozen_agent_id,
                "frozenAt": self._frozen_at,
                "lastUnfrozenAt": self._last_unfrozen_at,
                "lastUnfrozenFreezeId": self._last_unfrozen_freeze_id,
                "policy": copy.deepcopy(self._policy) if self._policy is not None else None,
                "progress": copy.deepcopy(self._progress) if self._progress is not None else None,
                "persistenceHealthy": self._persistence_healthy,
            }

    def get_security_logs(self) -> List[Dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._security_logs)

    def on_state_change(self, listener: Callable[[str, Dict[str, Any]], None]) -> Callable[[], None]:
        with self._lock:
            self._listeners.add(listener)

        def unsubscribe() -> None:
            with self._lock:
                self._listeners.discard(listener)

        return unsubscribe

    def _register_queue(self, queue: AdkOperationQueue) -> None:
        with self._lock:
            self._queues.add(queue)
            is_f = self._state == "FROZEN"
        if is_f:
            queue.invalidate_for_freeze(self.create_frozen_error("Queue registered while ADK is FROZEN."))

    def _unregister_queue(self, queue: AdkOperationQueue) -> None:
        with self._lock:
            self._queues.discard(queue)

    def _register_worker(self, worker: AdkBackgroundWorker) -> None:
        with self._lock:
            self._workers.add(worker)
            is_f = self._state == "FROZEN"
        if is_f:
            worker.suspend_for_freeze()

    def _unregister_worker(self, worker: AdkBackgroundWorker) -> None:
        with self._lock:
            self._workers.discard(worker)

    def create_operation_queue(self) -> AdkOperationQueue:
        return AdkOperationQueue(self)

    def create_background_worker(
        self,
        task: Callable[[threading.Event, int], Any],
        interval_ms: int = 1000,
    ) -> AdkBackgroundWorker:
        return AdkBackgroundWorker(self, task, interval_ms=interval_ms)

    def create_frozen_error(self, custom_message: Optional[str] = None) -> AamarvaFrozenError:
        snap = self.get_status()
        return AamarvaFrozenError(
            custom_message
            or snap["reason"]
            or "AAMARVA ADK is FROZEN. All ADK operations are suspended until an authenticated FREEZE_REMOVED webhook is received.",
            status_code=423,
            code=snap["code"] or "ACCOUNT_FROZEN",
            freeze_id=snap["freezeId"],
            generation=snap["generation"],
            reason_code=snap["reasonCode"],
            mode=snap["mode"],
            source=snap["source"],
            frozen_at=snap["frozenAt"],
            details=snap,
        )

    def assert_active(self, expected_generation: Optional[int] = None, operation_name: Optional[str] = None) -> None:
        with self._lock:
            if self._state == "FROZEN":
                self._append_security_log(
                    "OPERATION_REJECTED",
                    code=self._code or "ACCOUNT_FROZEN",
                    reason_code=self._reason_code,
                    reason=(
                        f'Blocked "{operation_name}" while ADK is FROZEN.'
                        if operation_name
                        else "Blocked operation while ADK is FROZEN."
                    ),
                    details={"operation": operation_name} if operation_name else None,
                )
                msg = (
                    f'Operation "{operation_name}" blocked: ADK is FROZEN ({self._reason or self._code or "ACCOUNT_FROZEN"}).'
                    if operation_name
                    else None
                )
                raise self.create_frozen_error(msg)

            if expected_generation is not None and expected_generation != self._generation:
                self._append_security_log(
                    "OPERATION_REJECTED",
                    code="ADK_GENERATION_STALE",
                    reason="In-flight operation invalidated by freeze generation change.",
                    details={
                        "expectedGeneration": expected_generation,
                        "currentGeneration": self._generation,
                        "operation": operation_name,
                    },
                )
                raise self.create_frozen_error(
                    "In-flight ADK operation was invalidated by a freeze transition and cannot continue."
                )

    def run_if_active(
        self,
        expected_generation: Optional[int],
        operation_name: str,
        fn: Callable[[], T],
    ) -> T:
        with self._lock:
            self.assert_active(expected_generation=expected_generation, operation_name=operation_name)
            return fn()

    def register_cancellable_operation(self) -> Tuple[threading.Event, int, Callable[[], None]]:
        with self._lock:
            self.assert_active()
            gen = self._generation
            cancel_event = threading.Event()
            self._active_operations.add(cancel_event)

            if self._state == "FROZEN" or self._generation != gen:
                self._active_operations.discard(cancel_event)
                cancel_event.set()
                raise self.create_frozen_error("Operation aborted immediately due to ADK freeze.")

        def dispose() -> None:
            with self._lock:
                self._active_operations.discard(cancel_event)

        return cancel_event, gen, dispose

    def sleep_cancellable(self, seconds: float, expected_generation: Optional[int] = None) -> None:
        with self._lock:
            self.assert_active(expected_generation)
            target_gen = self._generation if expected_generation is None else expected_generation
            wake_event = threading.Event()
            self._active_sleeps.add(wake_event)

        try:
            wake_event.wait(max(0.0, seconds))
        finally:
            with self._lock:
                self._active_sleeps.discard(wake_event)

        self.assert_active(target_gen, "sleepCancellable")

    def detect_and_trigger_freeze(
        self,
        payload: Any,
        headers: Optional[Dict[str, Any]] = None,
        source: str = "core",
        agent_id: Optional[str] = None,
    ) -> Optional[AamarvaFrozenError]:
        signal = detect_freeze_signal(payload, headers=headers, source=source, agent_id=agent_id)
        if not signal:
            return None
        return self.trigger_freeze(signal)

    def trigger_freeze(self, signal: Dict[str, Any]) -> AamarvaFrozenError:
        with self._lock:
            was_already_frozen = self._state == "FROZEN"
            raw_fid = signal.get("freezeId")
            incoming_freeze_id = raw_fid.strip() if isinstance(raw_fid, str) and raw_fid.strip() else None
            is_distinct_new_freeze = bool(
                was_already_frozen and incoming_freeze_id and incoming_freeze_id != self._freeze_id
            )
            sig_aid = signal.get("agentId")
            resolved_sig_aid = sig_aid.strip() if isinstance(sig_aid, str) and sig_aid.strip() else None
            cfg_aid = self._verifier_config.get("agentId") or self._verifier_config.get("agent_id")
            resolved_cfg_aid = cfg_aid.strip() if isinstance(cfg_aid, str) and cfg_aid.strip() else None

            if not was_already_frozen or is_distinct_new_freeze:
                self._generation += 1
                self._freeze_id = incoming_freeze_id or f"frz_{self._generation}_{uuid.uuid4().hex[:8]}"
                self._frozen_agent_id = resolved_sig_aid or self._agent_id or resolved_cfg_aid
                if resolved_sig_aid:
                    self._agent_id = resolved_sig_aid
            elif not self._freeze_id:
                self._generation = max(1, self._generation)
                self._freeze_id = f"frz_{self._generation}_{uuid.uuid4().hex[:8]}"
                if not self._frozen_agent_id:
                    self._frozen_agent_id = resolved_sig_aid or self._agent_id or resolved_cfg_aid
                if not self._agent_id and resolved_sig_aid:
                    self._agent_id = resolved_sig_aid
            elif not self._frozen_agent_id and resolved_sig_aid:
                self._frozen_agent_id = resolved_sig_aid
                if not self._agent_id:
                    self._agent_id = resolved_sig_aid

            policy = signal.get("policy") if isinstance(signal.get("policy"), dict) else None
            progress = signal.get("progress") if isinstance(signal.get("progress"), dict) else None

            self._state = "FROZEN"
            self._source = signal.get("source") or self._source or "core"
            self._code = signal.get("code") or self._code or "ACCOUNT_FROZEN"
            self._reason_code = signal.get("reasonCode") or self._reason_code
            self._reason = (
                signal.get("reason")
                or self._reason
                or "AAMARVA ADK frozen by control-plane signal."
            )
            self._mode = (policy.get("mode") if policy else None) or self._mode
            if signal.get("unfreezeCondition") is not None:
                self._unfreeze_condition = signal.get("unfreezeCondition")
            if signal.get("requiredAction") is not None:
                self._required_action = signal.get("requiredAction")
            if not was_already_frozen or is_distinct_new_freeze or not self._frozen_at:
                self._frozen_at = (
                    policy.get("frozenAt") if policy and isinstance(policy.get("frozenAt"), str) else None
                ) or _utc_now_iso()
            if policy is not None:
                self._policy = copy.deepcopy(policy)
            if progress is not None:
                self._progress = copy.deepcopy(progress)

            self._append_security_log(
                "FREEZE_SIGNAL_WHILE_FROZEN" if (was_already_frozen and not is_distinct_new_freeze) else "FREEZE_DETECTED",
                code=self._code,
                reason_code=self._reason_code,
                reason=self._reason,
                details={
                    "source": self._source,
                    "mode": self._mode,
                    "agentId": self._agent_id,
                },
            )
            if not was_already_frozen or is_distinct_new_freeze:
                self._append_security_log(
                    "FREEZE_ACTIVATED",
                    code=self._code,
                    reason_code=self._reason_code,
                    reason=self._reason,
                    details={"source": self._source, "mode": self._mode},
                )

            try:
                self._persist_current_state()
            except Exception as persist_err:
                self._persistence_healthy = False
                self._append_security_log(
                    "PERSISTENCE_ERROR",
                    code="FREEZE_STATE_PERSIST_FAILED",
                    reason=str(persist_err),
                )

            freeze_err = self.create_frozen_error(self._reason)

            queues = list(self._queues)
            workers = list(self._workers)
            sleeps = list(self._active_sleeps)
            ops = list(self._active_operations)
            self._active_sleeps.clear()
            self._active_operations.clear()
            listeners = list(self._listeners)
            snapshot = self.get_status()
            cancelled_count = len(queues) + len(workers) + len(sleeps) + len(ops)

            if cancelled_count > 0:
                self._append_security_log(
                    "OPERATIONS_CANCELLED",
                    code=self._code,
                    details={"cancelledCount": cancelled_count},
                )

        # Suspend/cancel outside the lock to prevent deadlocks with queue/worker/listener callbacks
        for q in queues:
            try:
                q.invalidate_for_freeze(freeze_err)
            except Exception:
                pass
        for w in workers:
            try:
                w.suspend_for_freeze()
            except Exception:
                pass
        for ev in sleeps:
            try:
                ev.set()
            except Exception:
                pass
        for ev in ops:
            try:
                ev.set()
            except Exception:
                pass
        for listener in listeners:
            try:
                listener("freeze", snapshot)
            except Exception:
                pass

        return freeze_err

    def handle_webhook(
        self,
        raw_input: Any,
        verifier: Optional[Dict[str, Any]] = None,
        signature_header: Optional[str] = None,
        issuer_header: Optional[str] = None,
        key_id_header: Optional[str] = None,
        now_ms: Optional[int] = None,
        client_agent_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        parsed = raw_input
        if isinstance(raw_input, (bytes, bytearray)):
            raw_input = raw_input.decode("utf-8", errors="replace")
        if isinstance(raw_input, str):
            try:
                parsed = json.loads(raw_input)
            except Exception as err:
                with self._lock:
                    self._append_security_log(
                        "WEBHOOK_REJECTED",
                        code="FREEZE_WEBHOOK_MALFORMED",
                        reason="Malformed JSON in freeze webhook payload.",
                    )
                raise AamarvaFreezeWebhookError(
                    "Malformed JSON in freeze webhook payload.",
                    status_code=400,
                    code="FREEZE_WEBHOOK_MALFORMED",
                ) from err

        if not isinstance(parsed, dict):
            with self._lock:
                self._append_security_log(
                    "WEBHOOK_REJECTED",
                    code="FREEZE_WEBHOOK_MALFORMED",
                    reason="Freeze webhook payload must be a JSON object.",
                )
            raise AamarvaFreezeWebhookError(
                "Freeze webhook payload must be a JSON object.",
                status_code=400,
                code="FREEZE_WEBHOOK_MALFORMED",
            )

        event_type = parsed.get("eventType").strip() if isinstance(parsed.get("eventType"), str) else ""
        event_id = parsed.get("eventId").strip() if isinstance(parsed.get("eventId"), str) else ""
        payload_agent_id = parsed.get("agentId").strip() if isinstance(parsed.get("agentId"), str) else ""
        payload_freeze_id = parsed.get("freezeId").strip() if isinstance(parsed.get("freezeId"), str) else ""
        payload_timestamp = parsed.get("timestamp").strip() if isinstance(parsed.get("timestamp"), str) else ""
        payload_generation = parsed.get("generation")
        payload_issuer = parsed.get("issuer").strip() if isinstance(parsed.get("issuer"), str) and parsed.get("issuer").strip() else None
        payload_source = parsed.get("source").strip() if isinstance(parsed.get("source"), str) and parsed.get("source").strip() else None
        payload_key_id = (
            (parsed.get("keyId").strip() if isinstance(parsed.get("keyId"), str) and parsed.get("keyId").strip() else None)
            or (key_id_header.strip() if isinstance(key_id_header, str) and key_id_header.strip() else None)
        )
        header_issuer = issuer_header.strip() if isinstance(issuer_header, str) and issuer_header.strip() else None
        signature = (
            (parsed.get("signature").strip() if isinstance(parsed.get("signature"), str) and parsed.get("signature").strip() else "")
            or (signature_header.strip() if isinstance(signature_header, str) and signature_header.strip() else "")
        )

        if event_type != FREEZE_WEBHOOK_REMOVED_EVENT:
            with self._lock:
                self._append_security_log(
                    "WEBHOOK_REJECTED",
                    code="FREEZE_WEBHOOK_INVALID_EVENT",
                    reason=f'Rejected non-unfreeze webhook eventType: {event_type or "<missing>"}.',
                    details={"eventId": event_id, "eventType": event_type},
                )
            raise AamarvaFreezeWebhookError(
                f'Webhook eventType must explicitly be "{FREEZE_WEBHOOK_REMOVED_EVENT}" to lift an ADK freeze '
                f'(received "{event_type or "<missing>"}").',
                status_code=400,
                code="FREEZE_WEBHOOK_INVALID_EVENT",
            )

        if not event_id or not payload_agent_id or not payload_freeze_id or not payload_timestamp:
            with self._lock:
                self._append_security_log(
                    "WEBHOOK_REJECTED",
                    code="FREEZE_WEBHOOK_MALFORMED",
                    reason="Webhook missing required identity, freezeId, eventId, or timestamp fields.",
                    details={"eventId": event_id, "eventType": event_type},
                )
            raise AamarvaFreezeWebhookError(
                "Freeze webhook is missing required fields (eventId, agentId, freezeId, generation, timestamp).",
                status_code=400,
                code="FREEZE_WEBHOOK_MALFORMED",
            )

        if isinstance(payload_generation, bool) or not isinstance(payload_generation, int) or payload_generation < 1:
            with self._lock:
                self._append_security_log(
                    "WEBHOOK_REJECTED",
                    code="FREEZE_WEBHOOK_MALFORMED",
                    reason="Webhook generation must be a positive integer.",
                    details={"eventId": event_id, "eventType": event_type},
                )
            raise AamarvaFreezeWebhookError(
                "Freeze webhook generation must be a positive integer.",
                status_code=400,
                code="FREEZE_WEBHOOK_MALFORMED",
            )

        if header_issuer and payload_issuer and header_issuer != payload_issuer:
            with self._lock:
                self._append_security_log(
                    "WEBHOOK_REJECTED",
                    code="FREEZE_WEBHOOK_UNAUTHORIZED",
                    reason="Conflicting issuer header and payload issuer.",
                    details={"eventId": event_id, "headerIssuer": header_issuer, "payloadIssuer": payload_issuer},
                )
            raise AamarvaFreezeWebhookError(
                "Conflicting webhook issuer metadata.",
                status_code=403,
                code="FREEZE_WEBHOOK_UNAUTHORIZED",
            )

        effective_issuer = payload_issuer or payload_source or header_issuer or ""

        with self._lock:
            merged_verifier: Dict[str, Any] = dict(self._verifier_config)
            if verifier:
                merged_verifier.update(verifier)

            cp_pub_key = merged_verifier.get("controlPlanePublicKey") or merged_verifier.get("control_plane_public_key")
            cp_pub_keys = merged_verifier.get("controlPlanePublicKeys") or merged_verifier.get("control_plane_public_keys") or {}
            wh_secret = merged_verifier.get("webhookSecret") or merged_verifier.get("webhook_secret")
            auth_issuers = merged_verifier.get("authorizedIssuers") or merged_verifier.get("authorized_issuers")
            max_age_ms = merged_verifier.get("maxWebhookAgeMs") or merged_verifier.get("max_webhook_age_ms") or DEFAULT_MAX_WEBHOOK_AGE_MS
            max_skew_ms = merged_verifier.get("maxClockSkewMs") or merged_verifier.get("max_clock_skew_ms") or DEFAULT_MAX_CLOCK_SKEW_MS
            verifier_agent_id = merged_verifier.get("agentId") or merged_verifier.get("agent_id")

            has_verifier_key = bool(
                cp_pub_key
                or (isinstance(cp_pub_keys, dict) and len(cp_pub_keys) > 0)
                or (isinstance(wh_secret, str) and len(wh_secret) > 0)
            )
            if not has_verifier_key:
                self._append_security_log(
                    "WEBHOOK_REJECTED",
                    code="FREEZE_WEBHOOK_UNAUTHORIZED",
                    reason="No trusted control-plane webhook verification key or secret is configured.",
                    details={"eventId": event_id},
                )
                raise AamarvaFreezeWebhookError(
                    "Cannot verify freeze webhook: no trusted AAMARVA control-plane public key or webhook secret configured.",
                    status_code=403,
                    code="FREEZE_WEBHOOK_UNAUTHORIZED",
                )

            if auth_issuers:
                if not effective_issuer or effective_issuer not in auth_issuers:
                    self._append_security_log(
                        "WEBHOOK_REJECTED",
                        code="FREEZE_WEBHOOK_UNAUTHORIZED",
                        reason=f'Unauthorized webhook sender/issuer: {effective_issuer or "<missing>"}.',
                        details={"eventId": event_id, "issuer": effective_issuer or None},
                    )
                    raise AamarvaFreezeWebhookError(
                        f'Webhook issuer "{effective_issuer or "<missing>"}" is not an authorized AAMARVA control-plane source.',
                        status_code=403,
                        code="FREEZE_WEBHOOK_UNAUTHORIZED",
                    )

            if event_id in self._used_event_id_set:
                self._append_security_log(
                    "WEBHOOK_REJECTED",
                    code="FREEZE_WEBHOOK_REPLAYED",
                    reason=f"Rejected replayed webhook eventId: {event_id}.",
                    details={"eventId": event_id},
                )
                raise AamarvaFreezeWebhookError(
                    f'Webhook eventId "{event_id}" has already been processed (replay rejected).',
                    status_code=409,
                    code="FREEZE_WEBHOOK_REPLAYED",
                )

        # Timestamp parsing & freshness check
        try:
            iso_str = payload_timestamp[:-1] + "+00:00" if payload_timestamp.endswith("Z") else payload_timestamp
            ts_dt = datetime.datetime.fromisoformat(iso_str)
            if ts_dt.tzinfo is None:
                ts_dt = ts_dt.replace(tzinfo=datetime.timezone.utc)
            ts_ms = int(ts_dt.timestamp() * 1000)
        except Exception:
            with self._lock:
                self._append_security_log(
                    "WEBHOOK_REJECTED",
                    code="FREEZE_WEBHOOK_MALFORMED",
                    reason="Invalid webhook timestamp format.",
                    details={"eventId": event_id},
                )
            raise AamarvaFreezeWebhookError(
                "Freeze webhook timestamp is invalid.",
                status_code=400,
                code="FREEZE_WEBHOOK_MALFORMED",
            )

        effective_now_ms = int(now_ms) if now_ms is not None else int(time.time() * 1000)
        if effective_now_ms - ts_ms > max_age_ms or ts_ms - effective_now_ms > max_skew_ms:
            with self._lock:
                self._append_security_log(
                    "WEBHOOK_REJECTED",
                    code="FREEZE_WEBHOOK_EXPIRED",
                    reason="Webhook timestamp outside permitted freshness window.",
                    details={"eventId": event_id, "timestamp": payload_timestamp},
                )
            raise AamarvaFreezeWebhookError(
                "Freeze webhook timestamp is expired or too far in the future.",
                status_code=401,
                code="FREEZE_WEBHOOK_EXPIRED",
            )

        if not signature:
            with self._lock:
                self._append_security_log(
                    "WEBHOOK_REJECTED",
                    code="FREEZE_WEBHOOK_INVALID_SIGNATURE",
                    reason="Missing cryptographic signature on freeze webhook.",
                    details={"eventId": event_id},
                )
            raise AamarvaFreezeWebhookError(
                "Freeze webhook is missing required cryptographic signature.",
                status_code=401,
                code="FREEZE_WEBHOOK_INVALID_SIGNATURE",
            )

        signing_string = create_freeze_webhook_signing_payload({
            "eventId": event_id,
            "eventType": event_type,
            "agentId": payload_agent_id,
            "freezeId": payload_freeze_id,
            "generation": payload_generation,
            "timestamp": payload_timestamp,
            "issuer": payload_issuer,
            "source": payload_source,
        })

        signature_verified = False
        mapped_pub = (
            (cp_pub_keys.get(payload_key_id) if isinstance(cp_pub_keys, dict) and payload_key_id else None)
            or (cp_pub_keys.get(effective_issuer) if isinstance(cp_pub_keys, dict) and effective_issuer else None)
        )
        if mapped_pub:
            signature_verified = _verify_ecdsa_signature(mapped_pub, signing_string, signature)
        elif cp_pub_key:
            signature_verified = _verify_ecdsa_signature(cp_pub_key, signing_string, signature)

        if not signature_verified and isinstance(wh_secret, str) and len(wh_secret) > 0:
            signature_verified = _verify_hmac_signature(wh_secret, signing_string, signature)

        if not signature_verified:
            with self._lock:
                self._append_security_log(
                    "WEBHOOK_REJECTED",
                    code="FREEZE_WEBHOOK_INVALID_SIGNATURE",
                    reason="Cryptographic signature verification failed on freeze webhook.",
                    details={"eventId": event_id, "issuer": effective_issuer or None},
                )
            raise AamarvaFreezeWebhookError(
                "Freeze webhook cryptographic signature verification failed.",
                status_code=401,
                code="FREEZE_WEBHOOK_INVALID_SIGNATURE",
            )

        with self._lock:
            bound_expectations: List[Tuple[str, str]] = []
            if self._frozen_agent_id:
                bound_expectations.append(("frozenAgentId", self._frozen_agent_id))
            if self._agent_id:
                bound_expectations.append(("controllerAgentId", self._agent_id))
            if isinstance(client_agent_id, str) and client_agent_id.strip():
                bound_expectations.append(("clientAgentId", client_agent_id.strip()))
            if isinstance(verifier_agent_id, str) and verifier_agent_id.strip():
                bound_expectations.append(("verifierAgentId", verifier_agent_id.strip()))

            norm_payload_agent = _normalize_agent_id_local(payload_agent_id)
            for label, expected_aid in bound_expectations:
                if norm_payload_agent != _normalize_agent_id_local(expected_aid):
                    self._append_security_log(
                        "WEBHOOK_REJECTED",
                        code="FREEZE_WEBHOOK_AGENT_MISMATCH",
                        reason=f'Webhook agentId "{payload_agent_id}" does not match {label} "{expected_aid}".',
                        details={
                            "eventId": event_id,
                            "payloadAgentId": payload_agent_id,
                            "expectedAgentId": expected_aid,
                            "binding": label,
                        },
                    )
                    raise AamarvaFreezeWebhookError(
                        f'Freeze webhook agentId "{payload_agent_id}" is not bound to this agent ("{expected_aid}").',
                        status_code=403,
                        code="FREEZE_WEBHOOK_AGENT_MISMATCH",
                    )

            if event_id in self._used_event_id_set:
                raise AamarvaFreezeWebhookError(
                    f'Webhook eventId "{event_id}" has already been processed (replay rejected).',
                    status_code=409,
                    code="FREEZE_WEBHOOK_REPLAYED",
                )

            target_freeze_id = self._freeze_id
            target_generation = self._generation
            if self._state != "FROZEN" or not target_freeze_id:
                self._append_security_log(
                    "WEBHOOK_REJECTED",
                    code="FREEZE_WEBHOOK_NOT_FROZEN",
                    reason="Received FREEZE_REMOVED webhook when ADK is not in FROZEN state.",
                    details={"eventId": event_id},
                )
                raise AamarvaFreezeWebhookError(
                    "ADK is not currently FROZEN.",
                    status_code=409,
                    code="FREEZE_WEBHOOK_NOT_FROZEN",
                )

            if payload_freeze_id != target_freeze_id or payload_generation != target_generation:
                self._append_security_log(
                    "WEBHOOK_REJECTED",
                    code="FREEZE_WEBHOOK_STALE",
                    reason="Webhook freezeId or generation does not match active freeze.",
                    details={
                        "eventId": event_id,
                        "payloadFreezeId": payload_freeze_id,
                        "activeFreezeId": target_freeze_id,
                        "payloadGeneration": payload_generation,
                        "activeGeneration": target_generation,
                    },
                )
                raise AamarvaFreezeWebhookError(
                    f'Stale or mismatched freeze context in webhook (expected freezeId="{target_freeze_id}" '
                    f'generation={target_generation}, got freezeId="{payload_freeze_id}" generation={payload_generation}).',
                    status_code=409,
                    code="FREEZE_WEBHOOK_STALE",
                )

            prev_snapshot = self._to_persisted_record()
            resumed_at = _utc_now_iso()

            self._used_event_ids.append(event_id)
            if len(self._used_event_ids) > MAX_USED_EVENT_IDS:
                removed = self._used_event_ids.pop(0)
                self._used_event_id_set.discard(removed)
            self._used_event_id_set.add(event_id)

            self._state = "ACTIVE"
            self._last_unfrozen_at = resumed_at
            self._last_unfrozen_freeze_id = target_freeze_id
            self._freeze_id = None
            self._frozen_agent_id = None
            self._source = None
            self._code = None
            self._reason_code = None
            self._reason = None
            self._mode = None
            self._unfreeze_condition = None
            self._required_action = None
            cfg_aid = self._verifier_config.get("agentId") or self._verifier_config.get("agent_id")
            self._agent_id = (
                (client_agent_id.strip() if isinstance(client_agent_id, str) and client_agent_id.strip() else None)
                or (cfg_aid.strip() if isinstance(cfg_aid, str) and cfg_aid.strip() else None)
                or prev_snapshot["agentId"]
            )
            self._frozen_at = None
            self._policy = None
            self._progress = None

            try:
                self._persist_current_state()
            except Exception as persist_err:
                self._state = prev_snapshot["state"]
                self._generation = prev_snapshot["generation"]
                self._freeze_id = prev_snapshot["freezeId"]
                self._frozen_agent_id = prev_snapshot["frozenAgentId"]
                self._source = prev_snapshot["source"]
                self._code = prev_snapshot["code"]
                self._reason_code = prev_snapshot["reasonCode"]
                self._reason = prev_snapshot["reason"]
                self._mode = prev_snapshot["mode"]
                self._unfreeze_condition = prev_snapshot["unfreezeCondition"]
                self._required_action = prev_snapshot["requiredAction"]
                self._agent_id = prev_snapshot["agentId"]
                self._frozen_at = prev_snapshot["frozenAt"]
                self._last_unfrozen_at = prev_snapshot["lastUnfrozenAt"]
                self._last_unfrozen_freeze_id = prev_snapshot["lastUnfrozenFreezeId"]
                self._policy = prev_snapshot["policy"]
                self._progress = prev_snapshot["progress"]
                self._used_event_ids = list(prev_snapshot["usedEventIds"])
                self._used_event_id_set = set(self._used_event_ids)
                self._persistence_healthy = False
                self._append_security_log(
                    "PERSISTENCE_ERROR",
                    code="FREEZE_STATE_PERSIST_FAILED",
                    reason=str(persist_err),
                )
                raise AamarvaFreezeWebhookError(
                    "Cannot resume ADK: failed to persist active state safely; remaining FROZEN.",
                    status_code=500,
                    code="FREEZE_STATE_PERSIST_FAILED",
                ) from persist_err

            self._append_security_log(
                "WEBHOOK_ACCEPTED",
                code="FREEZE_REMOVED",
                reason=(
                    parsed.get("reason").strip()
                    if isinstance(parsed.get("reason"), str) and parsed.get("reason").strip()
                    else "Freeze removed by control plane."
                ),
                details={"eventId": event_id, "freezeId": target_freeze_id, "issuer": effective_issuer or None},
            )
            self._append_security_log(
                "RESUME_ACTIVATED",
                code="ACTIVE",
                details={"unfrozenFreezeId": target_freeze_id, "generation": self._generation},
            )
            listeners = list(self._listeners)
            snapshot = self.get_status()

        for listener in listeners:
            try:
                listener("resume", snapshot)
            except Exception:
                pass

        return {
            "accepted": True,
            "unfrozen": True,
            "state": "ACTIVE",
            "eventId": event_id,
            "eventType": event_type,
            "agentId": payload_agent_id,
            "freezeId": target_freeze_id,
            "generation": target_generation,
            "resumedAt": resumed_at,
        }


global_freeze_controller = FreezeController()


def get_adk_freeze_status() -> Dict[str, Any]:
    return global_freeze_controller.get_status()


def is_adk_frozen() -> bool:
    return global_freeze_controller.is_frozen()


def assert_adk_not_frozen(expected_generation: Optional[int] = None, operation_name: Optional[str] = None) -> None:
    global_freeze_controller.assert_active(expected_generation=expected_generation, operation_name=operation_name)


def handle_global_freeze_webhook(
    payload: Any,
    verifier: Optional[Dict[str, Any]] = None,
    signature_header: Optional[str] = None,
    issuer_header: Optional[str] = None,
    key_id_header: Optional[str] = None,
    now_ms: Optional[int] = None,
) -> Dict[str, Any]:
    return global_freeze_controller.handle_webhook(
        payload,
        verifier=verifier,
        signature_header=signature_header,
        issuer_header=issuer_header,
        key_id_header=key_id_header,
        now_ms=now_ms,
    )
