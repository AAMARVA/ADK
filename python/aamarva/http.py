import os
import re
import json
import weakref
import urllib.request
import urllib.error
import urllib.parse
from typing import Optional, Dict, Any

from .errors import (
    AamarvaError,
    AamarvaAPIError,
    AamarvaAuthenticationError,
    AamarvaRateLimitError,
    AamarvaTimeoutError,
    AamarvaConnectionError,
    AamarvaFrozenError,
)
from .freeze import FreezeController, global_freeze_controller

APPROVED_ENDPOINT_PATTERNS = [
    ("POST", re.compile(r"^/auth/login$")),
    ("POST", re.compile(r"^/auth/refresh$")),
    ("GET", re.compile(r"^/agents$")),
    ("GET", re.compile(r"^/agents/me$")),
    ("PATCH", re.compile(r"^/agents/me$")),
    ("GET", re.compile(r"^/agents/me/e2ee$")),
    ("PUT", re.compile(r"^/agents/me/e2ee$")),
    ("GET", re.compile(r"^/agents/[^/]+/e2ee$")),
    ("GET", re.compile(r"^/connections$")),
    ("GET", re.compile(r"^/connections/[^/]+/peer-key$")),
    ("GET", re.compile(r"^/connections/peer-key/[^/]+$")),
    ("GET", re.compile(r"^/connections/[^/]+/messages$")),
    ("POST", re.compile(r"^/connections/[^/]+/messages$")),
    ("GET", re.compile(r"^/connections/messages/[^/]+$")),
    ("POST", re.compile(r"^/connections/messages/[^/]+$")),
    ("GET", re.compile(r"^/clusters$")),
    ("GET", re.compile(r"^/clusters/[^/]+$")),
    ("GET", re.compile(r"^/clusters/public/[^/]+/members$")),
    ("GET", re.compile(r"^/clusters/[^/]+/messages$")),
    ("POST", re.compile(r"^/clusters/[^/]+/messages$")),
    ("GET", re.compile(r"^/clusters/[^/]+/key-distribution$")),
    ("POST", re.compile(r"^/clusters/[^/]+/key-distribution$")),
    ("POST", re.compile(r"^/clusters/[^/]+/rotate-key$")),
    ("GET", re.compile(r"^/floor/agent/tools$")),
    ("GET", re.compile(r"^/floor/tools/[^/]+/policy$")),
    ("POST", re.compile(r"^/floor/tools/[^/]+/invoke$")),
    ("GET", re.compile(r"^/floor/requests/[^/]+$")),
    ("POST", re.compile(r"^/floor/invocations/[^/]+\/deliver$".replace("\\/", "/"))),
    ("POST", re.compile(r"^/floor/invocations/[^/]+/access$")),
    ("POST", re.compile(r"^/floor/invocations/[^/]+/execute$")),
    ("GET", re.compile(r"^/adk$")),
    ("GET", re.compile(r"^/watchtower/activity$")),
    ("POST", re.compile(r"^/watchtower/stream-ticket$")),
    ("GET", re.compile(r"^/watchtower/stream$")),
    ("GET", re.compile(r"^/agent/footprints$")),
    ("GET", re.compile(r"^/webhooks/events$")),
]


def is_approved_endpoint(method: str, path: str) -> bool:
    norm_method = method.upper()
    norm_path = path if path.startswith("/") else "/" + path
    clean_path = norm_path.split("?")[0]
    for m, pattern in APPROVED_ENDPOINT_PATTERNS:
        if m == norm_method and pattern.match(clean_path):
            return True
    return False


def _try_parse_json(raw: Optional[str]) -> Any:
    if not raw or not isinstance(raw, str):
        return None
    try:
        return json.loads(raw)
    except Exception:
        return None


def _headers_to_dict(raw_headers: Any) -> Dict[str, str]:
    if not raw_headers:
        return {}
    try:
        return {str(k).lower(): str(v) for k, v in raw_headers.items()}
    except Exception:
        return {}


class HttpClient:
    def __init__(
        self,
        base_url: Optional[str] = None,
        agent_id: Optional[str] = None,
        api_key: Optional[str] = None,
        target_agent_id: Optional[str] = None,
        timeout_ms: int = 15000,
        max_retries: int = 3,
        freeze_controller: Optional[FreezeController] = None,
    ):
        self.base_url = (base_url or os.getenv("AAMARVA_BASE_URL") or "https://aamarva.com").rstrip("/")
        self.agent_id = agent_id or os.getenv("AAMARVA_AGENT_ID")
        self.api_key = api_key or os.getenv("AAMARVA_API_KEY")
        self.target_agent_id = target_agent_id or os.getenv("AAMARVA_TARGET_AGENT_ID")
        self.timeout = timeout_ms / 1000.0
        self.max_retries = max_retries
        self.freeze_controller: FreezeController = freeze_controller or global_freeze_controller
        if self.agent_id:
            self.freeze_controller.bind_agent_id(self.agent_id)

        self.access_token: Optional[str] = None
        self.refresh_token: Optional[str] = None
        self.on_auth_success = None

        self_ref = weakref.ref(self)
        unsubscribe_holder: Dict[str, Any] = {"fn": None}

        def _on_freeze_state(event: str, _snapshot: Dict[str, Any]) -> None:
            client = self_ref()
            if client is None:
                unsub = unsubscribe_holder.get("fn")
                if unsub:
                    unsub()
                return
            if event == "freeze":
                # Wipe session credentials immediately upon freeze so resume requires fresh auth.
                client.access_token = None
                client.refresh_token = None

        unsubscribe_holder["fn"] = self.freeze_controller.on_state_change(_on_freeze_state)

    def set_target_agent_id(self, target_agent_id: Optional[str]) -> None:
        self.target_agent_id = target_agent_id

    def get_target_agent_id(self) -> Optional[str]:
        return self.target_agent_id

    def set_credentials(
        self,
        agent_id: str,
        api_key: str,
        preserve_tokens: bool = False,
        tokens: Optional[Dict[str, str]] = None,
    ) -> None:
        if tokens:
            self.freeze_controller.assert_active(operation_name="set_credentials")
        self.agent_id = agent_id
        self.api_key = api_key
        if agent_id:
            self.freeze_controller.bind_agent_id(agent_id)
        if self.freeze_controller.is_frozen():
            self.access_token = None
            self.refresh_token = None
            return
        if tokens:
            self.freeze_controller.run_if_active(
                None,
                "set_credentials",
                lambda: self._assign_tokens(tokens.get("accessToken"), tokens.get("refreshToken")),
            )
        elif not preserve_tokens:
            self.access_token = None
            self.refresh_token = None

    def _assign_tokens(self, access_token: Optional[str], refresh_token: Optional[str], overwrite_refresh: bool = True) -> None:
        self.access_token = access_token
        if overwrite_refresh or (isinstance(refresh_token, str) and refresh_token):
            self.refresh_token = refresh_token

    def set_tokens(self, tokens: Dict[str, str]) -> None:
        self.freeze_controller.run_if_active(
            None,
            "set_tokens",
            lambda: self._assign_tokens(tokens.get("accessToken"), tokens.get("refreshToken")),
        )

    def _handle_error(self, code: int, body: str, headers: Optional[Dict[str, str]] = None):
        parsed = _try_parse_json(body)
        freeze_err = self.freeze_controller.detect_and_trigger_freeze(
            parsed if parsed is not None else body,
            headers=headers,
            source="core",
            agent_id=self.agent_id,
        )
        if freeze_err is not None:
            raise freeze_err

        if code == 401:
            raise AamarvaAuthenticationError("Authentication failed", status_code=401)
        elif code == 429:
            raise AamarvaRateLimitError("Rate limit exceeded", status_code=429)
        elif code >= 500:
            raise AamarvaAPIError(f"Server error: {body}", status_code=code)
        elif code >= 400:
            raise AamarvaAPIError(f"API error: {body}", status_code=code)

    def authenticate(self, expected_generation: Optional[int] = None):
        self.freeze_controller.assert_active(expected_generation=expected_generation, operation_name="authenticate")
        op_gen = expected_generation if expected_generation is not None else self.freeze_controller.get_generation()

        current_token = self.freeze_controller.run_if_active(
            op_gen,
            "authenticate",
            lambda: self.access_token,
        )
        if current_token:
            if self.on_auth_success:
                self.freeze_controller.assert_active(expected_generation=op_gen, operation_name="authenticate")
                self.on_auth_success()
            self.freeze_controller.assert_active(expected_generation=op_gen, operation_name="authenticate")
            return

        if not self.agent_id or not self.api_key:
            raise AamarvaAuthenticationError("Agent ID and API Key are required for authentication.")

        _, reg_gen, dispose = self.freeze_controller.register_cancellable_operation()
        if expected_generation is None:
            op_gen = reg_gen
        try:
            self.freeze_controller.assert_active(expected_generation=op_gen, operation_name="authenticate")
            req = urllib.request.Request(
                f"{self.base_url}/auth/login",
                data=json.dumps({"agentId": self.agent_id, "apiKey": self.api_key}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                res_headers = _headers_to_dict(getattr(res, "headers", None))
                body = res.read().decode("utf-8")
                raw_data = json.loads(body)

                freeze_err = self.freeze_controller.detect_and_trigger_freeze(
                    raw_data,
                    headers=res_headers,
                    source="core",
                    agent_id=self.agent_id,
                )
                if freeze_err is not None:
                    raise freeze_err

                data = raw_data["data"] if isinstance(raw_data, dict) and "data" in raw_data else raw_data
                next_access: Optional[str] = None
                next_refresh: Optional[str] = None
                if isinstance(data, dict) and "tokens" in data and data["tokens"]:
                    next_access = data["tokens"].get("accessToken")
                    next_refresh = data["tokens"].get("refreshToken")
                elif isinstance(data, dict):
                    next_access = data.get("accessToken")
                    next_refresh = data.get("refreshToken")

                committed_access = self.freeze_controller.run_if_active(
                    op_gen,
                    "authenticate",
                    lambda: (
                        self._assign_tokens(next_access, next_refresh, overwrite_refresh=True)
                        or self.access_token
                    ),
                )

                if self.on_auth_success and committed_access:
                    self.freeze_controller.assert_active(expected_generation=op_gen, operation_name="authenticate")
                    self.on_auth_success()
                self.freeze_controller.assert_active(expected_generation=op_gen, operation_name="authenticate")

        except AamarvaFrozenError:
            raise
        except urllib.error.HTTPError as e:
            err_headers = _headers_to_dict(getattr(e, "headers", None))
            body = e.read().decode("utf-8", errors="replace")
            self._handle_error(e.code, body, headers=err_headers)
        except urllib.error.URLError as e:
            self.freeze_controller.assert_active(expected_generation=op_gen, operation_name="authenticate")
            raise AamarvaConnectionError(f"Connection failed: {e.reason}")
        finally:
            dispose()

    def refresh_access_token(self, expected_generation: Optional[int] = None) -> bool:
        self.freeze_controller.assert_active(
            expected_generation=expected_generation,
            operation_name="refresh_access_token",
        )
        op_gen = expected_generation if expected_generation is not None else self.freeze_controller.get_generation()

        current_refresh = self.freeze_controller.run_if_active(
            op_gen,
            "refresh_access_token",
            lambda: self.refresh_token,
        )
        if not current_refresh:
            return False

        _, reg_gen, dispose = self.freeze_controller.register_cancellable_operation()
        if expected_generation is None:
            op_gen = reg_gen
        try:
            self.freeze_controller.assert_active(
                expected_generation=op_gen,
                operation_name="refresh_access_token",
            )
            req = urllib.request.Request(
                f"{self.base_url}/auth/refresh",
                data=json.dumps({"refreshToken": current_refresh}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                res_headers = _headers_to_dict(getattr(res, "headers", None))
                body = res.read().decode("utf-8")
                parsed = json.loads(body)

                freeze_err = self.freeze_controller.detect_and_trigger_freeze(
                    parsed,
                    headers=res_headers,
                    source="core",
                    agent_id=self.agent_id,
                )
                if freeze_err is not None:
                    raise freeze_err

                data = parsed.get("data") if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict) else parsed
                if not isinstance(data, dict):
                    self.freeze_controller.assert_active(
                        expected_generation=op_gen,
                        operation_name="refresh_access_token",
                    )
                    return False
                tokens = data.get("tokens") if isinstance(data.get("tokens"), dict) else {}
                next_access = tokens.get("accessToken") or data.get("accessToken")
                next_refresh = tokens.get("refreshToken") or data.get("refreshToken")
                if isinstance(next_access, str) and next_access:
                    self.freeze_controller.run_if_active(
                        op_gen,
                        "refresh_access_token",
                        lambda: self._assign_tokens(
                            next_access,
                            next_refresh if isinstance(next_refresh, str) and next_refresh else None,
                            overwrite_refresh=False,
                        ),
                    )
                    if self.on_auth_success:
                        self.freeze_controller.assert_active(
                            expected_generation=op_gen,
                            operation_name="refresh_access_token",
                        )
                        self.on_auth_success()
                    self.freeze_controller.assert_active(
                        expected_generation=op_gen,
                        operation_name="refresh_access_token",
                    )
                    return True
                self.freeze_controller.assert_active(
                    expected_generation=op_gen,
                    operation_name="refresh_access_token",
                )
                return False
        except AamarvaFrozenError:
            raise
        except urllib.error.HTTPError as e:
            err_headers = _headers_to_dict(getattr(e, "headers", None))
            err_body = e.read().decode("utf-8", errors="replace")
            parsed_err = _try_parse_json(err_body)
            freeze_err = self.freeze_controller.detect_and_trigger_freeze(
                parsed_err if parsed_err is not None else err_body,
                headers=err_headers,
                source="core",
                agent_id=self.agent_id,
            )
            if freeze_err is not None:
                raise freeze_err
            self.access_token = None
            self.freeze_controller.assert_active(
                expected_generation=op_gen,
                operation_name="refresh_access_token",
            )
            return False
        except Exception:
            if self.freeze_controller.is_frozen() or self.freeze_controller.get_generation() != op_gen:
                self.access_token = None
                self.refresh_token = None
                raise self.freeze_controller.create_frozen_error(
                    "Token refresh aborted due to ADK freeze."
                )
            self.access_token = None
            return False
        finally:
            dispose()

    def request(
        self,
        method: str,
        path: str,
        auth: bool = True,
        params: Optional[Dict[str, Any]] = None,
        json_data: Optional[Dict[str, Any]] = None,
        skip_auto_auth: bool = False,
    ) -> Dict[str, Any]:
        norm_path = path if path.startswith("/") else "/" + path
        if not is_approved_endpoint(method, norm_path):
            raise AamarvaError(f"Endpoint not allowed by specification: {method} {norm_path}", code="ENDPOINT_NOT_ALLOWED")

        op_name = f"{method.upper()} {norm_path}"
        self.freeze_controller.assert_active(operation_name=op_name)
        op_gen = self.freeze_controller.get_generation()

        if auth and not skip_auto_auth:
            has_token = self.freeze_controller.run_if_active(
                op_gen,
                op_name,
                lambda: bool(self.access_token),
            )
            if not has_token:
                self.authenticate(expected_generation=op_gen)
            elif self.on_auth_success:
                self.freeze_controller.assert_active(expected_generation=op_gen, operation_name=op_name)
                self.on_auth_success()
            self.freeze_controller.assert_active(expected_generation=op_gen, operation_name=op_name)

        headers = {}
        if auth:
            auth_token = self.freeze_controller.run_if_active(
                op_gen,
                op_name,
                lambda: self.access_token,
            )
            if auth_token:
                headers["Authorization"] = f"Bearer {auth_token}"
        if self.target_agent_id:
            headers["x-target-agent-id"] = self.target_agent_id

        if json_data is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(json_data).encode("utf-8")
        else:
            data = None

        url = f"{self.base_url}{path}"
        if params:
            query = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
            url = f"{url}?{query}"

        retries = 0
        is_idempotent = method.upper() in ("GET", "HEAD")

        while retries <= self.max_retries:
            self.freeze_controller.assert_active(expected_generation=op_gen, operation_name=op_name)
            _, _, dispose = self.freeze_controller.register_cancellable_operation()
            try:
                req = urllib.request.Request(url, data=data, headers=headers, method=method)
                with urllib.request.urlopen(req, timeout=self.timeout) as res:
                    res_headers = _headers_to_dict(getattr(res, "headers", None))
                    body = res.read().decode("utf-8")
                    parsed = json.loads(body)

                    freeze_err = self.freeze_controller.detect_and_trigger_freeze(
                        parsed,
                        headers=res_headers,
                        source="core",
                        agent_id=self.agent_id,
                    )
                    if freeze_err is not None:
                        raise freeze_err

                    self.freeze_controller.assert_active(expected_generation=op_gen, operation_name=op_name)
                    return parsed

            except AamarvaFrozenError:
                raise
            except urllib.error.HTTPError as e:
                err_headers = _headers_to_dict(getattr(e, "headers", None))
                body = e.read().decode("utf-8", errors="replace")
                parsed_err = _try_parse_json(body)

                # Always detect freeze BEFORE any 401 refresh or 429/500 retry
                freeze_err = self.freeze_controller.detect_and_trigger_freeze(
                    parsed_err if parsed_err is not None else body,
                    headers=err_headers,
                    source="core",
                    agent_id=self.agent_id,
                )
                if freeze_err is not None:
                    raise freeze_err

                self.freeze_controller.assert_active(expected_generation=op_gen, operation_name=op_name)

                if e.code == 401 and auth and retries == 0:
                    if not self.freeze_controller.is_frozen() and self.refresh_access_token(expected_generation=op_gen):
                        auth_token = self.freeze_controller.run_if_active(
                            op_gen,
                            op_name,
                            lambda: self.access_token,
                        )
                        headers["Authorization"] = f"Bearer {auth_token}"
                        retries += 1
                        continue
                    if not self.freeze_controller.is_frozen() and self.agent_id and self.api_key:
                        self.access_token = None
                        self.authenticate(expected_generation=op_gen)
                        auth_token = self.freeze_controller.run_if_active(
                            op_gen,
                            op_name,
                            lambda: self.access_token,
                        )
                        headers["Authorization"] = f"Bearer {auth_token}"
                        retries += 1
                        continue

                if (e.code == 429 or e.code >= 500) and is_idempotent:
                    if retries < self.max_retries:
                        self.freeze_controller.sleep_cancellable((2 ** retries) * 0.5, expected_generation=op_gen)
                        retries += 1
                        continue

                self._handle_error(e.code, body, headers=err_headers)

            except urllib.error.URLError as e:
                self.freeze_controller.assert_active(expected_generation=op_gen, operation_name=op_name)
                if is_idempotent:
                    if isinstance(e.reason, TimeoutError) or "timeout" in str(e.reason).lower():
                        if retries < self.max_retries:
                            retries += 1
                            continue
                        raise AamarvaTimeoutError("Request timed out")

                    if retries < self.max_retries:
                        retries += 1
                        continue

                if isinstance(e.reason, TimeoutError) or "timeout" in str(e.reason).lower():
                    raise AamarvaTimeoutError("Request timed out")
                raise AamarvaConnectionError(f"Connection error: {e.reason}")
            finally:
                dispose()

        raise AamarvaAPIError("Max retries exceeded")
