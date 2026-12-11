from typing import Optional, Dict, Any, Mapping

EXPLICIT_FREEZE_CODES = frozenset({
    "ACCOUNT_FROZEN",
    "AGENT_FROZEN",
    "GATEWAY_FROZEN",
    "EXECUTION_FROZEN",
    "FLEET_FROZEN",
    "ADK_FROZEN",
    "WORKSPACE_FROZEN",
    "SYSTEM_FROZEN",
})


class AamarvaError(Exception):
    def __init__(self, message: str, code: str = "AAMARVA_ERROR", status_code: Optional[int] = None, hint: Optional[str] = None, details: object = None):
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.hint = hint
        self.details = details

    def __str__(self):
        res = f"{self.__class__.__name__} [{self.code}]: {self.message}"
        if self.status_code:
            res += f" (HTTP {self.status_code})"
        if self.hint:
            res += f"\nHint: {self.hint}"
        return res


class AamarvaAPIError(AamarvaError):
    def __init__(self, message: str, status_code: Optional[int] = None, code: str = "API_ERROR", hint: Optional[str] = None, details: object = None):
        super().__init__(message, code=code, status_code=status_code, hint=hint, details=details)


class AamarvaAuthenticationError(AamarvaAPIError):
    def __init__(self, message: str = "Authentication failed.", status_code: int = 401, code: str = "AUTH_INVALID"):
        super().__init__(message, status_code=status_code, code=code)


class AamarvaRateLimitError(AamarvaAPIError):
    def __init__(self, message: str = "Rate limit exceeded.", status_code: int = 429, code: str = "RATE_LIMIT_EXCEEDED"):
        super().__init__(message, status_code=status_code, code=code)


class AamarvaTimeoutError(AamarvaError):
    def __init__(self, message: str = "Request timed out.", code: str = "TIMEOUT"):
        super().__init__(message, code=code)


class AamarvaValidationError(AamarvaError):
    def __init__(self, message: str = "Validation failed.", code: str = "VALIDATION_FAILED"):
        super().__init__(message, code=code, status_code=400)


class AamarvaConnectionError(AamarvaError):
    def __init__(self, message: str = "Connection error.", code: str = "CONNECTION_ERROR"):
        super().__init__(message, code=code)


class AamarvaFrozenError(AamarvaError):
    def __init__(
        self,
        message: str = "AAMARVA ADK is FROZEN. All ADK operations are suspended until an authenticated FREEZE_REMOVED webhook is received.",
        status_code: int = 423,
        code: str = "ACCOUNT_FROZEN",
        hint: Optional[str] = None,
        details: object = None,
        freeze_id: Optional[str] = None,
        generation: Optional[int] = None,
        reason_code: Optional[str] = None,
        mode: Optional[str] = None,
        source: Optional[str] = None,
        frozen_at: Optional[str] = None,
        signal: Optional[Dict[str, Any]] = None,
    ):
        sig = signal if isinstance(signal, dict) else {}
        sig_policy = sig.get("policy") if isinstance(sig.get("policy"), dict) else {}
        resolved_hint = hint or (
            "Wait for the AAMARVA control-plane authenticated FREEZE_REMOVED webhook notification; "
            "elapsed time alone never lifts an ADK freeze."
        )
        super().__init__(
            message,
            code=code or "ACCOUNT_FROZEN",
            status_code=status_code if status_code is not None else 423,
            hint=resolved_hint,
            details=details,
        )
        self.freeze_id = freeze_id or sig.get("freezeId")
        self.generation = generation
        self.reason_code = reason_code or sig.get("reasonCode")
        self.mode = mode or sig_policy.get("mode")
        self.source = source or sig.get("source")
        self.frozen_at = frozen_at or sig_policy.get("frozenAt")
        self.signal = signal


class AamarvaFreezeWebhookError(AamarvaError):
    def __init__(
        self,
        message: str = "Freeze webhook validation failed.",
        status_code: int = 400,
        code: str = "FREEZE_WEBHOOK_REJECTED",
        hint: Optional[str] = None,
        details: object = None,
    ):
        resolved_hint = hint or (
            "Ensure the webhook is an authenticated FREEZE_REMOVED control-plane event "
            "bound to this agent and active freeze."
        )
        super().__init__(
            message,
            code=code or "FREEZE_WEBHOOK_REJECTED",
            status_code=status_code if status_code is not None else 400,
            hint=resolved_hint,
            details=details,
        )


def _read_header(headers: Optional[Mapping[str, Any]], name: str) -> Optional[str]:
    if not headers:
        return None
    target = name.lower()
    for k, v in headers.items():
        if isinstance(k, str) and k.lower() == target and isinstance(v, str):
            return v
    return None


def detect_freeze_signal(
    payload: Any,
    headers: Optional[Mapping[str, Any]] = None,
    source: str = "core",
    agent_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Central protocol freeze signal detector.
    Returns normalized freeze signal dict only when an unambiguous freeze condition is present.
    Ordinary 401/403/429/500/timeout/network errors without explicit freeze markers return None.
    """
    default_source = source or "core"
    header_flag = _read_header(headers, "x-aamarva-freeze") or _read_header(headers, "x-aamarva-frozen")
    header_frozen = isinstance(header_flag, str) and header_flag.strip().lower() in ("true", "1", "frozen", "active")

    root = payload if isinstance(payload, dict) else None
    root_data = root.get("data") if root and isinstance(root.get("data"), dict) else None
    root_error = root.get("error") if root and isinstance(root.get("error"), dict) else None
    data_error = root_data.get("error") if root_data and isinstance(root_data.get("error"), dict) else None
    error_data = root_error.get("data") if root_error and isinstance(root_error.get("data"), dict) else None
    root_result = root.get("result") if root and isinstance(root.get("result"), dict) else None

    candidates = [c for c in (root, root_error, error_data, root_data, data_error, root_result) if isinstance(c, dict)]

    code: Optional[str] = None
    reason_code: Optional[str] = None
    reason: Optional[str] = None
    unfreeze_condition: Optional[str] = None
    required_action: Optional[str] = None
    resolved_agent_id: Optional[str] = agent_id
    freeze_id: Optional[str] = None
    policy_obj: Optional[Dict[str, Any]] = None
    progress_obj: Optional[Dict[str, Any]] = None
    explicit_flag = False

    for obj in candidates:
        raw_code = obj.get("code")
        if not code and isinstance(raw_code, str) and raw_code.strip():
            cand_code = raw_code.strip().upper()
            if cand_code in EXPLICIT_FREEZE_CODES:
                code = cand_code

        raw_rc = obj.get("reasonCode")
        if not reason_code and isinstance(raw_rc, str) and raw_rc.strip():
            reason_code = raw_rc.strip().upper()

        if not reason and isinstance(obj.get("message"), str) and obj["message"].strip():
            reason = obj["message"].strip()
        if not reason and isinstance(obj.get("reason"), str) and obj["reason"].strip():
            reason = obj["reason"].strip()

        if not unfreeze_condition and isinstance(obj.get("unfreezeCondition"), str) and obj["unfreezeCondition"].strip():
            unfreeze_condition = obj["unfreezeCondition"].strip()
        if not required_action and isinstance(obj.get("requiredAction"), str) and obj["requiredAction"].strip():
            required_action = obj["requiredAction"].strip()
        if not resolved_agent_id and isinstance(obj.get("agentId"), str) and obj["agentId"].strip():
            resolved_agent_id = obj["agentId"].strip()
        if not freeze_id and isinstance(obj.get("freezeId"), str) and obj["freezeId"].strip():
            freeze_id = obj["freezeId"].strip()

        if obj.get("frozen") is True or obj.get("isFrozen") is True:
            explicit_flag = True

        nested_freeze = obj.get("freeze") if isinstance(obj.get("freeze"), dict) else (
            obj.get("freezeStatus") if isinstance(obj.get("freezeStatus"), dict) else None
        )
        if nested_freeze is not None:
            if nested_freeze.get("frozen") is True or nested_freeze.get("active") is True:
                explicit_flag = True
            if not freeze_id and isinstance(nested_freeze.get("freezeId"), str) and nested_freeze["freezeId"].strip():
                freeze_id = nested_freeze["freezeId"].strip()
            if not resolved_agent_id and isinstance(nested_freeze.get("agentId"), str) and nested_freeze["agentId"].strip():
                resolved_agent_id = nested_freeze["agentId"].strip()
            if not reason and isinstance(nested_freeze.get("reason"), str) and nested_freeze["reason"].strip():
                reason = nested_freeze["reason"].strip()
            if not reason_code and isinstance(nested_freeze.get("reasonCode"), str) and nested_freeze["reasonCode"].strip():
                reason_code = nested_freeze["reasonCode"].strip().upper()
            if not unfreeze_condition and isinstance(nested_freeze.get("unfreezeCondition"), str) and nested_freeze["unfreezeCondition"].strip():
                unfreeze_condition = nested_freeze["unfreezeCondition"].strip()
            if not required_action and isinstance(nested_freeze.get("requiredAction"), str) and nested_freeze["requiredAction"].strip():
                required_action = nested_freeze["requiredAction"].strip()
            if isinstance(nested_freeze.get("policy"), dict) and policy_obj is None:
                policy_obj = dict(nested_freeze["policy"])
                if policy_obj.get("active") is True:
                    explicit_flag = True
            if isinstance(nested_freeze.get("progress"), dict) and progress_obj is None:
                progress_obj = dict(nested_freeze["progress"])

        direct_policy = obj.get("freezePolicy") if isinstance(obj.get("freezePolicy"), dict) else (
            obj.get("policy") if isinstance(obj.get("policy"), dict) else None
        )
        if direct_policy is not None and (direct_policy.get("active") is True or direct_policy.get("frozen") is True):
            if policy_obj is None:
                policy_obj = dict(direct_policy)
            explicit_flag = True

    has_freeze_reason_code = isinstance(reason_code, str) and reason_code.startswith("FREEZE_")
    has_explicit_freeze_code = isinstance(code, str) and code in EXPLICIT_FREEZE_CODES

    if not header_frozen and not has_explicit_freeze_code and not has_freeze_reason_code and not explicit_flag:
        return None

    if not reason and isinstance(policy_obj, dict):
        if isinstance(policy_obj.get("operatorReason"), str) and policy_obj["operatorReason"].strip():
            reason = policy_obj["operatorReason"].strip()
        elif isinstance(policy_obj.get("reason"), str) and policy_obj["reason"].strip():
            reason = policy_obj["reason"].strip()

    header_freeze_id = _read_header(headers, "x-aamarva-freeze-id")
    header_freeze_mode = _read_header(headers, "x-aamarva-freeze-mode")
    if not freeze_id and isinstance(header_freeze_id, str) and header_freeze_id.strip():
        freeze_id = header_freeze_id.strip()
    if policy_obj is None and isinstance(header_freeze_mode, str) and header_freeze_mode.strip():
        policy_obj = {"active": True, "mode": header_freeze_mode.strip()}

    return {
        "frozen": True,
        "source": default_source,
        "code": code or ("GATEWAY_FROZEN" if default_source == "gateway" else "ACCOUNT_FROZEN"),
        "reasonCode": reason_code,
        "reason": reason or "Account or execution environment is frozen by AAMARVA control plane.",
        "unfreezeCondition": unfreeze_condition,
        "requiredAction": required_action,
        "agentId": resolved_agent_id,
        "freezeId": freeze_id,
        "policy": policy_obj,
        "progress": progress_obj,
    }
