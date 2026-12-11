"""
MCP Gateway Executor for AAMARVA ADK (Python).

Decrypts Core-relayed MCP Gateway token envelopes locally using the Agent's
P-256 private key and dispatches authenticated JSON-RPC 2.0 requests to the
Gateway /mcp endpoint using the decrypted bearer token.
"""

import json
import uuid
import urllib.parse
import urllib.request
import urllib.error
from typing import Optional, Dict, Any, Callable

from .crypto import decrypt_gateway_token_envelope, load_local_private_key_pem
from .errors import AamarvaError, AamarvaValidationError, AamarvaFrozenError
from .freeze import FreezeController, global_freeze_controller


def normalize_gateway_mcp_url(raw_gateway_url: str) -> str:
    if not isinstance(raw_gateway_url, str) or not raw_gateway_url.strip():
        raise AamarvaValidationError("gateway_url is required for MCP Gateway execution.")

    parsed = urllib.parse.urlparse(raw_gateway_url.strip())
    if not parsed.scheme or not parsed.netloc:
        raise AamarvaValidationError(f'Invalid gateway_url: "{raw_gateway_url}".')

    if parsed.username or parsed.password:
        raise AamarvaValidationError("gateway_url must not contain embedded user credentials.")

    host = (parsed.hostname or "").lower()
    is_localhost = host in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme != "https" and not (parsed.scheme == "http" and is_localhost):
        raise AamarvaValidationError(
            f'Unsupported gateway_url protocol "{parsed.scheme}": HTTPS is required (HTTP allowed only for localhost).'
        )

    trimmed_path = parsed.path.rstrip("/")
    new_path = trimmed_path if trimmed_path.endswith("/mcp") else f"{trimmed_path}/mcp"
    return urllib.parse.urlunparse(parsed._replace(path=new_path))


def _parse_mcp_response_body(raw_text: str, content_type: str) -> Dict[str, Any]:
    ct = (content_type or "").lower()
    if "text/event-stream" in ct:
        candidates = []
        for line in raw_text.splitlines():
            if line.startswith("data:"):
                val = line[5:].strip()
                if val:
                    candidates.append(val)
        if not candidates:
            raise AamarvaError(
                "Gateway /mcp SSE response did not contain a JSON-RPC data payload.",
                code="GATEWAY_MCP_CALL_FAILED",
            )
        return json.loads(candidates[-1])

    if not raw_text or not raw_text.strip():
        return {}
    return json.loads(raw_text)


def _post_gateway_json_rpc(
    mcp_url: str,
    req_headers: Dict[str, str],
    payload: Dict[str, Any],
    timeout_sec: float,
    transport_fn: Optional[Callable[[str, Dict[str, str], bytes, float], Dict[str, Any]]] = None,
    freeze_controller: Optional[FreezeController] = None,
    expected_generation: Optional[int] = None,
    agent_id: Optional[str] = None,
) -> Dict[str, Any]:
    controller = freeze_controller or global_freeze_controller
    controller.assert_active(expected_generation=expected_generation, operation_name="gatewayJsonRpc")

    body_bytes = json.dumps(payload).encode("utf-8")
    resp_headers: Dict[str, str] = {}

    _, _, dispose = controller.register_cancellable_operation()
    try:
        if transport_fn is not None:
            resp = transport_fn(mcp_url, req_headers, body_bytes, timeout_sec)
            status = int(resp.get("status", 200))
            ct = str(resp.get("content_type", "application/json"))
            raw_hdrs = resp.get("headers")
            if isinstance(raw_hdrs, dict):
                resp_headers = {str(k).lower(): str(v) for k, v in raw_hdrs.items()}
            raw_text = resp.get("body", "")
            if isinstance(raw_text, (dict, list)):
                parsed = raw_text
            else:
                try:
                    parsed = _parse_mcp_response_body(str(raw_text), ct)
                except Exception:
                    parsed = {"message": str(raw_text)}
        else:
            req = urllib.request.Request(mcp_url, data=body_bytes, headers=req_headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=timeout_sec) as res:
                    status = res.getcode() or 200
                    ct = res.headers.get("Content-Type", "application/json")
                    resp_headers = {k.lower(): v for k, v in res.headers.items()}
                    raw_text = res.read().decode("utf-8")
                    parsed = _parse_mcp_response_body(raw_text, ct)
            except urllib.error.HTTPError as e:
                err_headers = {str(k).lower(): str(v) for k, v in (e.headers.items() if e.headers else [])}
                err_body = e.read().decode("utf-8", errors="replace")
                try:
                    err_json = json.loads(err_body)
                except Exception:
                    err_json = {"message": err_body}

                freeze_err = controller.detect_and_trigger_freeze(
                    err_json,
                    headers=err_headers,
                    source="gateway",
                    agent_id=agent_id,
                )
                if freeze_err is not None:
                    raise freeze_err

                controller.assert_active(expected_generation=expected_generation, operation_name="gatewayJsonRpc")

                err_msg = (
                    err_json.get("error", {}).get("message")
                    if isinstance(err_json, dict) and isinstance(err_json.get("error"), dict)
                    else (err_json.get("message") if isinstance(err_json, dict) else None) or f"Gateway /mcp HTTP {e.code}"
                )
                raise AamarvaError(
                    str(err_msg),
                    code="GATEWAY_ACCESS_DENIED" if e.code in (401, 403) else "GATEWAY_MCP_CALL_FAILED",
                    status_code=e.code,
                )
            except urllib.error.URLError as e:
                controller.assert_active(expected_generation=expected_generation, operation_name="gatewayJsonRpc")
                raise AamarvaError(f"Gateway /mcp invocation failed: {str(e.reason)}", code="GATEWAY_MCP_CALL_FAILED")

        freeze_err = controller.detect_and_trigger_freeze(
            parsed,
            headers=resp_headers,
            source="gateway",
            agent_id=agent_id,
        )
        if freeze_err is not None:
            raise freeze_err

        controller.assert_active(expected_generation=expected_generation, operation_name="gatewayJsonRpc")

        if status >= 400:
            err_msg = (
                parsed.get("error", {}).get("message")
                if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict)
                else parsed.get("message") if isinstance(parsed, dict) else f"Gateway /mcp HTTP {status}"
            )
            raise AamarvaError(
                str(err_msg or f"Gateway /mcp HTTP {status}"),
                code="GATEWAY_ACCESS_DENIED" if status in (401, 403) else "GATEWAY_MCP_CALL_FAILED",
                status_code=status,
            )

        if isinstance(parsed, dict) and parsed.get("error"):
            err_obj = parsed["error"]
            rpc_msg = err_obj.get("message") if isinstance(err_obj, dict) and err_obj.get("message") else str(err_obj)
            raise AamarvaError(f"Gateway /mcp JSON-RPC error: {rpc_msg}", code="GATEWAY_MCP_CALL_FAILED")

        return {"parsed": parsed, "headers": resp_headers}
    except AamarvaFrozenError:
        raise
    finally:
        dispose()


def execute_gateway_mcp_tool(
    gateway_url: str,
    token_envelope: Any,
    tool_name: str,
    arguments: Optional[Dict[str, Any]] = None,
    expected_agent_id: str = "",
    expected_account_id: str = "",
    expected_token_id: Optional[str] = None,
    expected_gateway_id: Optional[str] = None,
    expected_mcp_server_id: Optional[str] = None,
    private_key: Any = None,
    key_epoch: Optional[int] = None,
    timeout_ms: int = 15000,
    headers: Optional[Dict[str, str]] = None,
    transport_fn: Optional[Callable[[str, Dict[str, str], bytes, float], Dict[str, Any]]] = None,
    connection: Optional[Dict[str, Any]] = None,
    initialize_session: bool = False,
    freeze_controller: Optional[FreezeController] = None,
) -> Dict[str, Any]:
    controller = freeze_controller or global_freeze_controller
    controller.assert_active(operation_name="executeGatewayMcpTool")
    op_gen = controller.get_generation()

    clean_tool = tool_name.strip() if isinstance(tool_name, str) else ""
    if not clean_tool:
        raise AamarvaValidationError("tool_name is required for MCP Gateway execution.")
    if arguments is not None and not isinstance(arguments, dict):
        raise AamarvaValidationError("arguments must be a dictionary.")

    mcp_url = normalize_gateway_mcp_url(gateway_url)

    parsed_envelope = token_envelope
    if isinstance(token_envelope, str):
        try:
            parsed_envelope = json.loads(token_envelope)
        except Exception as err:
            raise AamarvaError("Gateway token envelope string is not valid JSON.", code="GATEWAY_ENVELOPE_INVALID") from err

    exp_agent = expected_agent_id.strip() if isinstance(expected_agent_id, str) else ""
    exp_account = expected_account_id.strip() if isinstance(expected_account_id, str) else ""
    if not exp_agent or not exp_account:
        raise AamarvaError(
            "expected_agent_id and expected_account_id are required for Gateway token decryption.",
            code="GATEWAY_CONTEXT_INVALID",
        )

    resolved_priv = private_key if private_key is not None else load_local_private_key_pem(exp_agent, epoch=key_epoch)

    decrypted = decrypt_gateway_token_envelope(
        envelope=parsed_envelope,
        recipient_private_key=resolved_priv,
        expected_agent_id=exp_agent,
        expected_account_id=exp_account,
        expected_token_id=expected_token_id,
        expected_gateway_id=expected_gateway_id,
        expected_mcp_server_id=expected_mcp_server_id,
        tool_name=clean_tool,
    )

    controller.assert_active(expected_generation=op_gen, operation_name="executeGatewayMcpTool")

    conn = connection if isinstance(connection, dict) else {}
    auth_cfg = conn.get("authentication") if isinstance(conn.get("authentication"), dict) else {}
    auth_header_name = (
        auth_cfg.get("header").strip()
        if isinstance(auth_cfg.get("header"), str) and auth_cfg.get("header").strip()
        else "Authorization"
    )
    auth_scheme = (
        auth_cfg.get("scheme").strip()
        if isinstance(auth_cfg.get("scheme"), str) and auth_cfg.get("scheme").strip()
        else "Bearer"
    )
    protocol_version = (
        conn.get("protocolVersion").strip()
        if isinstance(conn.get("protocolVersion"), str) and conn.get("protocolVersion").strip()
        else None
    )
    agent_identity_header = (
        auth_cfg.get("agentIdentityHeader").strip()
        if isinstance(auth_cfg.get("agentIdentityHeader"), str) and auth_cfg.get("agentIdentityHeader").strip()
        else ("X-AAMARVA-Agent-Id" if isinstance(connection, dict) else None)
    )

    req_headers: Dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if protocol_version:
        req_headers["MCP-Protocol-Version"] = protocol_version
    if agent_identity_header:
        req_headers[agent_identity_header] = exp_agent
    if headers:
        req_headers.update(headers)
    req_headers[auth_header_name] = f"{auth_scheme} {decrypted['token']}"

    timeout_sec = max(0.1, timeout_ms / 1000.0)
    session_cfg = conn.get("sessionInitialization") if isinstance(conn.get("sessionInitialization"), dict) else {}
    should_init_session = bool(initialize_session or session_cfg.get("required"))

    call_headers = dict(req_headers)
    if should_init_session:
        init_method = (
            session_cfg.get("initializationMethod")
            or session_cfg.get("method")
            or "initialize"
        )
        initialized_method = (
            session_cfg.get("initializedNotificationMethod")
            or "notifications/initialized"
        )
        session_id_header = session_cfg.get("sessionIdHeader") or "Mcp-Session-Id"
        init_resp = _post_gateway_json_rpc(
            mcp_url,
            req_headers,
            {
                "jsonrpc": "2.0",
                "id": str(uuid.uuid4()),
                "method": init_method,
                "params": {
                    "protocolVersion": protocol_version or "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "aamarva-adk", "version": "2.0.0"},
                },
            },
            timeout_sec,
            transport_fn=transport_fn,
            freeze_controller=controller,
            expected_generation=op_gen,
            agent_id=exp_agent,
        )
        session_id = (
            init_resp["headers"].get(str(session_id_header).lower())
            or init_resp["headers"].get("mcp-session-id")
        )
        if session_id:
            call_headers[str(session_id_header)] = session_id
        _post_gateway_json_rpc(
            mcp_url,
            call_headers,
            {
                "jsonrpc": "2.0",
                "method": initialized_method,
            },
            timeout_sec,
            transport_fn=transport_fn,
            freeze_controller=controller,
            expected_generation=op_gen,
            agent_id=exp_agent,
        )

    rpc_payload = {
        "jsonrpc": "2.0",
        "id": str(uuid.uuid4()),
        "method": "tools/call",
        "params": {
            "name": clean_tool,
            "arguments": arguments or {},
        },
    }

    parsed = _post_gateway_json_rpc(
        mcp_url,
        call_headers,
        rpc_payload,
        timeout_sec,
        transport_fn=transport_fn,
        freeze_controller=controller,
        expected_generation=op_gen,
        agent_id=exp_agent,
    )["parsed"]

    controller.assert_active(expected_generation=op_gen, operation_name="executeGatewayMcpTool")

    result_val = parsed.get("result") if isinstance(parsed, dict) and "result" in parsed else parsed
    return {
        "toolName": clean_tool,
        "gatewayId": decrypted["gatewayId"],
        "mcpServerId": decrypted["mcpServerId"],
        "tokenId": decrypted["tokenId"],
        "result": result_val,
        "raw": parsed,
    }
