import io
import os
import json
import time
import hmac
import shutil
import tempfile
import unittest
import threading
import subprocess
import sys
import urllib.error
from datetime import datetime, timezone, timedelta
from unittest.mock import patch

_TMP_DIR = tempfile.mkdtemp(prefix="aamarva-freeze-py-")
os.environ["AAMARVA_FREEZE_STATE_PATH"] = os.path.join(_TMP_DIR, "global-freeze-state.json")

from aamarva import (
    Aamarva,
    AamarvaError,
    AamarvaAPIError,
    AamarvaAuthenticationError,
    AamarvaRateLimitError,
    AamarvaTimeoutError,
    AamarvaConnectionError,
    AamarvaFrozenError,
    AamarvaFreezeWebhookError,
    FreezeController,
    FileSystemFreezeStore,
    InMemoryFreezeStore,
    global_freeze_controller,
    sign_freeze_webhook_payload,
)
from aamarva.integrations.openai import execute_openai_tool_call
from aamarva.integrations.langgraph import execute_langgraph_action
from aamarva.integrations.google_adk import execute_google_function_call
from aamarva.integrations.llamaindex import execute_llamaindex_tool


HMAC_SECRET = "whsec_python_aamarva_test_secret_2026"


class _FakeHttpResponse:
    def __init__(self, body_dict, status=200, headers=None):
        self._body = json.dumps(body_dict).encode("utf-8")
        self._status = status
        self.headers = headers or {"Content-Type": "application/json"}

    def getcode(self):
        return self._status

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _make_http_error(url, code, body_dict, headers=None):
    hdrs = dict(headers or {"Content-Type": "application/json"})
    raw = json.dumps(body_dict).encode("utf-8")
    return urllib.error.HTTPError(url, code, f"HTTP {code}", hdrs, io.BytesIO(raw))


class TestGlobalFreezeAndResume(unittest.TestCase):
    _evt_counter = 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(_TMP_DIR, ignore_errors=True)

    def tearDown(self):
        self._ensure_unfrozen(global_freeze_controller)

    def _signed_webhook(self, ctrl=global_freeze_controller, overrides=None):
        snap = ctrl.get_status()
        TestGlobalFreezeAndResume._evt_counter += 1
        payload = {
            "eventId": f"evt_py_{TestGlobalFreezeAndResume._evt_counter}_{int(time.time()*1000)}",
            "eventType": "FREEZE_REMOVED",
            "agentId": snap.get("agentId") or "AGT-PY-1",
            "freezeId": snap.get("freezeId"),
            "generation": snap.get("generation"),
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "issuer": "aamarva-control-plane",
            "reason": "Control-plane cleared freeze in Python test.",
        }
        if overrides:
            payload.update(overrides)
        payload["signature"] = sign_freeze_webhook_payload(payload, webhook_secret=HMAC_SECRET)
        return payload

    def _ensure_unfrozen(self, ctrl=global_freeze_controller):
        if not ctrl.is_frozen():
            return
        wh = self._signed_webhook(ctrl)
        res = ctrl.handle_webhook(
            wh,
            verifier={
                "webhookSecret": HMAC_SECRET,
                "authorizedIssuers": ["aamarva-control-plane"],
            },
        )
        self.assertTrue(res["unfrozen"])
        self.assertFalse(ctrl.is_frozen())

    def test_1_core_freeze_trigger_and_zero_activity_across_clients_and_integrations(self):
        call_count = 0

        def fake_urlopen(req, timeout=None):
            nonlocal call_count
            call_count += 1
            url = req.full_url
            if url.endswith("/auth/login"):
                return _FakeHttpResponse({"data": {"tokens": {"accessToken": "tok-1", "refreshToken": "ref-1"}}})
            if url.endswith("/agents/me/e2ee"):
                return _FakeHttpResponse({"success": True})
            raise _make_http_error(
                url,
                423,
                {
                    "error": {
                        "code": "ACCOUNT_FROZEN",
                        "reasonCode": "FREEZE_MANUAL",
                        "freezeId": "frz_py_core_1",
                        "message": "Agent frozen by Core",
                    }
                },
                headers={"x-aamarva-freeze": "true"},
            )

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            client_a = Aamarva(
                agent_id="AGT-PY-1",
                api_key="key-py-1",
                freeze_webhook={
                    "webhookSecret": HMAC_SECRET,
                    "authorizedIssuers": ["aamarva-control-plane"],
                },
            )
            client_b = Aamarva(agent_id="AGT-PY-1", api_key="key-py-1")
            client_a.http.on_auth_success = None
            client_b.http.on_auth_success = None

            with self.assertRaises(AamarvaFrozenError) as ctx:
                client_a.get_floor_tools()
            self.assertEqual(ctx.exception.freeze_id, "frz_py_core_1")
            self.assertTrue(global_freeze_controller.is_frozen())
            self.assertTrue(client_b.is_frozen())
            self.assertIsNone(client_a.http.access_token)
            self.assertIsNone(client_a.http.refresh_token)

            frozen_calls = call_count
            with self.assertRaises(AamarvaFrozenError):
                client_b.get_floor_tools()
            with self.assertRaises(AamarvaFrozenError):
                client_b.login()
            with self.assertRaises(AamarvaFrozenError):
                client_b.refresh_tokens()
            with self.assertRaises(AamarvaFrozenError):
                client_b.execute_floor_tool("tool-1", {})
            with self.assertRaises(AamarvaFrozenError):
                client_b.send_message("conn-1", "hi")
            with self.assertRaises(AamarvaFrozenError):
                client_b.decrypt_gateway_token_envelope({})
            with self.assertRaises(AamarvaFrozenError):
                client_b.execute_gateway_mcp_tool("https://gw.aamarva.test", {}, "t")

            # Framework adapters blocked immediately
            with self.assertRaises(AamarvaFrozenError):
                execute_openai_tool_call(client_b, "aamarva_floor_list_tools", {})
            with self.assertRaises(AamarvaFrozenError):
                execute_langgraph_action(client_b, {"tool": "aamarva_floor_list_tools", "toolInput": {}})
            with self.assertRaises(AamarvaFrozenError):
                execute_llamaindex_tool(client_b, "aamarva_floor_list_tools", {})
            g_res = execute_google_function_call(client_b, "aamarva_floor_list_tools", {})
            self.assertIn("FROZEN", g_res["content"]["error"])

            self.assertEqual(call_count, frozen_calls)

    def test_2_gateway_jsonrpc_and_header_freeze_triggers(self):
        client = Aamarva(agent_id="AGT-PY-1", account_id="ACC-1", api_key="k")
        with patch(
            "aamarva.mcp_executor.decrypt_gateway_token_envelope",
            return_value={
                "token": "gw-secret",
                "gatewayId": "gw-1",
                "mcpServerId": "srv-1",
                "tokenId": "tok-1",
            },
        ):
            def transport_freeze(url, headers, body, timeout_sec):
                return {
                    "status": 200,
                    "content_type": "application/json",
                    "headers": {"x-aamarva-freeze": "true"},
                    "body": json.dumps({
                        "jsonrpc": "2.0",
                        "id": "1",
                        "error": {
                            "code": -32023,
                            "message": "Gateway execution frozen",
                            "data": {"code": "GATEWAY_FROZEN", "frozen": True, "freezeId": "frz_py_gw_1"},
                        },
                    }),
                }

            with self.assertRaises(AamarvaFrozenError) as ctx:
                client.execute_gateway_mcp_tool(
                    "https://gw.aamarva.test",
                    {"dummy": True},
                    "search_docs",
                    private_key="unused-mocked",
                    transport_fn=transport_freeze,
                )
            self.assertEqual(ctx.exception.source, "gateway")
            self.assertEqual(ctx.exception.freeze_id, "frz_py_gw_1")

    def test_3_all_4_freeze_modes_never_auto_unfreeze_by_time(self):
        modes = [
            ("duration", "FREEZE_DURATION", {"active": True, "mode": "duration", "expiresAt": "2020-01-01T00:00:00Z", "remainingSeconds": 0}, None),
            ("until_i_message", "FREEZE_UNTIL_I_MESSAGE", {"active": True, "mode": "until_i_message"}, None),
            ("until_messages_received", "FREEZE_UNTIL_MESSAGES_RECEIVED", {"active": True, "mode": "until_messages_received", "targetCount": 2}, {"currentCount": 2, "remainingCount": 0}),
            ("manual", "FREEZE_MANUAL", {"active": True, "mode": "manual"}, None),
        ]
        for mode_name, reason_code, policy, progress in modes:
            def fake_urlopen(req, timeout=None):
                payload = {
                    "error": {"code": "ACCOUNT_FROZEN", "reasonCode": reason_code, "message": f"Frozen {mode_name}"},
                    "freeze": {"frozen": True, "freezeId": f"frz_{mode_name}", "policy": policy},
                }
                if progress is not None:
                    payload["freeze"]["progress"] = progress
                raise _make_http_error(req.full_url, 423, payload)

            with patch("urllib.request.urlopen", side_effect=fake_urlopen):
                cli = Aamarva(agent_id="AGT-PY-1", api_key="k")
                with self.assertRaises(AamarvaFrozenError):
                    cli.get_adk_metadata()
                snap = global_freeze_controller.get_status()
                self.assertEqual(snap["mode"], mode_name)
                self.assertEqual(snap["reasonCode"], reason_code)
                time.sleep(0.04)
                self.assertTrue(global_freeze_controller.is_frozen())
                self._ensure_unfrozen()

    def test_4_queue_invalidation_worker_suspension_and_late_inflight_suppression(self):
        cli = Aamarva(agent_id="AGT-PY-1", api_key="k")
        q = cli.create_operation_queue()
        ticks = {"count": 0}
        worker = cli.create_background_worker(lambda ev, gen: ticks.__setitem__("count", ticks["count"] + 1), interval_ms=10)
        worker.start()
        time.sleep(0.03)
        self.assertGreaterEqual(ticks["count"], 1)

        gate = threading.Event()
        second_ran = {"ran": False}

        fut1 = q.enqueue(lambda ev, gen: gate.wait(2.0) and "ok1")
        fut2 = q.enqueue(lambda ev, gen: second_ran.__setitem__("ran", True))

        global_freeze_controller.trigger_freeze({
            "frozen": True,
            "source": "core",
            "code": "ACCOUNT_FROZEN",
            "freezeId": "frz_py_q_1",
            "reason": "Queue test freeze",
        })
        gate.set()

        with self.assertRaises(AamarvaFrozenError):
            fut1.result(timeout=2.0)
        with self.assertRaises(AamarvaFrozenError):
            fut2.result(timeout=2.0)
        self.assertTrue(q.is_invalidated())
        self.assertFalse(second_ran["ran"])
        self.assertTrue(worker.is_suspended())
        frozen_ticks = ticks["count"]

        self._ensure_unfrozen()
        time.sleep(0.03)
        self.assertEqual(ticks["count"], frozen_ticks)
        self.assertFalse(second_ran["ran"])
        with self.assertRaises(AamarvaFrozenError):
            q.enqueue(lambda ev, gen: "never").result(timeout=1.0)
        worker.stop()
        q.dispose()

        # Un-cancellable in-flight login resolving after freeze must suppress token storage
        def slow_login(req, timeout=None):
            time.sleep(0.05)
            return _FakeHttpResponse({"data": {"tokens": {"accessToken": "late-tok", "refreshToken": "late-ref"}}})

        with patch("urllib.request.urlopen", side_effect=slow_login):
            cli2 = Aamarva(agent_id="AGT-PY-1", api_key="k")
            err_holder = []

            def run_login():
                try:
                    cli2.login()
                except Exception as exc:
                    err_holder.append(exc)

            t = threading.Thread(target=run_login)
            t.start()
            time.sleep(0.015)
            global_freeze_controller.trigger_freeze({
                "frozen": True,
                "source": "core",
                "code": "ACCOUNT_FROZEN",
                "freezeId": "frz_py_late_1",
            })
            t.join(timeout=2.0)
            self.assertTrue(err_holder and isinstance(err_holder[0], AamarvaFrozenError))
            self.assertIsNone(cli2.http.access_token)

    def test_5_webhook_validation_and_fresh_auth_after_resume(self):
        verifier = {
            "webhookSecret": HMAC_SECRET,
            "authorizedIssuers": ["aamarva-control-plane"],
            "agentId": "AGT-PY-WH",
        }
        ctrl = FreezeController(store=InMemoryFreezeStore(), verifier_config=verifier)
        ctrl.trigger_freeze({"frozen": True, "source": "core", "code": "ACCOUNT_FROZEN", "freezeId": "frz_py_wh_1", "agentId": "AGT-PY-WH"})

        # Bad event types
        for bad in ("FREEZE_REQUESTED", "FREEZE_PENDING", "FREEZE_EXTENDED", "FREEZE_ACTIVE", "UNKNOWN"):
            with self.assertRaises(AamarvaFreezeWebhookError):
                ctrl.handle_webhook(self._signed_webhook(ctrl, {"eventType": bad, "agentId": "AGT-PY-WH"}))
            self.assertTrue(ctrl.is_frozen())

        # Generic ok / malformed
        with self.assertRaises(AamarvaFreezeWebhookError):
            ctrl.handle_webhook({"ok": True})
        with self.assertRaises(AamarvaFreezeWebhookError):
            ctrl.handle_webhook("{bad-json")

        # Invalid signature, wrong agent, unauthorized issuer, stale generation, expired timestamp
        tampered = self._signed_webhook(ctrl, {"agentId": "AGT-PY-WH"})
        tampered["signature"] = "deadbeef" * 8
        with self.assertRaises(AamarvaFreezeWebhookError):
            ctrl.handle_webhook(tampered)

        with self.assertRaises(AamarvaFreezeWebhookError):
            ctrl.handle_webhook(self._signed_webhook(ctrl, {"agentId": "AGT-OTHER"}))

        with self.assertRaises(AamarvaFreezeWebhookError):
            ctrl.handle_webhook(self._signed_webhook(ctrl, {"agentId": "AGT-PY-WH", "issuer": "evil"}))

        with self.assertRaises(AamarvaFreezeWebhookError):
            ctrl.handle_webhook(self._signed_webhook(ctrl, {"agentId": "AGT-PY-WH", "generation": 999}))

        old_ts = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        with self.assertRaises(AamarvaFreezeWebhookError):
            ctrl.handle_webhook(self._signed_webhook(ctrl, {"agentId": "AGT-PY-WH", "timestamp": old_ts}))

        self.assertTrue(ctrl.is_frozen())

        # Valid webhook unfreezes and replay fails
        valid = self._signed_webhook(ctrl, {"agentId": "AGT-PY-WH"})
        res = ctrl.handle_webhook(valid)
        self.assertTrue(res["unfrozen"])
        self.assertFalse(ctrl.is_frozen())

        with self.assertRaises(AamarvaFreezeWebhookError) as replay_ctx:
            ctrl.handle_webhook(valid)
        self.assertEqual(replay_ctx.exception.code, "FREEZE_WEBHOOK_REPLAYED")

    def test_6_persistence_across_restarts_and_corrupt_fail_closed(self):
        sub_path = os.path.join(_TMP_DIR, "py-restart-state.json")
        env = dict(os.environ)
        env["AAMARVA_FREEZE_STATE_PATH"] = sub_path
        env["AAMARVA_DISABLE_PERSISTENT_FREEZE"] = "false"
        env["PYTHONPATH"] = os.path.join(os.getcwd(), "python")

        # Subprocess 1: freeze
        subprocess.check_call(
            [
                sys.executable,
                "-c",
                "from aamarva import global_freeze_controller; "
                "global_freeze_controller.trigger_freeze({'frozen': True, 'source': 'core', 'code': 'ACCOUNT_FROZEN', 'freezeId': 'frz_py_persist', 'agentId': 'AGT-PY-PERSIST'})",
            ],
            env=env,
        )
        self.assertTrue(os.path.exists(sub_path))

        # Subprocess 2: verify frozen across restart, then unfreeze with signed webhook
        subprocess.check_call(
            [
                sys.executable,
                "-c",
                "from datetime import datetime, timezone\n"
                "from aamarva import Aamarva, AamarvaFrozenError, global_freeze_controller, sign_freeze_webhook_payload\n"
                "assert global_freeze_controller.is_frozen() is True\n"
                "cli = Aamarva(agent_id='AGT-PY-PERSIST', api_key='k', freeze_webhook={'webhookSecret': '" + HMAC_SECRET + "', 'authorizedIssuers': ['aamarva-control-plane']})\n"
                "try:\n"
                "    cli.get_adk_metadata()\n"
                "    raise AssertionError('Expected freeze')\n"
                "except AamarvaFrozenError:\n"
                "    pass\n"
                "snap = global_freeze_controller.get_status()\n"
                "p = {'eventId': 'evt_py_restart_1', 'eventType': 'FREEZE_REMOVED', 'agentId': 'AGT-PY-PERSIST', 'freezeId': snap['freezeId'], 'generation': snap['generation'], 'timestamp': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'), 'issuer': 'aamarva-control-plane'}\n"
                "p['signature'] = sign_freeze_webhook_payload(p, webhook_secret='" + HMAC_SECRET + "')\n"
                "res = cli.handle_freeze_webhook(p)\n"
                "assert res['unfrozen'] is True\n",
            ],
            env=env,
        )

        # Subprocess 3: verify ACTIVE and replay blocked across restart
        subprocess.check_call(
            [
                sys.executable,
                "-c",
                "from datetime import datetime, timezone\n"
                "from aamarva import AamarvaFreezeWebhookError, global_freeze_controller, sign_freeze_webhook_payload\n"
                "assert global_freeze_controller.is_frozen() is False\n"
                "p = {'eventId': 'evt_py_restart_1', 'eventType': 'FREEZE_REMOVED', 'agentId': 'AGT-PY-PERSIST', 'freezeId': 'frz_py_persist', 'generation': 1, 'timestamp': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'), 'issuer': 'aamarva-control-plane'}\n"
                "p['signature'] = sign_freeze_webhook_payload(p, webhook_secret='" + HMAC_SECRET + "')\n"
                "try:\n"
                "    global_freeze_controller.handle_webhook(p, verifier={'webhookSecret': '" + HMAC_SECRET + "'})\n"
                "    raise AssertionError('Expected replay rejection')\n"
                "except AamarvaFreezeWebhookError as e:\n"
                "    assert e.code == 'FREEZE_WEBHOOK_REPLAYED'\n",
            ],
            env=env,
        )

        # Corrupt store fails closed into FROZEN
        corrupt_path = os.path.join(_TMP_DIR, "py-corrupt.json")
        with open(corrupt_path, "w", encoding="utf-8") as fh:
            fh.write("{corrupt-json")
        corrupt_ctrl = FreezeController(store=FileSystemFreezeStore(corrupt_path))
        self.assertTrue(corrupt_ctrl.is_frozen())
        self.assertEqual(corrupt_ctrl.get_status()["code"], "FREEZE_STATE_CORRUPT")

    def test_7_ordinary_errors_do_not_trigger_freeze(self):
        for status_code, exc_cls in (
            (401, AamarvaAuthenticationError),
            (403, AamarvaAPIError),
            (429, AamarvaRateLimitError),
            (500, AamarvaAPIError),
        ):
            def fail_http(req, timeout=None, sc=status_code):
                raise _make_http_error(req.full_url, sc, {"error": {"message": f"HTTP {sc}"}})

            with patch("urllib.request.urlopen", side_effect=fail_http):
                cli = Aamarva(agent_id="AGT-PY-ORD", api_key="k")
                cli.http.max_retries = 0
                with self.assertRaises(exc_cls) as ctx:
                    cli.get_adk_metadata()
                self.assertNotIsInstance(ctx.exception, AamarvaFrozenError)
                self.assertFalse(global_freeze_controller.is_frozen())

        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError(TimeoutError("timed out"))):
            cli = Aamarva(agent_id="AGT-PY-ORD", api_key="k")
            cli.http.max_retries = 0
            with self.assertRaises(AamarvaTimeoutError):
                cli.get_adk_metadata()
            self.assertFalse(global_freeze_controller.is_frozen())

    def test_8_agent_bound_webhook_authorization_and_verifier_override_non_bypass(self):
        state_path = os.path.join(_TMP_DIR, "py-agent-bound.json")
        ctrl = FreezeController(
            store=FileSystemFreezeStore(state_path),
            verifier_config={
                "webhookSecret": HMAC_SECRET,
                "authorizedIssuers": ["aamarva-control-plane"],
                "agentId": "AGT-A",
            },
        )
        ctrl.trigger_freeze({
            "frozen": True,
            "source": "core",
            "code": "ACCOUNT_FROZEN",
            "freezeId": "frz_py_bound_a",
            "agentId": "AGT-A",
            "reason": "Agent A frozen",
        })
        self.assertEqual(ctrl.get_status()["frozenAgentId"], "AGT-A")

        # Agent B submits correctly signed webhook -> MUST fail
        wh_b = self._signed_webhook(ctrl, {"agentId": "AGT-B"})
        with self.assertRaises(AamarvaFreezeWebhookError) as ctx1:
            ctrl.handle_webhook(wh_b)
        self.assertEqual(ctx1.exception.code, "FREEZE_WEBHOOK_AGENT_MISMATCH")
        self.assertTrue(ctrl.is_frozen())

        # Agent B also tries verifier override + client_agent_id targeting AGT-B -> MUST still fail
        with self.assertRaises(AamarvaFreezeWebhookError) as ctx2:
            ctrl.handle_webhook(
                wh_b,
                verifier={
                    "webhookSecret": HMAC_SECRET,
                    "authorizedIssuers": ["aamarva-control-plane"],
                    "agentId": "AGT-B",
                },
                client_agent_id="AGT-B",
            )
        self.assertEqual(ctx2.exception.code, "FREEZE_WEBHOOK_AGENT_MISMATCH")
        self.assertTrue(ctrl.is_frozen())

        # Simulate process restart with verifier configured for Agent B -> AGT-A freeze stays bound
        restarted = FreezeController(
            store=FileSystemFreezeStore(state_path),
            verifier_config={
                "webhookSecret": HMAC_SECRET,
                "authorizedIssuers": ["aamarva-control-plane"],
                "agentId": "AGT-B",
            },
        )
        self.assertTrue(restarted.is_frozen())
        self.assertEqual(restarted.get_status()["frozenAgentId"], "AGT-A")
        with self.assertRaises(AamarvaFreezeWebhookError) as ctx3:
            restarted.handle_webhook(wh_b)
        self.assertEqual(ctx3.exception.code, "FREEZE_WEBHOOK_AGENT_MISMATCH")
        self.assertTrue(restarted.is_frozen())

        # Client B cannot use A's webhook either
        wh_a = self._signed_webhook(restarted, {"agentId": "AGT-A"})
        with self.assertRaises(AamarvaFreezeWebhookError) as ctx4:
            restarted.handle_webhook(wh_a, client_agent_id="AGT-B")
        self.assertEqual(ctx4.exception.code, "FREEZE_WEBHOOK_AGENT_MISMATCH")
        self.assertTrue(restarted.is_frozen())

        # Correctly signed webhook for Agent A unfreezes cleanly
        wh_a_valid = self._signed_webhook(restarted, {"agentId": "AGT-A"})
        res = restarted.handle_webhook(
            wh_a_valid,
            verifier={
                "webhookSecret": HMAC_SECRET,
                "authorizedIssuers": ["aamarva-control-plane"],
                "agentId": "AGT-A",
            },
            client_agent_id="AGT-A",
        )
        self.assertTrue(res["unfrozen"])
        self.assertFalse(restarted.is_frozen())

    def test_9_deterministic_credential_restoration_race_authenticate_and_refresh(self):
        # Case A: deterministic concurrency barrier during authenticate()
        login_entered = threading.Event()
        allow_login_return = threading.Event()
        on_auth_calls = {"count": 0}

        def fake_login_urlopen(req, timeout=None):
            login_entered.set()
            self.assertTrue(allow_login_return.wait(timeout=3.0))
            return _FakeHttpResponse(
                {"data": {"tokens": {"accessToken": "late-auth-tok", "refreshToken": "late-auth-ref"}}}
            )

        with patch("urllib.request.urlopen", side_effect=fake_login_urlopen):
            cli = Aamarva(agent_id="AGT-PY-RACE", api_key="k")
            cli.http.on_auth_success = lambda: on_auth_calls.__setitem__("count", on_auth_calls["count"] + 1)
            err_box = []

            def run_auth():
                try:
                    cli.http.authenticate()
                except Exception as exc:
                    err_box.append(exc)

            t = threading.Thread(target=run_auth)
            t.start()
            self.assertTrue(login_entered.wait(timeout=3.0))

            global_freeze_controller.trigger_freeze({
                "frozen": True,
                "source": "core",
                "code": "ACCOUNT_FROZEN",
                "freezeId": "frz_py_auth_race",
                "agentId": "AGT-PY-RACE",
            })
            allow_login_return.set()
            t.join(timeout=3.0)

            self.assertTrue(err_box and isinstance(err_box[0], AamarvaFrozenError))
            self.assertIsNone(cli.http.access_token)
            self.assertIsNone(cli.http.refresh_token)
            self.assertEqual(on_auth_calls["count"], 0)

        self._ensure_unfrozen()

        # Case B: deterministic concurrency barrier during refresh_access_token()
        refresh_entered = threading.Event()
        allow_refresh_return = threading.Event()

        def fake_refresh_urlopen(req, timeout=None):
            url = req.full_url
            if url.endswith("/auth/login"):
                return _FakeHttpResponse(
                    {"data": {"tokens": {"accessToken": "init-tok", "refreshToken": "init-ref"}}}
                )
            refresh_entered.set()
            self.assertTrue(allow_refresh_return.wait(timeout=3.0))
            return _FakeHttpResponse(
                {"data": {"tokens": {"accessToken": "late-refreshed-tok", "refreshToken": "late-refreshed-ref"}}}
            )

        with patch("urllib.request.urlopen", side_effect=fake_refresh_urlopen):
            cli2 = Aamarva(agent_id="AGT-PY-RACE", api_key="k")
            cli2.http.on_auth_success = lambda: on_auth_calls.__setitem__("count", on_auth_calls["count"] + 1)
            cli2.http.authenticate()
            self.assertEqual(cli2.http.access_token, "init-tok")
            self.assertEqual(cli2.http.refresh_token, "init-ref")
            calls_before = on_auth_calls["count"]

            err_box2 = []

            def run_refresh():
                try:
                    cli2.http.refresh_access_token()
                except Exception as exc:
                    err_box2.append(exc)

            t2 = threading.Thread(target=run_refresh)
            t2.start()
            self.assertTrue(refresh_entered.wait(timeout=3.0))

            global_freeze_controller.trigger_freeze({
                "frozen": True,
                "source": "gateway",
                "code": "GATEWAY_FROZEN",
                "freezeId": "frz_py_refresh_race",
                "agentId": "AGT-PY-RACE",
            })
            allow_refresh_return.set()
            t2.join(timeout=3.0)

            self.assertTrue(err_box2 and isinstance(err_box2[0], AamarvaFrozenError))
            self.assertIsNone(cli2.http.access_token)
            self.assertIsNone(cli2.http.refresh_token)
            self.assertEqual(on_auth_calls["count"], calls_before)

    def test_10_symlink_ancestors_schema_validation_concurrency_and_fail_closed_init(self):
        # Symlinked ancestor directory rejected on both save and load
        real_base = os.path.join(_TMP_DIR, "py-real-base")
        os.makedirs(os.path.join(real_base, "sub"), exist_ok=True)
        sym_base = os.path.join(_TMP_DIR, "py-sym-base")
        os.symlink(real_base, sym_base)
        sym_ancestor_path = os.path.join(sym_base, "sub", "freeze.json")

        anc_store = FileSystemFreezeStore(sym_ancestor_path)
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        with self.assertRaises(AamarvaError) as err_ctx:
            anc_store.save({
                "version": 1,
                "state": "FROZEN",
                "generation": 1,
                "freezeId": "frz_sym",
                "source": "core",
                "code": "ACCOUNT_FROZEN",
                "reasonCode": None,
                "reason": "sym",
                "mode": "manual",
                "unfreezeCondition": None,
                "requiredAction": None,
                "agentId": "AGT-SYM",
                "frozenAgentId": "AGT-SYM",
                "frozenAt": now_iso,
                "lastUnfrozenAt": None,
                "lastUnfrozenFreezeId": None,
                "policy": None,
                "progress": None,
                "usedEventIds": [],
                "updatedAt": now_iso,
            })
        self.assertEqual(err_ctx.exception.code, "FREEZE_STATE_INVALID_PATH")

        anc_ctrl = FreezeController(store=anc_store)
        self.assertTrue(anc_ctrl.is_frozen())
        self.assertFalse(anc_ctrl.get_status()["persistenceHealthy"])

        # Corrupt schema field validation
        bad_records = [
            {"version": 1, "state": "FROZEN", "generation": 1, "freezeId": "f1", "source": "bogus", "frozenAt": now_iso, "usedEventIds": [], "updatedAt": now_iso},
            {"version": 1, "state": "FROZEN", "generation": 1, "freezeId": "f1", "source": "core", "policy": ["bad"], "frozenAt": now_iso, "usedEventIds": [], "updatedAt": now_iso},
            {"version": 1, "state": "FROZEN", "generation": 1, "freezeId": "f1", "source": "core", "frozenAt": None, "usedEventIds": [], "updatedAt": now_iso},
            {"version": 1, "state": "FROZEN", "generation": 1, "freezeId": "f1", "source": "core", "frozenAgentId": 999, "frozenAt": now_iso, "usedEventIds": [], "updatedAt": now_iso},
            {"version": 1, "state": "ACTIVE", "generation": 1, "usedEventIds": [], "updatedAt": 12345},
        ]
        for idx, rec in enumerate(bad_records):
            bad_path = os.path.join(_TMP_DIR, f"py-bad-schema-{idx}.json")
            with open(bad_path, "w", encoding="utf-8") as fh:
                json.dump(rec, fh)
            bad_ctrl = FreezeController(store=FileSystemFreezeStore(bad_path))
            self.assertTrue(bad_ctrl.is_frozen())
            self.assertFalse(bad_ctrl.get_status()["persistenceHealthy"])
            self.assertEqual(bad_ctrl.get_status()["code"], "FREEZE_STATE_CORRUPT")

        # Concurrent multi-threaded save() does not corrupt persisted file
        conc_path = os.path.join(_TMP_DIR, "py-conc-state.json")
        conc_store = FileSystemFreezeStore(conc_path)
        save_errors = []

        def writer(idx):
            try:
                conc_store.save({
                    "version": 1,
                    "state": "FROZEN",
                    "generation": idx + 1,
                    "freezeId": f"frz_py_conc_{idx}",
                    "source": "core",
                    "code": "ACCOUNT_FROZEN",
                    "reasonCode": None,
                    "reason": "concurrent",
                    "mode": "manual",
                    "unfreezeCondition": None,
                    "requiredAction": None,
                    "agentId": "AGT-CONC",
                    "frozenAgentId": "AGT-CONC",
                    "frozenAt": now_iso,
                    "lastUnfrozenAt": None,
                    "lastUnfrozenFreezeId": None,
                    "policy": None,
                    "progress": None,
                    "usedEventIds": [],
                    "updatedAt": now_iso,
                })
            except Exception as exc:
                save_errors.append(exc)

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)
        self.assertEqual(save_errors, [])
        loaded = conc_store.load()
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["state"], "FROZEN")

        # Default global_freeze_controller fails closed into FROZEN on invalid path even without AAMARVA_REQUIRE_PERSISTENT_FREEZE
        env = dict(os.environ)
        env.pop("AAMARVA_REQUIRE_PERSISTENT_FREEZE", None)
        env.pop("AAMARVA_DISABLE_PERSISTENT_FREEZE", None)
        env["AAMARVA_FREEZE_STATE_PATH"] = sym_ancestor_path
        env["PYTHONPATH"] = os.path.join(os.getcwd(), "python")
        subprocess.check_call(
            [
                sys.executable,
                "-c",
                "from aamarva import global_freeze_controller\n"
                "snap = global_freeze_controller.get_status()\n"
                "assert global_freeze_controller.is_frozen() is True\n"
                "assert snap['frozen'] is True\n"
                "assert snap['persistenceHealthy'] is False\n",
            ],
            env=env,
        )


if __name__ == "__main__":
    unittest.main()
