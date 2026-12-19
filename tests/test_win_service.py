from __future__ import annotations

import ast
import ctypes
import importlib.util
import os
import subprocess
import sys
import sysconfig
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR = os.path.join(REPO_ROOT, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

import win_service  # noqa: E402

PYTHON_BIN = sys.executable if sys.platform == "win32" else "/usr/bin/python3"


class _FakeServer:
    def __init__(self) -> None:
        self.server_port = 4196
        self._stop = threading.Event()
        self.serve_started = threading.Event()
        self.shutdown_called = False
        self.close_called = False

    def serve_forever(self) -> None:
        self.serve_started.set()
        self._stop.wait(timeout=5.0)

    def shutdown(self) -> None:
        self.shutdown_called = True
        self._stop.set()

    def server_close(self) -> None:
        self.close_called = True


class _FakeAdvapi32:
    def __init__(self) -> None:
        self.registered_name: str | None = None
        self.handler_cb = None
        self.statuses: list[dict[str, int]] = []
        self.handle = 0x1234

    def RegisterServiceCtrlHandlerExW(self, name, handler, _context):
        self.registered_name = name
        self.handler_cb = handler
        return self.handle

    def SetServiceStatus(self, handle, status_ptr):
        assert handle == self.handle
        st = ctypes.cast(status_ptr, ctypes.POINTER(win_service.SERVICE_STATUS)).contents
        self.statuses.append(
            {
                "state": int(st.dwCurrentState),
                "controls": int(st.dwControlsAccepted),
                "win32_exit": int(st.dwWin32ExitCode),
                "specific_exit": int(st.dwServiceSpecificExitCode),
                "check_point": int(st.dwCheckPoint),
                "wait_hint": int(st.dwWaitHint),
            }
        )
        return 1


class TestWinService(unittest.TestCase):
    def test_ast_zero_third_party_dependencies(self) -> None:
        path = os.path.join(SRC_DIR, "win_service.py")
        with open(path, "r", encoding="utf-8") as f:
            source = f.read()
        self.assertIn("from __future__ import annotations", source)
        tree = ast.parse(source, filename=path)
        stdlib_dir = os.path.realpath(sysconfig.get_path("stdlib"))
        plat_dir = os.path.realpath(sysconfig.get_path("platstdlib"))
        local_modules = {"server"}

        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module.split(".")[0]]
            for mod_name in names:
                if mod_name == "__future__" or mod_name in sys.builtin_module_names or mod_name in local_modules:
                    continue
                spec = importlib.util.find_spec(mod_name)
                self.assertIsNotNone(spec, f"Unresolved import {mod_name!r}")
                origin = spec.origin or ""
                if origin in ("built-in", "frozen"):
                    continue
                real_origin = os.path.realpath(origin)
                self.assertTrue(
                    real_origin.startswith(stdlib_dir + os.sep) or real_origin.startswith(plat_dir + os.sep),
                    f"Non-stdlib import {mod_name!r}: {real_origin}",
                )

    def test_check_types_cli_exits_zero(self) -> None:
        res = subprocess.run(
            [PYTHON_BIN, "-I", "-B", os.path.join(SRC_DIR, "win_service.py"), "--check-types"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("OK service=mail-keygate", res.stdout)

    def test_mocked_scm_lifecycle_stop_and_shutdown(self) -> None:
        for control in (win_service.SERVICE_CONTROL_STOP, win_service.SERVICE_CONTROL_SHUTDOWN):
            with self.subTest(control=control):
                fake_adv = _FakeAdvapi32()
                fake_srv = _FakeServer()
                ctrl = win_service.ServiceController(
                    fake_adv,
                    server_factory=lambda s=fake_srv: s,
                    join_timeout=3.0,
                )

                t = threading.Thread(target=ctrl.service_main, daemon=True)
                t.start()

                self.assertTrue(fake_srv.serve_started.wait(timeout=3.0))
                deadline = time.time() + 3.0
                while len(fake_adv.statuses) < 2 and time.time() < deadline:
                    time.sleep(0.01)

                self.assertEqual(fake_adv.registered_name, win_service.SERVICE_NAME)
                rc_interrogate = ctrl.handle_control(win_service.SERVICE_CONTROL_INTERROGATE)
                self.assertEqual(rc_interrogate, win_service.NO_ERROR)
                rc_unknown = ctrl.handle_control(0xFF)
                self.assertEqual(rc_unknown, win_service.ERROR_CALL_NOT_IMPLEMENTED)

                rc = ctrl.handle_control(control)
                self.assertEqual(rc, win_service.NO_ERROR)

                t.join(timeout=3.0)
                self.assertFalse(t.is_alive())
                self.assertTrue(fake_srv.shutdown_called)
                self.assertTrue(fake_srv.close_called)

                states = [s["state"] for s in fake_adv.statuses]
                self.assertEqual(states[0], win_service.SERVICE_START_PENDING)
                self.assertEqual(fake_adv.statuses[0]["check_point"], 1)
                self.assertEqual(fake_adv.statuses[0]["wait_hint"], 10000)

                self.assertEqual(states[1], win_service.SERVICE_RUNNING)
                self.assertEqual(
                    fake_adv.statuses[1]["controls"],
                    win_service.SERVICE_ACCEPT_STOP | win_service.SERVICE_ACCEPT_SHUTDOWN,
                )
                self.assertEqual(fake_adv.statuses[1]["check_point"], 0)
                self.assertEqual(fake_adv.statuses[1]["wait_hint"], 0)

                self.assertIn(win_service.SERVICE_STOP_PENDING, states[2:-1])
                stop_pendings = [s for s in fake_adv.statuses[2:-1] if s["state"] == win_service.SERVICE_STOP_PENDING]
                checkpoints = [s["check_point"] for s in stop_pendings]
                self.assertEqual(checkpoints, list(range(1, len(checkpoints) + 1)))
                for sp in stop_pendings:
                    self.assertEqual(sp["wait_hint"], 10000)

                self.assertEqual(states[-1], win_service.SERVICE_STOPPED)
                self.assertEqual(fake_adv.statuses[-1]["win32_exit"], 0)

    def test_service_main_handles_none_stdout_cleanly(self) -> None:
        fake_adv = _FakeAdvapi32()
        fake_srv = _FakeServer()
        ctrl = win_service.ServiceController(
            fake_adv,
            server_factory=lambda: fake_srv,
            join_timeout=3.0,
        )

        with mock.patch.object(sys, "stdout", None), mock.patch.object(sys, "stderr", None):
            t = threading.Thread(target=ctrl.service_main, daemon=True)
            t.start()
            self.assertTrue(fake_srv.serve_started.wait(timeout=3.0))
            deadline = time.time() + 3.0
            while len(fake_adv.statuses) < 2 and time.time() < deadline:
                time.sleep(0.01)
            rc = ctrl.handle_control(win_service.SERVICE_CONTROL_STOP)
            self.assertEqual(rc, win_service.NO_ERROR)
            t.join(timeout=3.0)
            self.assertFalse(t.is_alive())

        states = [s["state"] for s in fake_adv.statuses]
        self.assertEqual(states[0], win_service.SERVICE_START_PENDING)
        self.assertEqual(states[1], win_service.SERVICE_RUNNING)
        self.assertIn(win_service.SERVICE_STOP_PENDING, states[2:-1])
        self.assertEqual(states[-1], win_service.SERVICE_STOPPED)
        self.assertEqual(fake_adv.statuses[-1]["win32_exit"], 0)

    def test_startup_failure_reports_stopped_nonzero(self) -> None:
        fake_adv = _FakeAdvapi32()

        def _boom():
            raise RuntimeError("config load failed")

        ctrl = win_service.ServiceController(fake_adv, server_factory=_boom)
        ctrl.service_main()

        states = [s["state"] for s in fake_adv.statuses]
        self.assertEqual(states, [win_service.SERVICE_START_PENDING, win_service.SERVICE_STOPPED])
        self.assertEqual(fake_adv.statuses[-1]["win32_exit"], win_service.ERROR_SERVICE_SPECIFIC_ERROR)
        self.assertEqual(fake_adv.statuses[-1]["specific_exit"], 1)


if __name__ == "__main__":
    unittest.main()
