#!/usr/bin/python3
from __future__ import annotations

"""Pure-stdlib Windows Service Control Manager (SCM) shim for mail-keygate.

Wraps advapi32.dll via ctypes with zero third-party dependencies (no pywin32, no NSSM).
All ctypes.windll / advapi32 / kernel32 bindings are guarded behind sys.platform == "win32"
so this module imports and passes --check-types cleanly on macOS, Linux, and Windows.

Zero third-party dependencies (Python 3.9+ stdlib only).
"""

import ctypes
import os
import sys
import threading
from typing import Any, Callable

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

if __package__:
    from . import server as server_mod
else:
    import server as server_mod  # noqa: E402

SERVICE_NAME = "mail-keygate"

# Service type and state constants (Win32 winsvc.h)
SERVICE_WIN32_OWN_PROCESS = 0x00000010

SERVICE_STOPPED = 0x00000001
SERVICE_START_PENDING = 0x00000002
SERVICE_STOP_PENDING = 0x00000003
SERVICE_RUNNING = 0x00000004

# Accepted control codes
SERVICE_ACCEPT_STOP = 0x00000001
SERVICE_ACCEPT_SHUTDOWN = 0x00000004

# Received control codes
SERVICE_CONTROL_STOP = 0x00000001
SERVICE_CONTROL_INTERROGATE = 0x00000004
SERVICE_CONTROL_SHUTDOWN = 0x00000005

# Win32 status codes
NO_ERROR = 0
ERROR_CALL_NOT_IMPLEMENTED = 120
ERROR_SERVICE_SPECIFIC_ERROR = 1066

DEFAULT_WAIT_HINT_MS = 10000
SHUTDOWN_JOIN_TIMEOUT = 10.0


def _write_stderr(msg: str) -> None:
    if sys.stderr is None:
        return
    try:
        sys.stderr.write(msg)
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


class SERVICE_STATUS(ctypes.Structure):
    """Win32 SERVICE_STATUS structure (28 bytes across Win32/Win64)."""

    _fields_ = [
        ("dwServiceType", ctypes.c_uint32),
        ("dwCurrentState", ctypes.c_uint32),
        ("dwControlsAccepted", ctypes.c_uint32),
        ("dwWin32ExitCode", ctypes.c_uint32),
        ("dwServiceSpecificExitCode", ctypes.c_uint32),
        ("dwCheckPoint", ctypes.c_uint32),
        ("dwWaitHint", ctypes.c_uint32),
    ]


class SERVICE_TABLE_ENTRYW(ctypes.Structure):
    """Win32 SERVICE_TABLE_ENTRYW structure."""

    _fields_ = [
        ("lpServiceName", ctypes.c_wchar_p),
        ("lpServiceProc", ctypes.c_void_p),
    ]


def _make_callback_types() -> tuple[Any, Any]:
    """Return (SERVICE_MAIN_FUNC, HANDLER_EX_FUNC) using WINFUNCTYPE on Windows."""
    factory = ctypes.WINFUNCTYPE if sys.platform == "win32" else ctypes.CFUNCTYPE
    service_main_t = factory(None, ctypes.c_uint32, ctypes.POINTER(ctypes.c_wchar_p))
    handler_ex_t = factory(
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_void_p,
    )
    return service_main_t, handler_ex_t


def _load_win32_advapi32() -> Any:
    """Load advapi32.dll with explicit argtypes and restypes (win32 only)."""
    if sys.platform != "win32":
        raise RuntimeError("advapi32 is only available on Windows")
    _, handler_ex_t = _make_callback_types()
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    advapi32.RegisterServiceCtrlHandlerExW.argtypes = [
        ctypes.c_wchar_p,
        handler_ex_t,
        ctypes.c_void_p,
    ]
    advapi32.RegisterServiceCtrlHandlerExW.restype = ctypes.c_void_p

    advapi32.SetServiceStatus.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(SERVICE_STATUS),
    ]
    advapi32.SetServiceStatus.restype = ctypes.c_int

    advapi32.StartServiceCtrlDispatcherW.argtypes = [
        ctypes.POINTER(SERVICE_TABLE_ENTRYW),
    ]
    advapi32.StartServiceCtrlDispatcherW.restype = ctypes.c_int

    return advapi32


class ServiceController:
    """Manages SCM state transitions and worker-thread lifecycle for mail-keygate."""

    def __init__(
        self,
        advapi32: Any,
        *,
        service_name: str = SERVICE_NAME,
        server_factory: Callable[[], Any] | None = None,
        join_timeout: float = SHUTDOWN_JOIN_TIMEOUT,
    ) -> None:
        self._advapi32 = advapi32
        self._service_name = service_name
        self._server_factory = server_mod.build_server if server_factory is None else server_factory
        self._join_timeout = join_timeout
        self._status_handle: Any = None
        self._status_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._stopped_reported = False
        self._stop_pending_emitted = False
        self._stop_checkpoint = 0
        self._handler_cb: Any = None

    def _report_status(
        self,
        state: int,
        *,
        controls_accepted: int = 0,
        win32_exit_code: int = NO_ERROR,
        service_specific_exit_code: int = 0,
        check_point: int = 0,
        wait_hint: int = 0,
    ) -> bool:
        with self._status_lock:
            if not self._status_handle:
                return False
            if self._stopped_reported:
                return False
            status = SERVICE_STATUS(
                dwServiceType=SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState=state,
                dwControlsAccepted=controls_accepted,
                dwWin32ExitCode=win32_exit_code,
                dwServiceSpecificExitCode=service_specific_exit_code,
                dwCheckPoint=check_point,
                dwWaitHint=wait_hint,
            )
            ok = bool(self._advapi32.SetServiceStatus(self._status_handle, ctypes.byref(status)))
            if state == SERVICE_STOP_PENDING:
                self._stop_pending_emitted = True
                if check_point > self._stop_checkpoint:
                    self._stop_checkpoint = check_point
            elif state == SERVICE_STOPPED:
                self._stopped_reported = True
            return ok

    def _report_stop_pending(self) -> bool:
        with self._status_lock:
            if not self._status_handle or self._stopped_reported:
                return False
            self._stop_checkpoint += 1
            cp = self._stop_checkpoint
            status = SERVICE_STATUS(
                dwServiceType=SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState=SERVICE_STOP_PENDING,
                dwControlsAccepted=0,
                dwWin32ExitCode=NO_ERROR,
                dwServiceSpecificExitCode=0,
                dwCheckPoint=cp,
                dwWaitHint=DEFAULT_WAIT_HINT_MS,
            )
            self._stop_pending_emitted = True
            return bool(self._advapi32.SetServiceStatus(self._status_handle, ctypes.byref(status)))

    def handle_control(
        self,
        control_code: int,
        _event_type: int = 0,
        _event_data: Any = None,
        _context: Any = None,
    ) -> int:
        """SCM HandlerEx callback invoked on stop, shutdown, or interrogate."""
        if control_code in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
            if not self._stop_event.is_set():
                self._report_stop_pending()
                self._stop_event.set()
            return NO_ERROR
        if control_code == SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR
        return ERROR_CALL_NOT_IMPLEMENTED

    def service_main(self, _argc: int = 0, _argv: Any = None) -> None:
        """SCM ServiceMain entry point driving startup, serving, and clean stop."""
        _, handler_ex_t = _make_callback_types()
        self._handler_cb = handler_ex_t(self.handle_control)
        self._status_handle = self._advapi32.RegisterServiceCtrlHandlerExW(
            self._service_name,
            self._handler_cb,
            None,
        )
        if not self._status_handle:
            return

        self._report_status(
            SERVICE_START_PENDING,
            controls_accepted=0,
            check_point=1,
            wait_hint=DEFAULT_WAIT_HINT_MS,
        )

        httpd: Any = None
        worker: threading.Thread | None = None
        exit_code = NO_ERROR
        specific_code = 0

        try:
            httpd = self._server_factory()
            worker = threading.Thread(
                target=httpd.serve_forever,
                name="mail-keygate-http",
                daemon=True,
            )
            worker.start()

            port = getattr(httpd, "server_port", 0)
            server_mod.log_info(f"service running on http://{server_mod.BIND_HOST}:{port}")
            self._report_status(
                SERVICE_RUNNING,
                controls_accepted=SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                check_point=0,
                wait_hint=0,
            )

            self._stop_event.wait()
        except Exception as exc:
            exit_code = ERROR_SERVICE_SPECIFIC_ERROR
            specific_code = 1
            server_mod.log_info(f"FATAL service error: {type(exc).__name__}: {exc}")
        finally:
            if httpd is not None:
                if worker is not None and worker.is_alive():
                    self._report_stop_pending()
                    try:
                        httpd.shutdown()
                    except Exception:
                        pass
                    worker.join(timeout=self._join_timeout)
                try:
                    httpd.server_close()
                except Exception:
                    pass
            server_mod.log_info("service stopped")
            self._report_status(
                SERVICE_STOPPED,
                controls_accepted=0,
                win32_exit_code=exit_code,
                service_specific_exit_code=specific_code,
                check_point=0,
                wait_hint=0,
            )


def run_service() -> int:
    """Connect to the Windows Service Control Manager and block until stopped."""
    if sys.platform != "win32":
        _write_stderr("win_service.py requires Windows Service Control Manager (win32)\n")
        return 1

    advapi32 = _load_win32_advapi32()
    controller = ServiceController(advapi32)
    service_main_t, _ = _make_callback_types()
    service_main_cb = service_main_t(controller.service_main)

    table = (SERVICE_TABLE_ENTRYW * 2)()
    table[0].lpServiceName = SERVICE_NAME
    table[0].lpServiceProc = ctypes.cast(service_main_cb, ctypes.c_void_p)
    table[1].lpServiceName = None
    table[1].lpServiceProc = None

    ok = advapi32.StartServiceCtrlDispatcherW(table)
    if not ok:
        err = ctypes.get_last_error()
        _write_stderr(f"StartServiceCtrlDispatcherW failed (error={err})\n")
        return 1
    return 0


def check_types() -> int:
    """Validate ctypes structures, constants, and server.build_server without SCM."""
    expected_status_size = 7 * ctypes.sizeof(ctypes.c_uint32)
    if ctypes.sizeof(SERVICE_STATUS) != expected_status_size:
        _write_stderr(
            f"unexpected SERVICE_STATUS size: {ctypes.sizeof(SERVICE_STATUS)} != {expected_status_size}\n"
        )
        return 1

    expected_entry_size = 2 * ctypes.sizeof(ctypes.c_void_p)
    if ctypes.sizeof(SERVICE_TABLE_ENTRYW) != expected_entry_size:
        _write_stderr(
            f"unexpected SERVICE_TABLE_ENTRYW size: {ctypes.sizeof(SERVICE_TABLE_ENTRYW)} != {expected_entry_size}\n"
        )
        return 1

    if SERVICE_NAME != "mail-keygate":
        _write_stderr(f"unexpected SERVICE_NAME: {SERVICE_NAME!r}\n")
        return 1

    if (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN) != 0x05:
        _write_stderr("unexpected SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN mask\n")
        return 1

    if not callable(getattr(server_mod, "build_server", None)):
        _write_stderr("server.build_server is missing or not callable\n")
        return 1

    _make_callback_types()
    if sys.stdout is not None:
        try:
            sys.stdout.write(f"OK service={SERVICE_NAME} status_bytes={ctypes.sizeof(SERVICE_STATUS)}\n")
            sys.stdout.flush()
        except (OSError, ValueError):
            pass
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args == ["--check-types"]:
        return check_types()
    if args:
        _write_stderr("usage: win_service.py [--check-types]\n")
        return 2
    return run_service()


if __name__ == "__main__":
    raise SystemExit(main())
