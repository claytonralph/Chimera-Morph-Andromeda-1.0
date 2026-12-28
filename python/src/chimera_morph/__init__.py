# SPDX-License-Identifier: Apache-2.0
"""Control the Chimera VPN app from Python.

    from chimera_morph import Chimera

    with Chimera.launch("/opt/chimera/chimera") as vpn:
        vpn.connect("client1.conf")
        print(vpn.status()["connected"])

This package talks to the app's private local interface. It contains no VPN of
its own: the Chimera app has to be installed.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlsplit

__all__ = ["Chimera", "ChimeraError"]
__version__ = "1.1.0"

_URL = re.compile(r"(http://[\w.\[\]:]+)/?#(\S+)")


class ChimeraError(Exception):
    """The app refused a request or could not be reached.

    ``code`` is the HTTP status the app answered with, or None.
    """

    def __init__(self, message: str, code: Optional[int] = None):
        super().__init__(message)
        self.code = code


class Chimera:
    """A running Chimera app.

    Use :meth:`launch` to start the app, or pass the private address that a
    running app printed: ``Chimera("http://127.0.0.1:41234#token")``. Whoever
    has that address controls the VPN, so treat it like a password.
    """

    def __init__(self, address: str):
        m = _URL.fullmatch(address.strip())
        if not m:
            raise ValueError("expected the address the app printed, like http://127.0.0.1:41234#token")
        self._origin, self._token = m.groups()
        parts = urlsplit(self._origin)
        try:
            local = ipaddress.ip_address(parts.hostname or "").is_loopback
        except ValueError:
            local = False
        if not local or not parts.port:
            raise ValueError("the app is only ever reached on this computer (127.0.0.1)")
        self._host, self._port = str(parts.hostname), int(parts.port)
        self._process: Optional["subprocess.Popen[str]"] = None

    def __repr__(self) -> str:  # never shows the token
        return f"<Chimera at {self._origin}>"

    @classmethod
    def launch(cls, program: Union[str, "os.PathLike[str]"], timeout: float = 30) -> "Chimera":
        """Start the app at ``program`` without its browser window.

        Needs administrator rights on Windows and root on Mac and Linux, as the app
        does. Leaving a ``with`` block, or :meth:`quit`, turns the VPN off and
        closes the app again.
        """
        if not _elevated():
            raise ChimeraError("run Python as administrator" if os.name == "nt" else "run Python as root (sudo)")
        process = subprocess.Popen(
            [os.fspath(program), "--no-browser"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
            # Ctrl+C must reach only this program, which then closes the app.
            start_new_session=os.name != "nt", creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        found: List[str] = []
        said: List[str] = []
        ready = threading.Event()

        def read() -> None:
            assert process.stdout is not None
            for line in process.stdout:  # keep reading, so the app never blocks
                m = None if found else _URL.search(line)
                if m:
                    found.append(m.group(0))
                    ready.set()
                elif not found and len(said) < 20:
                    said.append(line.strip())
            process.stdout.close()
            ready.set()

        threading.Thread(target=read, daemon=True).start()
        ready.wait(timeout)
        if not found:
            process.kill()
            process.wait()
            raise ChimeraError("the app did not start: " + (" ".join(said) or f"no answer within {timeout:g} s"))
        app = cls(found[0])
        app._process = process
        return app

    def __enter__(self) -> "Chimera":
        return self

    def __exit__(self, *_: object) -> None:
        if self._process is not None:
            self.quit()

    # ---- the VPN

    def connect(self, profile: Union[str, "os.PathLike[str]"], require_protection: bool = True) -> Dict[str, Any]:
        """Turn the VPN on and return the status.

        ``profile`` is the path of a ``.conf`` file, or its text. By default
        the VPN only stays on if all traffic goes through it and the kill
        switch is on; otherwise it is turned off again and ChimeraError is
        raised. Pass ``require_protection=False`` for a profile that is meant
        to carry only some of the traffic.
        """
        text = profile if isinstance(profile, str) and "\n" in profile else Path(profile).read_text(encoding="utf-8")
        body: Dict[str, Any] = {"config": text}
        if require_protection and sys.platform != "win32":
            # The app refuses before it changes anything. On Windows it does
            # not take these requests, so there the result is checked instead.
            body.update(require_full_tunnel=True, require_netguard=True, require_dns_protection=True)
        status = self._status("POST", "/api/connect", body, timeout=200)
        if require_protection and not (status.get("full_tunnel") and status.get("kill_switch")):
            self.disconnect()
            raise ChimeraError("this profile does not send all traffic through the VPN with the kill switch on; the VPN was turned off again")
        return status

    def disconnect(self) -> Dict[str, Any]:
        """Turn the VPN off and return the status."""
        return self._status("POST", "/api/disconnect", {}, timeout=200)

    def restore_internet(self) -> Dict[str, Any]:
        """Remove a kill switch left behind by an app that crashed."""
        return self._status("POST", "/api/restore", {}, timeout=200)

    def status(self) -> Dict[str, Any]:
        """Everything the app knows about the connection.

        Useful keys: ``connected``, ``kill_switch``, ``full_tunnel``,
        ``blocked_by_earlier_session`` and ``autopilot`` (with ``active``, the
        transport in use, and ``healthy``).
        """
        deadline = time.monotonic() + 30
        while True:
            try:
                return self._status("GET", "/api/status")
            except ChimeraError as e:
                if e.code != 503 or time.monotonic() > deadline:
                    raise
                time.sleep(0.5)  # busy connecting or disconnecting

    def wait_healthy(self, timeout: float = 60) -> Dict[str, Any]:
        """Wait until traffic really flows through the VPN; return the status."""
        deadline = time.monotonic() + timeout
        while True:
            s = self.status()
            if s.get("connected") and (s.get("autopilot") or {"healthy": True}).get("healthy"):
                return s
            if time.monotonic() > deadline:
                raise ChimeraError(f"no working connection within {timeout:g} s")
            time.sleep(1)

    def logs(self) -> List[str]:
        """The app's recent log lines."""
        return list(self._call("GET", "/api/logs")["lines"])

    def generate_keys(self) -> Dict[str, str]:
        """A new key pair: ``private_key`` and ``public_key``."""
        keys: Dict[str, str] = self._call("POST", "/api/keygen", {})
        return keys

    def quit(self) -> None:
        """Turn the VPN off and close the app."""
        try:
            self._call("POST", "/api/quit", {}, timeout=200)
        except ChimeraError:
            if self._process is None or self._process.poll() is None:
                raise  # still running: the caller must know the VPN may be on
        if self._process is not None:
            try:
                self._process.wait(30)
            except subprocess.TimeoutExpired:
                raise ChimeraError("the app is still closing") from None
            self._process = None

    # ---- the local interface

    def _status(self, method: str, path: str, body: Any = None, timeout: float = 15) -> Dict[str, Any]:
        status = self._call(method, path, body, timeout)
        if not isinstance(status, dict):
            raise ChimeraError("the app gave an answer that could not be read")
        return status

    def _call(self, method: str, path: str, body: Any = None, timeout: float = 15) -> Any:
        headers = {"Authorization": "Bearer " + self._token, "Origin": self._origin, "Content-Type": "application/json"}
        # http.client ignores proxy settings and follows no redirect, so the
        # token never leaves this computer.
        connection = http.client.HTTPConnection(self._host, self._port, timeout=timeout)
        try:
            connection.request(method, path, None if body is None else json.dumps(body), headers)
            response = connection.getresponse()
            raw = response.read()
        except (OSError, http.client.HTTPException) as e:
            raise ChimeraError(f"the app does not answer: {e}") from e
        finally:
            connection.close()
        if response.status != 200:
            raise ChimeraError(raw.decode("utf-8", "replace").strip() or f"HTTP {response.status}", response.status)
        try:
            return json.loads(raw)
        except ValueError as e:
            raise ChimeraError("the app gave an answer that could not be read") from e


def _elevated() -> bool:
    if sys.platform == "win32":
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0
