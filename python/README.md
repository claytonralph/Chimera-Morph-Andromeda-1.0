# chimera-morph

Control the [Chimera VPN](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0) app from Python: turn it on and off, read its status and its logs.

```sh
pip install chimera-morph
```

**You also need the Chimera app** for Windows, Mac or Linux from the [releases page](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases), and a profile (`.conf`) from your own Chimera server. This package contains no VPN of its own. It needs nothing else: Python 3.9 or newer, no other packages.

## Use it

Run Python as administrator (Windows) or root (Mac and Linux), as the app itself needs that.

```python
from chimera_morph import Chimera

with Chimera.launch("/opt/chimera/chimera") as vpn:   # on Windows: r"C:\Program Files\Chimera\chimera.exe"
                                                      # on a Mac: "/Applications/Chimera.app/Contents/MacOS/Chimera"
    vpn.connect("client1.conf")
    status = vpn.wait_healthy()
    print("transport:", status["autopilot"]["active"])
    input("VPN on. Press Enter to turn it off. ")
```

Leaving the `with` block turns the VPN off and closes the app.

By default the VPN only stays on if all traffic goes through it and the kill switch is on. If not, `connect` turns it off again and raises an error. For a profile that is meant to carry only some traffic, use `connect(profile, require_protection=False)`.

An app that is already running can be controlled with the private address it printed:

```python
vpn = Chimera("http://127.0.0.1:41234#token")
```

Anyone on the computer who has that address controls the VPN. Treat it like a password.

| Method | What it does |
|---|---|
| `connect(profile)` | Turn the VPN on. Takes a file path or the profile text |
| `wait_healthy(timeout=60)` | Wait until traffic really flows |
| `status()` | Everything the app knows, as a dictionary |
| `disconnect()` | Turn the VPN off |
| `restore_internet()` | Remove a block left by an app that crashed |
| `logs()` | Recent log lines |
| `generate_keys()` | A new key pair |
| `quit()` | Turn the VPN off and close the app |

Anything that goes wrong raises `ChimeraError` with the app's own message.

## Command line

```sh
sudo chimera-morph run /opt/chimera/chimera client1.conf   # on until Ctrl+C
CHIMERA_URL='http://127.0.0.1:41234#token' chimera-morph status
```

## Status

Experimental. There has been no independent security review. Made for Chimera 1.2.0. Apache License 2.0.
