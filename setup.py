"""Copy sandbox runtime files into the installed sentinel package.

The canonical docker/ tree stays at the repo root for local builds and docs.
Wheels ship the same files under sentinel/docker so `pip install skilltrace`
can still build the sandbox image.
"""

from pathlib import Path
import shutil

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py

DOCKER_RUNTIME_FILES = (
    "Dockerfile",
    "dnsmasq.conf",
    "entrypoint.sh",
    "mitmproxy-addon.py",
    "node_preload.cjs",
    "sitecustomize.py",
    "sleep_clamp.c",
)


class build_py(_build_py):
    def run(self):
        super().run()
        source = Path(__file__).resolve().parent / "docker"
        dest = Path(self.build_lib) / "sentinel" / "docker"
        dest.mkdir(parents=True, exist_ok=True)
        for name in DOCKER_RUNTIME_FILES:
            shutil.copy2(source / name, dest / name)


setup(cmdclass={"build_py": build_py})
