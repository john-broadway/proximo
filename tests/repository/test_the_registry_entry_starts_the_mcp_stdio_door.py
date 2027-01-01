"""The entry of the MCP registry (`server.json`) starts the MCP stdio door (`docs/NAMES.md`, section 3).

The registry runs a PyPI package by the command that has the name of the package. Proximo has no such
command: a command has the name of its door. So the entry names the container image, which starts
`proximo-mcp-stdio`. The registry lists an image only when its label holds the name of the entry."""
from __future__ import annotations

import json
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import version_tools  # noqa: E402

ENTRY = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]


def test_the_entry_names_the_image_and_no_package_of_pypi():
    (package,) = ENTRY["packages"]
    assert package["registryType"] == "oci"
    assert package["transport"] == {"type": "stdio"}
    assert "version" not in package and "runtimeHint" not in package      # the tag of an image is its version
    assert package["identifier"] == f"ghcr.io/john-broadway/proximo:{PROJECT['version']}"


def test_no_command_has_the_name_of_the_package():
    """This is why the entry cannot name the PyPI package: the registry would start this command."""
    assert PROJECT["name"] not in PROJECT["scripts"]


def test_the_image_starts_the_mcp_stdio_door():
    (entrypoint,) = re.findall(r"^ENTRYPOINT (.+)$", DOCKERFILE, re.M)
    assert json.loads(entrypoint) == ["proximo-mcp-stdio"]
    assert "proximo-mcp-stdio" in PROJECT["scripts"]


def test_the_label_of_the_image_holds_the_name_of_the_entry():
    (label,) = re.findall(r'^LABEL io\.modelcontextprotocol\.server\.name="([^"]+)"$', DOCKERFILE, re.M)
    assert label == ENTRY["name"]
    last_stage = DOCKERFILE.rsplit("\nFROM ", 1)[1]
    assert "io.modelcontextprotocol.server.name" in last_stage      # a label of the build stage is not in the image


def test_the_image_of_the_entry_is_the_image_that_the_release_pushes():
    release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    assert "IMAGE: ghcr.io/${{ github.repository }}" in release
    assert "type=semver,pattern={{version}}" in release                 # the tag is the version with no `v`
    assert ENTRY["repository"]["url"] == "https://github.com/john-broadway/proximo"


def _sandbox(tmp_path: pathlib.Path, version: str, tag: str) -> pathlib.Path:
    (tmp_path / "pyproject.toml").write_text(f'[project]\nname = "x"\nversion = "{version}"\n', encoding="utf-8")
    (tmp_path / "src/proximo").mkdir(parents=True)
    (tmp_path / "src/proximo/__init__.py").write_text(f'__version__ = "{version}"\n', encoding="utf-8")
    (tmp_path / "server.json").write_text(json.dumps({
        "name": "io.github.x/x", "version": version,
        "icons": [{"src": "https://example.invalid/a:b/c.png"}],
        "packages": [{"registryType": "oci", "identifier": f"ghcr.io/x/x:{tag}", "transport": {"type": "stdio"}}],
    }, indent=2), encoding="utf-8")
    return tmp_path


def test_the_version_tool_reads_the_tag_of_the_image_as_a_version(tmp_path):
    versions = dict(version_tools.read_server_json_versions(_sandbox(tmp_path, "1.2.3", "1.2.2")))
    assert versions["server.json packages[0] (ghcr.io/x/x:1.2.2) image tag"] == "1.2.2"
    assert versions["server.json top-level version"] == "1.2.3"


def test_the_version_tool_sets_the_tag_of_the_image(tmp_path):
    root = _sandbox(tmp_path, "1.2.3", "1.2.3")
    version_tools.set_version(root, "1.3.0")
    entry = json.loads((root / "server.json").read_text(encoding="utf-8"))
    assert entry["packages"][0]["identifier"] == "ghcr.io/x/x:1.3.0"
    assert entry["icons"][0]["src"] == "https://example.invalid/a:b/c.png"      # no other text with a colon changes
    assert all(v == "1.3.0" for _label, v in version_tools.read_server_json_versions(root))
