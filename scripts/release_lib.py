"""Shared, dependency-free release contract helpers."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit


class ToolchainError(ValueError):
    """A contract or supply-chain validation failure."""


SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-(?:(?:0|[1-9][0-9]*)|(?:[0-9]*[A-Za-z-][0-9A-Za-z-]*))"
    r"(?:\.(?:(?:0|[1-9][0-9]*)|(?:[0-9]*[A-Za-z-][0-9A-Za-z-]*)))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
TARGET_RE = re.compile(r"^[a-z0-9]+(?:[-_][a-z0-9_]+)+$")
KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_RELATIVE_PATH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
HTTPS_ABSOLUTE_URL_RE = re.compile(
    r"^https://(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)"
    r"(?::[0-9]{1,5})?(?:[/?#][^\s\\]*)?$"
)
V1_COMPONENT_PATHS = {
    "ffmpeg": "bin/ffmpeg.exe",
    "ffprobe": "bin/ffprobe.exe",
    "yt_dlp": "bin/yt-dlp.exe",
    "deno": "bin/deno.exe",
}
KNOWN_COMPONENT_KINDS = tuple(V1_COMPONENT_PATHS)
V1_COMPONENT_SOURCE_PACKAGE_IDS = {
    "ffmpeg": "ffmpeg",
    "ffprobe": "ffmpeg",
    "yt_dlp": "yt-dlp",
    "deno": "deno",
}
V1_YT_DLP_ARTIFACT_ID = "yt-dlp-win64"
V1_YT_DLP_SIGNATURE_KEY_PATH = "third_party/keys/yt-dlp-public.key"
V1_YT_DLP_SIGNATURE_FINGERPRINT = "AC0CBBE6848D6A873464AF4E57CF65933B5A7581"
V1_YT_DLP_SIGNATURE_URL = (
    "https://github.com/yt-dlp/yt-dlp/releases/download/2026.07.04/SHA2-256SUMS.sig"
)
V1_UNSIGNED_UPSTREAM_ARTIFACTS = (
    ("media-core", "ffmpeg-lgpl-win64"),
    ("web-media", "deno-win64"),
)
V1_SOURCE_PACKAGE_LICENSES = {
    "ffmpeg": "LGPL-2.1-or-later",
    "yt-dlp": "Unlicense",
    "deno": "MIT",
}
V1_COMPONENT_FILE_LICENSE_CONCLUSIONS = {
    "ffmpeg": "LGPL-2.1-or-later",
    "ffprobe": "LGPL-2.1-or-later",
    # The standalone is a PyInstaller bundle with third-party licenses listed
    # in the included THIRD_PARTY_LICENSES file.  v1 does not inventory those
    # embedded dependencies, so it cannot make a concluded executable claim.
    "yt_dlp": "NOASSERTION",
    "deno": "MIT",
}
V1_COMPONENT_LICENSE_EXPRESSIONS = {
    "media-core": "LGPL-2.1-or-later",
    "web-media": "Unlicense AND MIT",
}
V1_SPDX_LICENSE_IDS = frozenset(V1_SOURCE_PACKAGE_LICENSES.values())
SPDX_LEXEME_RE = re.compile(r"\s*(AND|OR|\(|\)|[A-Za-z0-9.+-]+)")
MAX_U64 = (1 << 64) - 1
MAX_VERSION_BYTES = 120
# These are the v1 candidate extraction limits.  Keep the consumer and release
# validators aligned so a candidate accepted by promotion cannot exceed the
# installer extraction boundary.
CANDIDATE_ARCHIVE_MAX_MEMBERS = 1024
CANDIDATE_ARCHIVE_MAX_UNCOMPRESSED_BYTES = 1610612736  # 1.5 GiB


def fail(message: str) -> None:
    raise ToolchainError(message)


def validate_spdx_expression(value: Any, name: str) -> str:
    """Validate the restricted SPDX-expression vocabulary used by v1 sources.

    v1 intentionally recognizes only the reviewed license identifiers used by
    its three upstream source packages.  Keeping both the expression grammar
    and identifier set in code prevents an arbitrary future string from being
    emitted as an SPDX ``licenseDeclared`` value without a contract update.
    """

    if not isinstance(value, str) or not value:
        fail(f"{name} must be a non-empty SPDX license expression")
    tokens: list[str] = []
    position = 0
    while position < len(value):
        match = SPDX_LEXEME_RE.match(value, position)
        if match is None:
            fail(f"{name} is not a valid SPDX license expression")
        tokens.append(match.group(1))
        position = match.end()
    if not tokens:
        fail(f"{name} is not a valid SPDX license expression")

    index = 0

    def parse_term() -> None:
        nonlocal index
        if index >= len(tokens):
            fail(f"{name} is not a valid SPDX license expression")
        token = tokens[index]
        if token == "(":
            index += 1
            parse_expression()
            if index >= len(tokens) or tokens[index] != ")":
                fail(f"{name} is not a valid SPDX license expression")
            index += 1
            return
        if token in {"AND", "OR", ")"} or token not in V1_SPDX_LICENSE_IDS:
            fail(f"{name} contains an unsupported SPDX license identifier: {token!r}")
        index += 1

    def parse_expression() -> None:
        nonlocal index
        parse_term()
        while index < len(tokens) and tokens[index] in {"AND", "OR"}:
            index += 1
            parse_term()

    parse_expression()
    if index != len(tokens):
        fail(f"{name} is not a valid SPDX license expression")
    return value


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            fail(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def load_json(path: Path) -> Any:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        fail(f"cannot read {path}: {exc}")
    try:
        return json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        fail(f"invalid JSON in {path}: {exc}")


def compact_json_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        fail(f"cannot create canonical JSON: {exc}")


def write_bytes_atomic(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        handle.write(content)
    try:
        os.replace(temporary, path)
    except OSError:
        temporary.unlink(missing_ok=True)
        raise


def write_compact_json(path: Path, value: Any) -> None:
    write_bytes_atomic(path, compact_json_bytes(value) + b"\n")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_sha256(path: Path, expected: str, label: str | None = None) -> None:
    if not SHA256_RE.fullmatch(expected):
        fail(f"invalid expected SHA-256 for {label or path}: {expected!r}")
    actual = sha256_file(path)
    if actual != expected:
        fail(
            f"SHA-256 mismatch for {label or path}: expected {expected}, got {actual}"
        )


def safe_relpath(value: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        fail("path must be a string")
    if value == "" and allow_empty:
        return ""
    if not value or value.strip() == "" or "\x00" in value or "\\" in value:
        fail(f"unsafe path: {value!r}")
    if value.startswith("/") or re.match(r"^[A-Za-z]:", value):
        fail(f"absolute or drive-qualified path: {value!r}")
    if not SAFE_RELATIVE_PATH_RE.fullmatch(value):
        fail(f"unsafe path characters: {value!r}")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        fail(f"unsafe path traversal or normalization: {value!r}")
    return "/".join(parts)


def safe_destination(root: Path, relative: str) -> Path:
    normalized = safe_relpath(relative)
    candidate = root.joinpath(*normalized.split("/"))
    root_resolved = root.resolve()
    try:
        candidate.resolve().relative_to(root_resolved)
    except ValueError:
        fail(f"destination escapes root: {relative!r}")
    return candidate


def _zip_member_name(info: zipfile.ZipInfo) -> str | None:
    name = info.filename
    if name.endswith("/"):
        name = name[:-1]
    if not name:
        return None
    return safe_relpath(name)


def inspect_zip(
    archive: Path, *, max_members: int, max_uncompressed_bytes: int
) -> list[tuple[zipfile.ZipInfo, str | None]]:
    if max_members < 1 or max_uncompressed_bytes < 0:
        fail("invalid ZIP extraction limits")
    try:
        with zipfile.ZipFile(archive) as source:
            infos = source.infolist()
    except (OSError, zipfile.BadZipFile) as exc:
        fail(f"cannot inspect ZIP {archive}: {exc}")
    if len(infos) > max_members:
        fail(f"ZIP has too many members ({len(infos)} > {max_members})")

    total_size = 0
    seen: set[str] = set()
    result: list[tuple[zipfile.ZipInfo, str | None]] = []
    for info in infos:
        unix_mode = info.external_attr >> 16
        if stat.S_ISLNK(unix_mode):
            fail(f"ZIP contains symlink: {info.filename!r}")
        normalized = _zip_member_name(info)
        if normalized is not None:
            if normalized in seen:
                fail(f"ZIP contains duplicate normalized member: {normalized!r}")
            seen.add(normalized)
        if not info.is_dir():
            total_size += info.file_size
            if total_size > max_uncompressed_bytes:
                fail(
                    "ZIP uncompressed size exceeds limit "
                    f"({total_size} > {max_uncompressed_bytes})"
                )
        result.append((info, normalized))
    return result


def safe_extract_zip(
    archive: Path, destination: Path, *, max_members: int, max_uncompressed_bytes: int
) -> None:
    members = inspect_zip(
        archive,
        max_members=max_members,
        max_uncompressed_bytes=max_uncompressed_bytes,
    )
    if destination.exists() and any(destination.iterdir()):
        fail(f"refusing to extract into non-empty directory: {destination}")
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as source:
        for info, normalized in members:
            if normalized is None:
                continue
            target = safe_destination(destination, normalized)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.open(info, "r") as input_handle, target.open("xb") as output_handle:
                shutil.copyfileobj(input_handle, output_handle, length=1024 * 1024)


def deterministic_zip(source_root: Path, output: Path) -> None:
    """Write a byte-stable, stored ZIP from a clean staging tree.

    ZIP_STORED avoids zlib-version drift. Every entry has a fixed DOS timestamp
    and mode, and the lexical relative-path order is the archive order.
    """

    files: list[tuple[str, Path]] = []
    for candidate in source_root.rglob("*"):
        if candidate.is_symlink():
            fail(f"refusing to package symlink: {candidate}")
        if candidate.is_file():
            relative = candidate.relative_to(source_root).as_posix()
            files.append((safe_relpath(relative), candidate))
    files.sort(key=lambda pair: pair[0])
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.comment = b""
        for relative, source in files:
            info = zipfile.ZipInfo(filename=relative, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.compress_type = zipfile.ZIP_STORED
            with source.open("rb") as input_handle, archive.open(info, "w") as output_handle:
                shutil.copyfileobj(input_handle, output_handle, length=1024 * 1024)


def _required_mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        fail(f"{name} must be an object")
    return value


def _check_exact_keys(value: dict[str, Any], allowed: set[str], name: str) -> None:
    extra = set(value) - allowed
    if extra:
        fail(f"{name} has unknown fields: {', '.join(sorted(extra))}")


def _check_sha_field(value: Any, name: str) -> None:
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        fail(f"{name} must be a lowercase SHA-256")


def _check_optional_size(value: dict[str, Any], name: str) -> None:
    if "size_bytes" in value and (
        type(value["size_bytes"]) is not int
        or value["size_bytes"] < 0
        or value["size_bytes"] > MAX_U64
    ):
        fail(f"{name}.size_bytes must be a u64")


def _validate_https_absolute_url(value: Any, name: str) -> None:
    if not isinstance(value, str) or not HTTPS_ABSOLUTE_URL_RE.fullmatch(value):
        fail(f"{name} must be an HTTPS URL with a non-empty host")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        fail(f"{name} has an invalid HTTPS authority: {exc}")
    if parsed.scheme != "https" or not parsed.hostname or (port is not None and port > 65535):
        fail(f"{name} must be an HTTPS URL with a non-empty host")


def _validate_archive(value: Any, name: str) -> dict[str, Any]:
    archive = _required_mapping(value, name)
    _check_exact_keys(archive, {"url", "sha256", "size_bytes"}, name)
    if set(("url", "sha256")) - set(archive):
        fail(f"{name} requires url and sha256")
    if not isinstance(archive["url"], str):
        fail(f"{name}.url must be https or a ./ relative URL")
    if archive["url"].startswith("https://"):
        _validate_https_absolute_url(archive["url"], f"{name}.url")
    elif archive["url"].startswith("./"):
        try:
            safe_relpath(archive["url"][2:])
        except ToolchainError as exc:
            fail(f"{name}.url has an unsafe relative archive path: {exc}")
    else:
        fail(f"{name}.url must be https or a ./ relative URL")
    _check_sha_field(archive["sha256"], f"{name}.sha256")
    _check_optional_size(archive, name)
    return archive


def _validate_component(value: Any, name: str) -> dict[str, Any]:
    component = _required_mapping(value, name)
    _check_exact_keys(component, {"kind", "path", "sha256", "size_bytes"}, name)
    if set(("kind", "path", "sha256")) - set(component):
        fail(f"{name} requires kind, path, and sha256")
    if component["kind"] not in KNOWN_COMPONENT_KINDS:
        fail(f"{name}.kind is not a v1 component kind")
    path = component["path"]
    if not isinstance(path, str) or not SAFE_RELATIVE_PATH_RE.fullmatch(path):
        fail(f"{name}.path has unsupported characters")
    safe_relpath(path)
    expected_path = V1_COMPONENT_PATHS[component["kind"]]
    if path != expected_path:
        fail(f"{name}.path must be the fixed v1 executable path {expected_path!r}")
    _check_sha_field(component["sha256"], f"{name}.sha256")
    _check_optional_size(component, name)
    return component


def validate_payload(payload: Any) -> dict[str, Any]:
    root = _required_mapping(payload, "manifest payload")
    _check_exact_keys(root, {"schema_version", "version", "platforms"}, "manifest payload")
    if set(("schema_version", "version", "platforms")) != set(root):
        fail("manifest payload requires schema_version, version, and platforms")
    if type(root["schema_version"]) is not int or root["schema_version"] != 1:
        fail("only schema_version 1 is supported")
    if (
        not isinstance(root["version"], str)
        or len(root["version"].encode("utf-8")) > MAX_VERSION_BYTES
        or not SEMVER_RE.fullmatch(root["version"])
    ):
        fail("manifest version must be a SemVer value no longer than 120 UTF-8 bytes")
    platforms = root["platforms"]
    if not isinstance(platforms, list) or len(platforms) != 1:
        fail("manifest v1 must contain exactly one platform")
    targets: set[str] = set()
    for index, platform_value in enumerate(platforms):
        name = f"platforms[{index}]"
        platform = _required_mapping(platform_value, name)
        _check_exact_keys(platform, {"target", "archive", "components"}, name)
        if set(("target", "archive", "components")) != set(platform):
            fail(f"{name} requires target, archive, and components")
        target = platform["target"]
        if target != "windows-x86_64":
            fail(f"{name}.target must be the v1 windows-x86_64 target")
        if target in targets:
            fail(f"duplicate manifest target: {target}")
        targets.add(target)
        _validate_archive(platform["archive"], f"{name}.archive")
        components = platform["components"]
        if not isinstance(components, list) or not components:
            fail(f"{name}.components must be a non-empty array")
        kinds: set[str] = set()
        paths: set[str] = set()
        for component_index, component_value in enumerate(components):
            component = _validate_component(
                component_value, f"{name}.components[{component_index}]"
            )
            if component["kind"] in kinds:
                fail(f"duplicate component kind for {target}: {component['kind']}")
            if component["path"] in paths:
                fail(f"duplicate component path for {target}: {component['path']}")
            kinds.add(component["kind"])
            paths.add(component["path"])
        if kinds != set(KNOWN_COMPONENT_KINDS):
            fail(f"{name} must contain exactly the v1 component kinds")
    return root


def validate_manifest(manifest: Any) -> dict[str, Any]:
    root = _required_mapping(manifest, "manifest")
    _check_exact_keys(
        root, {"schema_version", "version", "platforms", "signature"}, "manifest"
    )
    if "signature" not in root:
        fail("manifest requires signature")
    validate_payload({key: root[key] for key in ("schema_version", "version", "platforms") if key in root})
    signature = _required_mapping(root["signature"], "signature")
    _check_exact_keys(signature, {"algorithm", "key_id", "value"}, "signature")
    if set(("algorithm", "key_id", "value")) != set(signature):
        fail("signature requires algorithm, key_id, and value")
    if signature["algorithm"] != "ed25519":
        fail("only ed25519 manifest signatures are supported")
    if not isinstance(signature["key_id"], str) or not KEY_ID_RE.fullmatch(signature["key_id"]):
        fail("signature key_id is invalid")
    if not isinstance(signature["value"], str):
        fail("signature value must be base64")
    try:
        raw_signature = base64.b64decode(signature["value"], validate=True)
    except (ValueError, TypeError) as exc:
        fail(f"signature value is not strict base64: {exc}")
    if len(raw_signature) != 64:
        fail("Ed25519 manifest signature must decode to 64 bytes")
    return root


def canonical_manifest_payload(payload_or_manifest: Any) -> bytes:
    """Return the v1 byte sequence covered by the Ed25519 signature."""

    if not isinstance(payload_or_manifest, dict):
        fail("manifest payload must be an object")
    payload = {
        key: payload_or_manifest[key]
        for key in ("schema_version", "version", "platforms")
        if key in payload_or_manifest
    }
    validate_payload(payload)

    canonical_platforms: list[dict[str, Any]] = []
    for platform in payload["platforms"]:
        archive = {
            "url": platform["archive"]["url"],
            "sha256": platform["archive"]["sha256"],
        }
        if "size_bytes" in platform["archive"]:
            archive["size_bytes"] = platform["archive"]["size_bytes"]
        components: list[dict[str, Any]] = []
        for component in platform["components"]:
            canonical_component = {
                "kind": component["kind"],
                "path": component["path"],
                "sha256": component["sha256"],
            }
            if "size_bytes" in component:
                canonical_component["size_bytes"] = component["size_bytes"]
            components.append(canonical_component)
        canonical_platforms.append(
            {
                "target": platform["target"],
                "archive": archive,
                "components": components,
            }
        )
    return compact_json_bytes(
        {
            "schema_version": payload["schema_version"],
            "version": payload["version"],
            "platforms": canonical_platforms,
        }
    )


def source_components(config: dict[str, Any]) -> Iterable[dict[str, Any]]:
    components = config.get("components")
    if not isinstance(components, list):
        fail("source config components must be an array")
    return components


def source_artifacts_by_kind(config: dict[str, Any], target: str) -> dict[str, dict[str, Any]]:
    """Return the explicitly reviewed upstream artifact for each v1 executable."""

    artifacts: dict[str, dict[str, Any]] = {}
    for component in source_components(config):
        platform = component["platforms"].get(target)
        if platform is None:
            fail(f"{component['id']} lacks configured platform {target}")
        for artifact in platform["artifacts"]:
            for mapping in artifact["extract"]["files"]:
                kind = mapping.get("kind")
                if kind is None:
                    continue
                if kind in artifacts:
                    fail(f"duplicate upstream artifact provenance for v1 component {kind}")
                artifacts[kind] = artifact
    if set(artifacts) != set(KNOWN_COMPONENT_KINDS):
        fail(f"{target} lacks explicit upstream artifact provenance for a v1 component")
    return artifacts


def source_packages_by_id(config: dict[str, Any], target: str) -> dict[str, dict[str, Any]]:
    """Return one canonical source package per ID, rejecting conflicting provenance."""

    packages: dict[str, dict[str, Any]] = {}
    for artifact in source_artifacts_by_kind(config, target).values():
        source_package = artifact["source_package"]
        source_id = source_package["id"]
        existing = packages.setdefault(source_id, source_package)
        if existing != source_package:
            fail(
                "source packages sharing an SPDX identity must have identical "
                f"reviewed metadata: {source_id}"
            )
    return packages


def _validate_url(value: Any, name: str) -> None:
    _validate_https_absolute_url(value, name)


def _validate_filename(value: Any, name: str) -> None:
    if not isinstance(value, str) or "/" in value or "\\" in value or not value:
        fail(f"{name} must be a basename")
    safe_relpath(value)


def validate_source_config(config: Any) -> dict[str, Any]:
    root = _required_mapping(config, "source config")
    _check_exact_keys(root, {"schema_version", "default_platforms", "components"}, "source config")
    if type(root.get("schema_version")) is not int or root["schema_version"] != 1:
        fail("source config schema_version must be 1")
    default_platforms = root.get("default_platforms")
    if not isinstance(default_platforms, list) or not default_platforms:
        fail("source config default_platforms must be a non-empty array")
    if len(default_platforms) != len(set(default_platforms)):
        fail("source config has duplicate default platforms")
    for target in default_platforms:
        if not isinstance(target, str) or not TARGET_RE.fullmatch(target):
            fail(f"invalid default platform: {target!r}")

    components = root.get("components")
    if not isinstance(components, list) or not components:
        fail("source config components must be a non-empty array")
    ids: set[str] = set()
    component_by_id: dict[str, dict[str, Any]] = {}
    for index, component_value in enumerate(components):
        name = f"components[{index}]"
        component = _required_mapping(component_value, name)
        _check_exact_keys(component, {"id", "version", "depends_on", "license", "platforms"}, name)
        required = {"id", "version", "depends_on", "license", "platforms"}
        if set(component) != required:
            fail(f"{name} has missing fields")
        component_id = component["id"]
        if not isinstance(component_id, str) or not re.fullmatch(r"[a-z][a-z0-9-]*", component_id):
            fail(f"{name}.id is invalid")
        if component_id in ids:
            fail(f"duplicate component id: {component_id}")
        ids.add(component_id)
        component_by_id[component_id] = component
        if not isinstance(component["version"], str) or not component["version"]:
            fail(f"{name}.version must be non-empty")
        if not isinstance(component["depends_on"], list) or not all(
            isinstance(dep, str) for dep in component["depends_on"]
        ):
            fail(f"{name}.depends_on must be an array of strings")
        license_info = _required_mapping(component["license"], f"{name}.license")
        _check_exact_keys(license_info, {"spdx", "notice"}, f"{name}.license")
        if not all(isinstance(license_info.get(field), str) and license_info[field] for field in ("spdx", "notice")):
            fail(f"{name}.license must include spdx and notice")
        validate_spdx_expression(license_info["spdx"], f"{name}.license.spdx")
        platforms = _required_mapping(component["platforms"], f"{name}.platforms")
        for target, platform_value in platforms.items():
            if not TARGET_RE.fullmatch(target):
                fail(f"{name}.platforms has invalid target {target!r}")
            platform = _required_mapping(platform_value, f"{name}.platforms.{target}")
            _check_exact_keys(platform, {"artifacts", "supplemental_files"}, f"{name}.platforms.{target}")
            artifacts = platform.get("artifacts")
            supplements = platform.get("supplemental_files")
            if not isinstance(artifacts, list) or not artifacts or not isinstance(supplements, list):
                fail(f"{name}.platforms.{target} must contain artifacts and supplemental_files")
            artifact_ids: set[str] = set()
            for artifact_index, artifact_value in enumerate(artifacts):
                artifact_name = f"{name}.platforms.{target}.artifacts[{artifact_index}]"
                artifact = _required_mapping(artifact_value, artifact_name)
                _check_exact_keys(
                    artifact,
                    {
                        "id",
                        "filename",
                        "url",
                        "sha256",
                        "source_package",
                        "upstream_checksum",
                        "extract",
                    },
                    artifact_name,
                )
                if set(artifact) != {
                    "id",
                    "filename",
                    "url",
                    "sha256",
                    "source_package",
                    "upstream_checksum",
                    "extract",
                }:
                    fail(f"{artifact_name} has missing fields")
                if not isinstance(artifact["id"], str) or artifact["id"] in artifact_ids:
                    fail(f"{artifact_name}.id must be unique")
                artifact_ids.add(artifact["id"])
                _validate_filename(artifact["filename"], f"{artifact_name}.filename")
                _validate_url(artifact["url"], f"{artifact_name}.url")
                _check_sha_field(artifact["sha256"], f"{artifact_name}.sha256")
                source_package = _required_mapping(
                    artifact["source_package"], f"{artifact_name}.source_package"
                )
                _check_exact_keys(
                    source_package,
                    {
                        "id",
                        "name",
                        "version",
                        "license",
                        "file_license_concluded",
                        "notice",
                        "download_location",
                    },
                    f"{artifact_name}.source_package",
                )
                if set(source_package) != {
                    "id",
                    "name",
                    "version",
                    "license",
                    "file_license_concluded",
                    "notice",
                    "download_location",
                }:
                    fail(f"{artifact_name}.source_package has missing fields")
                if not isinstance(source_package["id"], str) or not re.fullmatch(
                    r"[a-z][a-z0-9-]*", source_package["id"]
                ):
                    fail(f"{artifact_name}.source_package.id is invalid")
                if not all(
                    isinstance(source_package[field], str) and source_package[field]
                    for field in ("name", "version", "license", "notice")
                ):
                    fail(f"{artifact_name}.source_package requires non-empty metadata")
                validate_spdx_expression(
                    source_package["license"], f"{artifact_name}.source_package.license"
                )
                if source_package["file_license_concluded"] != "NOASSERTION":
                    validate_spdx_expression(
                        source_package["file_license_concluded"],
                        f"{artifact_name}.source_package.file_license_concluded",
                    )
                _validate_url(
                    source_package["download_location"],
                    f"{artifact_name}.source_package.download_location",
                )
                if source_package["download_location"] != artifact["url"]:
                    fail(f"{artifact_name}.source_package.download_location must equal the pinned artifact URL")
                upstream = _required_mapping(artifact["upstream_checksum"], f"{artifact_name}.upstream_checksum")
                _check_exact_keys(upstream, {"url", "filename", "expected_entry", "signature"}, f"{artifact_name}.upstream_checksum")
                if set(upstream) - {"url", "filename", "expected_entry", "signature"}:
                    fail(f"{artifact_name}.upstream_checksum has unknown fields")
                for field in ("url", "filename", "expected_entry"):
                    if field not in upstream:
                        fail(f"{artifact_name}.upstream_checksum requires {field}")
                _validate_url(upstream["url"], f"{artifact_name}.upstream_checksum.url")
                _validate_filename(upstream["filename"], f"{artifact_name}.upstream_checksum.filename")
                _validate_filename(upstream["expected_entry"], f"{artifact_name}.upstream_checksum.expected_entry")
                if "signature" in upstream:
                    signature = _required_mapping(upstream["signature"], f"{artifact_name}.upstream_checksum.signature")
                    _check_exact_keys(signature, {"url", "key_path", "fingerprint"}, f"{artifact_name}.upstream_checksum.signature")
                    _validate_url(signature.get("url"), f"{artifact_name}.upstream_checksum.signature.url")
                    if not isinstance(signature.get("key_path"), str):
                        fail(f"{artifact_name}.upstream_checksum.signature.key_path must be a path")
                    safe_relpath(signature["key_path"])
                    if not isinstance(signature.get("fingerprint"), str) or not re.fullmatch(r"[A-F0-9]{40}", signature["fingerprint"]):
                        fail(f"{artifact_name}.upstream_checksum.signature.fingerprint must be an uppercase OpenPGP fingerprint")
                extract = _required_mapping(artifact["extract"], f"{artifact_name}.extract")
                allowed_extract = {"format", "files"} if extract.get("format") == "direct" else {"format", "root", "max_members", "max_uncompressed_bytes", "files"}
                _check_exact_keys(extract, allowed_extract, f"{artifact_name}.extract")
                if extract.get("format") not in ("direct", "zip") or not isinstance(extract.get("files"), list) or not extract["files"]:
                    fail(f"{artifact_name}.extract is invalid")
                if extract["format"] == "zip":
                    safe_relpath(extract.get("root"), allow_empty=True)
                    if type(extract.get("max_members")) is not int or extract["max_members"] < 1:
                        fail(f"{artifact_name}.extract.max_members must be positive")
                    if (
                        type(extract.get("max_uncompressed_bytes")) is not int
                        or extract["max_uncompressed_bytes"] < 0
                        or extract["max_uncompressed_bytes"] > MAX_U64
                    ):
                        fail(f"{artifact_name}.extract.max_uncompressed_bytes must be a u64")
                for file_index, file_value in enumerate(extract["files"]):
                    file_name = f"{artifact_name}.extract.files[{file_index}]"
                    file_info = _required_mapping(file_value, file_name)
                    _check_exact_keys(file_info, {"source", "destination", "kind"}, file_name)
                    if set(file_info) - {"source", "destination", "kind"} or not {"source", "destination"}.issubset(file_info):
                        fail(f"{file_name} requires source and destination")
                    safe_relpath(file_info["source"])
                    safe_relpath(file_info["destination"])
                    if "kind" in file_info and file_info["kind"] not in KNOWN_COMPONENT_KINDS:
                        fail(f"{file_name}.kind is invalid")
            supplemental_names: set[str] = set()
            for supplemental_index, supplemental_value in enumerate(supplements):
                supplemental_name = f"{name}.platforms.{target}.supplemental_files[{supplemental_index}]"
                supplemental = _required_mapping(supplemental_value, supplemental_name)
                _check_exact_keys(supplemental, {"filename", "url", "sha256", "destination"}, supplemental_name)
                if set(supplemental) != {"filename", "url", "sha256", "destination"}:
                    fail(f"{supplemental_name} has missing fields")
                _validate_filename(supplemental["filename"], f"{supplemental_name}.filename")
                if supplemental["filename"] in supplemental_names:
                    fail(f"duplicate supplemental filename: {supplemental['filename']}")
                supplemental_names.add(supplemental["filename"])
                _validate_url(supplemental["url"], f"{supplemental_name}.url")
                _check_sha_field(supplemental["sha256"], f"{supplemental_name}.sha256")
                safe_relpath(supplemental["destination"])

    for component in components:
        for dependency in component["depends_on"]:
            if dependency not in component_by_id or dependency == component["id"]:
                fail(f"invalid dependency {dependency!r} for {component['id']}")
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(component_id: str) -> None:
        if component_id in visiting:
            fail("source component dependency cycle")
        if component_id in visited:
            return
        visiting.add(component_id)
        for dependency in component_by_id[component_id]["depends_on"]:
            visit(dependency)
        visiting.remove(component_id)
        visited.add(component_id)

    for component_id in component_by_id:
        visit(component_id)
    for target in default_platforms:
        kinds: list[str] = []
        source_ids_by_kind: dict[str, str] = {}
        for component in components:
            platform = component["platforms"].get(target)
            if platform is None:
                fail(f"{component['id']} lacks default platform {target}")
            for artifact in platform["artifacts"]:
                for entry in artifact["extract"]["files"]:
                    if "kind" not in entry:
                        continue
                    kind = entry["kind"]
                    kinds.append(kind)
                    source_ids_by_kind[kind] = artifact["source_package"]["id"]
        if set(kinds) != set(KNOWN_COMPONENT_KINDS) or len(kinds) != len(KNOWN_COMPONENT_KINDS):
            fail(f"{target} must produce every v1 component exactly once")
        if source_ids_by_kind != V1_COMPONENT_SOURCE_PACKAGE_IDS:
            fail(f"{target} must map v1 executables to explicit FFmpeg, yt-dlp, and Deno source packages")
    if {
        component_id: component_by_id[component_id]["license"]["spdx"]
        for component_id in V1_COMPONENT_LICENSE_EXPRESSIONS
    } != V1_COMPONENT_LICENSE_EXPRESSIONS:
        fail("v1 component license expressions must remain the reviewed SPDX policy")

    def v1_artifact(component_id: str, artifact_id: str) -> dict[str, Any]:
        component = component_by_id.get(component_id)
        if component is None:
            fail(f"v1 source config is missing component group {component_id}")
        platform = component["platforms"].get("windows-x86_64")
        if platform is None:
            fail(f"v1 source config is missing windows-x86_64 for {component_id}")
        artifact = next((item for item in platform["artifacts"] if item["id"] == artifact_id), None)
        if artifact is None:
            fail(f"v1 source config is missing required artifact {artifact_id}")
        return artifact

    yt_dlp = v1_artifact("web-media", V1_YT_DLP_ARTIFACT_ID)
    yt_signature = yt_dlp["upstream_checksum"].get("signature")
    if (
        not isinstance(yt_signature, dict)
        or yt_signature.get("url") != V1_YT_DLP_SIGNATURE_URL
        or yt_signature.get("key_path") != V1_YT_DLP_SIGNATURE_KEY_PATH
        or yt_signature.get("fingerprint") != V1_YT_DLP_SIGNATURE_FINGERPRINT
    ):
        fail("yt-dlp v1 source must retain the reviewed detached checksum signature and key pin")
    source_packages = source_packages_by_id(root, "windows-x86_64")
    source_package_licenses = {
        source_id: source_package["license"]
        for source_id, source_package in source_packages.items()
    }
    if source_package_licenses != V1_SOURCE_PACKAGE_LICENSES:
        fail("v1 source package licenses must remain the reviewed SPDX policy")
    file_license_conclusions = {
        kind: artifact["source_package"]["file_license_concluded"]
        for kind, artifact in source_artifacts_by_kind(root, "windows-x86_64").items()
    }
    if file_license_conclusions != V1_COMPONENT_FILE_LICENSE_CONCLUSIONS:
        fail("v1 executable license conclusions must remain the reviewed SPDX policy")
    for component_id, artifact_id in V1_UNSIGNED_UPSTREAM_ARTIFACTS:
        if "signature" in v1_artifact(component_id, artifact_id)["upstream_checksum"]:
            fail(f"{artifact_id} is explicitly unsigned by the v1 upstream-verification policy")
    return root
