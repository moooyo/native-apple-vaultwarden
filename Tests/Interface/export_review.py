#!/usr/bin/env python3
"""Export and validate named UI regression screenshot boards from Xcode .xcresult bundles.

Usage:
    python3 Tests/Interface/export_review.py --output <dir> <xcresult1> [<xcresult2> ...]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

EXPECTED_BOARDS: dict[str, list[str]] = {
    "phone": [
        "iPhone-Login",
        "iPhone-Unlock",
        "iPhone-Vault",
        "iPhone-Vault-Dark",
        "iPhone-Item",
        "iPhone-NewItem",
        "iPhone-Search",
        "iPhone-Codes",
        "iPhone-Generator",
        "iPhone-Send",
        "iPhone-Settings",
        "iPhone-Transfer",
        "iPhone-Trash",
        "iPhone-AutoFill",
    ],
    "pad": [
        "iPad-Login",
        "iPad-Unlock",
        "iPad-Vault",
        "iPad-Vault-Dark",
        "iPad-Search",
        "iPad-Codes",
        "iPad-Send",
        "iPad-Generator",
        "iPad-Settings",
    ],
}

ALL_KNOWN_BOARDS: set[str] = {
    board for boards in EXPECTED_BOARDS.values() for board in boards
}

BOARD_NAME_RE = re.compile(
    r"^(?P<board>(?:iPhone|iPad|macOS)-[A-Za-z0-9-]+?)(?:\.png)?(?:_\d+_[0-9A-Fa-f-]+)?\.png$"
)


def resolve_xcresulttool_env() -> dict[str, str]:
    """Return an environment dictionary where `xcrun xcresulttool` resolves cleanly."""
    env = os.environ.copy()
    probe = subprocess.run(
        ["xcrun", "--find", "xcresulttool"],
        env=env,
        capture_output=True,
        text=True,
    )
    if probe.returncode == 0:
        return env

    candidate_dev_dirs = [
        "/Applications/Xcode.app/Contents/Developer",
        "/Applications/Xcode-beta.app/Contents/Developer",
    ]
    for dev_dir in candidate_dev_dirs:
        tool_path = Path(dev_dir) / "usr" / "bin" / "xcresulttool"
        if tool_path.exists():
            env["DEVELOPER_DIR"] = dev_dir
            return env

    raise RuntimeError(
        "Unable to locate xcresulttool via xcrun or /Applications/Xcode.app. "
        "Set DEVELOPER_DIR to a full Xcode installation."
    )


def normalize_board_name(suggested_name: str, exported_name: str) -> str | None:
    """Extract canonical board name (without .png extension) from attachment metadata."""
    for candidate in (suggested_name, exported_name):
        base = Path(candidate).name
        match = BOARD_NAME_RE.match(base)
        if match:
            return match.group("board")

        stem = base
        while stem.lower().endswith(".png"):
            stem = stem[:-4]
        if stem in ALL_KNOWN_BOARDS:
            return stem
    return None


def validate_png(path: Path) -> tuple[int, int]:
    """Validate PNG header and IHDR chunk, returning (width, height)."""
    with path.open("rb") as handle:
        header = handle.read(24)

    if len(header) < 24:
        raise ValueError(f"{path.name}: file too small ({len(header)} bytes)")
    if header[:8] != PNG_SIGNATURE:
        raise ValueError(f"{path.name}: invalid PNG signature")

    chunk_len, chunk_type = struct.unpack(">I4s", header[8:16])
    if chunk_len != 13 or chunk_type != b"IHDR":
        raise ValueError(
            f"{path.name}: unexpected IHDR header (len={chunk_len}, type={chunk_type!r})"
        )

    width, height = struct.unpack(">II", header[16:24])
    if width <= 0 or height <= 0:
        raise ValueError(f"{path.name}: invalid dimensions {width}x{height}")

    return width, height


def detect_families_from_entry(entry: dict, attachment: dict, board_name: str | None) -> set[str]:
    """Infer device family coverage from xcresult manifest metadata."""
    families: set[str] = set()
    device_name = str(attachment.get("deviceName", "")).lower()
    test_id = str(entry.get("testIdentifier", ""))

    if "iphone" in device_name or "PhoneRegressionTests" in test_id:
        families.add("phone")
    if "ipad" in device_name or "PadRegressionTests" in test_id:
        families.add("pad")

    if board_name:
        if board_name.startswith("iPhone-"):
            families.add("phone")
        elif board_name.startswith("iPad-"):
            families.add("pad")

    return families


def export_bundle(
    bundle_path: Path,
    output_dir: Path,
    env: dict[str, str],
) -> tuple[dict[str, Path], set[str]]:
    """Export all PNG board attachments from a single .xcresult bundle."""
    if not bundle_path.exists():
        raise FileNotFoundError(f"Result bundle not found: {bundle_path}")

    exported_boards: dict[str, Path] = {}
    detected_families: set[str] = set()

    with tempfile.TemporaryDirectory(prefix="xcresult-export-") as staging_str:
        staging_dir = Path(staging_str)
        cmd = [
            "xcrun",
            "xcresulttool",
            "export",
            "attachments",
            "--path",
            str(bundle_path),
            "--output-path",
            str(staging_dir),
            "--filter",
            "*.png",
        ]
        result = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(
                f"xcresulttool failed for {bundle_path} (exit {result.returncode}):\n"
                f"{result.stderr.strip() or result.stdout.strip()}"
            )

        manifest_path = staging_dir / "manifest.json"
        if not manifest_path.exists():
            raise RuntimeError(f"Missing manifest.json after exporting {bundle_path}")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for entry in manifest:
            for attachment in entry.get("attachments", []):
                if attachment.get("isAssociatedWithFailure"):
                    continue

                exported_file_name = attachment.get("exportedFileName", "")
                suggested_name = attachment.get("suggestedHumanReadableName", "")
                board_name = normalize_board_name(suggested_name, exported_file_name)
                detected_families.update(
                    detect_families_from_entry(entry, attachment, board_name)
                )

                if not board_name:
                    continue

                src_path = staging_dir / exported_file_name
                if not src_path.exists():
                    raise FileNotFoundError(
                        f"Manifest referenced {exported_file_name}, but file was not exported."
                    )

                dest_path = output_dir / f"{board_name}.png"
                shutil.copy2(src_path, dest_path)
                exported_boards[board_name] = dest_path

    return exported_boards, detected_families


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Export and validate named PNG boards from Xcode .xcresult bundles."
    )
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Destination directory for exported board PNG files.",
    )
    parser.add_argument(
        "--families",
        default=None,
        help="Optional comma-separated families to require (phone,pad). Defaults to auto-detected families.",
    )
    parser.add_argument(
        "bundles",
        nargs="+",
        type=Path,
        help="One or more .xcresult bundle paths.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    output_dir: Path = args.output
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        env = resolve_xcresulttool_env()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    all_boards: dict[str, Path] = {}
    detected_families: set[str] = set()

    for bundle in args.bundles:
        try:
            boards, families = export_bundle(bundle, output_dir, env)
        except Exception as exc:
            print(f"error: failed to export {bundle}: {exc}", file=sys.stderr)
            return 1
        all_boards.update(boards)
        detected_families.update(families)

    if args.families:
        requested_families = {
            f.strip().lower() for f in args.families.split(",") if f.strip()
        }
        unknown = requested_families - set(EXPECTED_BOARDS.keys())
        if unknown:
            print(f"error: unknown family names: {sorted(unknown)}", file=sys.stderr)
            return 1
        required_families = requested_families
    else:
        required_families = detected_families

    if not required_families:
        print(
            "error: no recognized iPhone or iPad test families or board PNGs found in bundles.",
            file=sys.stderr,
        )
        return 1

    errors: list[str] = []
    validated_info: dict[str, tuple[int, int, int]] = {}

    for board_name, png_path in sorted(all_boards.items()):
        try:
            width, height = validate_png(png_path)
            validated_info[board_name] = (width, height, png_path.stat().st_size)
        except ValueError as exc:
            errors.append(str(exc))

    expected: list[str] = []
    for family in sorted(required_families):
        expected.extend(EXPECTED_BOARDS[family])

    missing = [board for board in expected if board not in validated_info]
    if missing:
        errors.append(
            f"Missing {len(missing)} expected board(s) for families {sorted(required_families)}: "
            + ", ".join(missing)
        )

    for board_name, (width, height, size) in sorted(validated_info.items()):
        print(f"OK  {board_name}.png  {width}x{height}  ({size:,} bytes)")

    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        return 1

    print(
        f"Verified {len(validated_info)} board screenshot(s) across families: "
        f"{', '.join(sorted(required_families))}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
