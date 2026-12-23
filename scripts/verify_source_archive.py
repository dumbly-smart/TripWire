"""Verify an extracted git archive against its host supplied identity."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tarfile


def inspect_source_archive(archive_path, expected_commit, expected_sha256):
    """Check archive identity and member safety without extracting it."""
    archive_path = Path(archive_path)
    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    if digest != expected_sha256:
        raise ValueError("source archive SHA-256 mismatch")
    if not isinstance(expected_commit, str) or len(expected_commit) not in (40, 64) or any(c not in "0123456789abcdef" for c in expected_commit):
        raise ValueError("invalid expected source commit")
    with tarfile.open(archive_path, "r:") as archive:
        comment = archive.pax_headers.get("comment")
        if comment != expected_commit:
            raise ValueError("source archive PAX commit does not match expected commit")
        members = {}
        for member in archive.getmembers():
            # TarInfo normalizes directory names by stripping their trailing
            # slash. Read the original header (or PAX path override) so we can
            # reject aliases that extraction would otherwise silently accept.
            raw_name = member.pax_headers.get("path")
            if raw_name is None:
                with archive_path.open("rb") as source:
                    source.seek(member.offset)
                    header = source.read(512)
                name_bytes = header[:100].split(b"\0", 1)[0]
                prefix_bytes = header[345:500].split(b"\0", 1)[0]
                if prefix_bytes:
                    name_bytes = prefix_bytes + b"/" + name_bytes
                raw_name = name_bytes.decode(archive.encoding, archive.errors)
            has_trailing_slash = raw_name.endswith("/")
            if (raw_name.startswith("./") or raw_name.endswith("//") or
                    (has_trailing_slash and not member.isdir()) or
                    (not has_trailing_slash and member.isdir())):
                raise ValueError(f"noncanonical archive path: {raw_name}")
            name = raw_name[:-1] if has_trailing_slash else raw_name
            path = PurePosixPath(name)
            if (not name or path.is_absolute() or ".." in path.parts or
                    "" in path.parts or "\x00" in name or
                    any(part in ("", ".", "..") for part in name.split("/"))):
                raise ValueError(f"unsafe archive path: {member.name}")
            if name in members:
                raise ValueError(f"duplicate archive path: {name}")
            if not (member.isfile() or member.isdir() or member.issym()):
                raise ValueError(f"unsupported archive member: {name}")
            if member.issym():
                target = PurePosixPath(member.linkname)
                if target.is_absolute():
                    raise ValueError(f"unsafe symlink target: {name}")
                parts = list(path.parent.parts)
                for part in target.parts:
                    if part == "..":
                        if not parts:
                            raise ValueError(f"unsafe symlink target: {name}")
                        parts.pop()
                    elif part not in ("", "."):
                        parts.append(part)
            members[name] = (member, archive.extractfile(member).read()
                             if member.isfile() else None)
        symlink_names = {name for name, (member, _) in members.items() if member.issym()}
        for name in members:
            parts = PurePosixPath(name).parts
            for i in range(1, len(parts)):
                parent = "/".join(parts[:i])
                if parent in symlink_names:
                    raise ValueError(f"archive member traverses symlink parent: {name}")
                if parent in members and not members[parent][0].isdir():
                    raise ValueError(f"archive member traverses non-directory parent: {name}")
    return digest, members


def verify_source_archive(archive_path, source_root, expected_commit, expected_sha256):
    archive_path, source_root = Path(archive_path), Path(source_root)
    digest, members = inspect_source_archive(archive_path, expected_commit, expected_sha256)
    if source_root.is_symlink() or source_root.resolve(strict=True) != source_root.absolute():
        raise ValueError("source root must not be a symlink")
    expected = set(members)
    actual = set()
    for path in source_root.rglob("*"):
        rel = path.relative_to(source_root).as_posix()
        if ((rel == "build" or rel.startswith("build/")) or "__pycache__" in path.parts):
            continue
        if (rel == "data" or rel.startswith("data/")) and rel not in expected:
            continue  # runtime experiment/model artifacts may extend tracked data/
        actual.add(rel)
    missing, extra = expected - actual, actual - expected
    if missing:
        raise ValueError(f"archive member missing from source tree: {sorted(missing)[0]}")
    if extra:
        raise ValueError(f"unexpected source tree file: {sorted(extra)[0]}")
    for name, (member, payload) in members.items():
        path = source_root / name
        if member.isdir():
            if (not path.is_dir() or path.is_symlink() or
                    stat.S_IMODE(path.stat().st_mode) != member.mode):
                raise ValueError(f"archive directory mismatch: {name}")
        elif member.issym():
            if (not path.is_symlink() or os.readlink(path) != member.linkname or
                    stat.S_IMODE(path.lstat().st_mode) != member.mode):
                raise ValueError(f"archive symlink mismatch: {name}")
        elif (not path.is_file() or path.is_symlink() or
              stat.S_IMODE(path.stat().st_mode) != member.mode or
              hashlib.sha256(path.read_bytes()).digest() != hashlib.sha256(payload).digest()):
            raise ValueError(f"archive file mismatch: {name}")
    return {"source_kind": "git_archive", "source_commit": expected_commit,
            "archive_sha256": digest, "verification_status": "verified",
            "clean_source_tree": True}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("archive")
    parser.add_argument("source_root")
    parser.add_argument("commit")
    parser.add_argument("sha256")
    parser.add_argument("--output", required=True)
    parser.add_argument("--archive-only", action="store_true")
    args = parser.parse_args()
    if args.archive_only:
        if args.source_root != "-":
            parser.error("source_root must be '-' with --archive-only")
        digest, _ = inspect_source_archive(args.archive, args.commit, args.sha256)
        result = {"source_kind": "git_archive", "source_commit": args.commit,
                  "archive_sha256": digest, "verification_status": "archive_validated",
                  "clean_source_tree": False}
    else:
        result = verify_source_archive(args.archive, args.source_root, args.commit, args.sha256)
    Path(args.output).write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
