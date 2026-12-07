"""Verify immutable source inputs against an exact local Git archive on stdin."""
import pathlib, sys, tarfile
root = pathlib.Path(sys.argv[1])
seen = set()
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as archive:
    for member in archive:
        p = root / member.name
        if member.isfile():
            seen.add(member.name)
            if p.is_symlink() or not p.is_file() or p.read_bytes() != archive.extractfile(member).read():
                raise SystemExit("source differs: " + member.name)
            if bool(p.stat().st_mode & 0o111) != bool(member.mode & 0o111):
                raise SystemExit("source executable mode differs: " + member.name)
        elif member.issym():
            seen.add(member.name)
            if not p.is_symlink() or str(p.readlink()) != member.linkname:
                raise SystemExit("source link differs: " + member.name)
        elif not member.isdir():
            raise SystemExit("unexpected archive member: " + member.name)

actual = {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() or p.is_symlink()}
if actual != seen:
    raise SystemExit("source inventory differs")
