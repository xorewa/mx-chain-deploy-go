#!/usr/bin/env python3
"""Complete offline ordinary SDK runtime census, including module-resolution links."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

INVENTORY = 'ordinary-runtime-inventory.json'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def census(root):
    if root.is_symlink() or not root.is_dir():
        raise ValueError('ordinary runtime source is not a directory')
    root = root.resolve(strict=True)
    records = {}

    def failed(error):
        raise error

    for directory, directories, files in os.walk(root, followlinks=False, onerror=failed):
        for name in directories + files:
            path = Path(directory, name)
            key = path.relative_to(root).as_posix()
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                target = os.readlink(path)
                if os.path.isabs(target) or not path.resolve(strict=True).is_relative_to(root):
                    raise ValueError('ordinary runtime resolution leaves the sealed source')
                records[key] = {'kind': 'link', 'target': target}
            elif stat.S_ISREG(info.st_mode):
                records[key] = {'kind': 'file', 'sha256': digest(path), 'bytes': info.st_size}
            elif stat.S_ISDIR(info.st_mode):
                records[key] = {'kind': 'directory'}
            else:
                raise ValueError('ordinary runtime has a nonregular member')
    return {'schema': 'drwa-ordinary-runtime-inventory-v1', 'members': records}


def collect(assembly):
    return census(assembly / 'ordinary-runner-source')


def main(mode, assembly):
    assembly = Path(assembly).resolve(strict=True)
    actual = collect(assembly)
    record = assembly / INVENTORY
    if mode == 'create':
        with record.open('x') as output:
            json.dump(actual, output, sort_keys=True, separators=(',', ':'))
            output.write('\n')
    elif mode == 'verify':
        if record.is_symlink() or not record.is_file() or json.loads(record.read_text()) != actual:
            raise ValueError('ordinary runtime census differs')
    else:
        raise ValueError('unknown ordinary runtime inventory mode')


if __name__ == '__main__':
    main(*sys.argv[1:])
