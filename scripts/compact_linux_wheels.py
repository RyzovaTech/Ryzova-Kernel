# SPDX-License-Identifier: GPL-3.0-only
"""Install an offline, SHA-256 locked set of pure Python wheels."""
import base64
import csv
import hashlib
import io
from pathlib import Path
import re
import shutil
import sys
import zipfile


def check(condition, message):
    if not condition:
        raise ValueError(message)


def key(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def read_limited(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    check(len(data) <= limit, "input too large")
    return data


def unpack(raw, prefix, allow_deflate=False):
    expanded = 0
    files = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as wheel:
        for info in wheel.infolist():
            name = info.filename
            parts = name.split("/")
            check(name == info.orig_filename and len(name) <= 160 and len(parts) <= 10
                  and all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", p) for p in parts),
                  "unsafe path")
            check(not parts[0].endswith(".data") and not name.lower().endswith(
                (".so", ".pyd", ".dll", ".pth", ".pyc")), "unsupported payload")
            if parts[0].endswith(".dist-info"):
                check(parts[0] == prefix, "unexpected distribution")
            stored = info.compress_type == zipfile.ZIP_STORED and info.compress_size == info.file_size
            compressed = allow_deflate and info.compress_type == zipfile.ZIP_DEFLATED
            expanded += info.file_size
            check((stored or compressed) and info.file_size <= 65536 and expanded <= 524288
                  and not (info.flag_bits & 1)
                  and (info.external_attr >> 16) & 0o170000 in (0, 0o100000), "unsupported member")
            check(name not in files and len(files) < 96, "duplicate or too many files")
            with wheel.open(info) as stream:
                data = stream.read(65537)
            check(len(data) == info.file_size, "invalid expanded size")
            files[name] = data
    record = prefix + "/RECORD"
    seen = set()
    for path, digest, size in csv.reader(io.StringIO(files[record].decode())):
        check(path in files and path not in seen, "bad RECORD path")
        seen.add(path)
        if path == record:
            check(not digest and not size, "RECORD must not hash itself")
        else:
            data = files[path]
            expected = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            check(digest == "sha256=" + expected and size == str(len(data)), "bad RECORD hash")
    check(seen == files.keys(), "incomplete RECORD")
    return files


def headers(raw):
    fields = {}
    for line in raw.decode().splitlines():
        if not line:
            break
        field, sep, value = line.partition(":")
        check(sep and not line[0].isspace(), "unsupported metadata")
        fields.setdefault(field.lower(), []).append(value.strip())
    return fields


def version_parts(version):
    parts = tuple(map(int, version.split(".")))
    check(len(parts) <= 3, "unsupported numeric version")
    return parts + (0,) * (3 - len(parts))


def satisfies(current, constraints):
    for clause in constraints.split(","):
        bound = re.fullmatch(r"(>=|<=|==|!=|<|>)\s*([0-9]+(?:\.[0-9]+)*)", clause.strip())
        check(bound, "unsupported version constraint")
        op, number = bound.groups()
        v = version_parts(number)
        if not {">=": current >= v, "<=": current <= v, ">": current > v,
                "<": current < v, "==": current == v, "!=": current != v}[op]:
            return False
    return True


def resolve(catalog, root):
    # Only branch when selecting a new name. Revisiting a dependency
    # checks the prior selection, including cycles and diamond graphs.
    def search(todo, chosen):
        while todo:
            req, *rest = todo
            match = re.fullmatch(r"([A-Za-z0-9_.-]+)\s*(.*)", req)
            check(match, "invalid requirement")
            name, bounds = match.groups()
            name = key(name)
            if name in chosen:
                if bounds and not satisfies(version_parts(chosen[name]), bounds):
                    return None
                todo = rest
                continue
            choices = catalog.get(name, {})
            for ver in sorted(choices, key=version_parts, reverse=True):
                if bounds and not satisfies(version_parts(ver), bounds):
                    continue
                dependencies, _ = choices[ver]
                result = search(dependencies + rest, {**chosen, name: ver})
                if result is not None:
                    return result
            return None
        return chosen

    # An additional root can constrain a decision already made deeper in
    # the tree. Keep all roots on the same backtracking stack.
    check(isinstance(root, (str, list, tuple)), "invalid requirements")
    roots = [root] if isinstance(root, str) else list(root)
    check(0 < len(roots) <= 8 and all(isinstance(r, str) and 0 < len(r) <= 160
                                      for r in roots), "invalid requirements")
    result = search(roots, {})
    check(result, "no compatible locked dependency set")
    return result


def wheel_plan(lock, root=None):
    # The lock and wheels must reside in a trusted, read-only directory.
    # Publish into a new directory on an exclusively held writable mount.
    catalog, seen, files = {}, set(), {}
    for line in read_limited(lock, 4096).decode("ascii").splitlines():
        digest, filename = line.split()
        match = re.fullmatch(r"([A-Za-z0-9_]+)-([0-9]+(?:\.[0-9]+)*)-py3-none-any\.whl", filename)
        check(match and len(seen) < 8, "expected a pinned py3-none-any wheel")
        name, version = match.groups()
        raw = read_limited(lock.parent / filename, 262144)
        check(hashlib.sha256(raw).hexdigest() == digest, "lock digest mismatch")
        prefix = name + "-" + version + ".dist-info"
        batch = unpack(raw, prefix, root is not None)
        meta = headers(batch[prefix + "/METADATA"])
        wheel = headers(batch[prefix + "/WHEEL"])
        check(wheel.get("tag") == ["py3-none-any"] and wheel.get("wheel-version") == ["1.0"]
              and wheel.get("root-is-purelib") == ["true"], "unsupported wheel")
        check(len(meta["name"]) == 1 and key(meta["name"][0]) == key(name)
              and meta["version"] == [version], "identity mismatch")
        name = key(name)
        identity = (name, version_parts(version) if root is not None else None)
        check(identity not in seen, "identity mismatch")
        seen.add(identity)
        if "requires-python" in meta:
            check(len(meta["requires-python"]) == 1, "unsupported Python constraint")
            if not satisfies(sys.version_info[:3], meta["requires-python"][0]):
                check(root is not None, "Python version mismatch")
                continue
        deps = meta.get("requires-dist", [])
        check(len(deps) <= 16, "too many dependencies")
        catalog.setdefault(name, {})[version] = (deps, batch)
    check(seen, "empty lock")
    if root is None:
        versions = {name: next(iter(choices)) for name, choices in catalog.items()}
    else:
        versions = resolve(catalog, root)
    for name, version in versions.items():
        deps, batch = catalog[name][version]
        if root is None:
            for req in deps:
                match = re.fullmatch(r"([A-Za-z0-9_.-]+)\s*==\s*([0-9]+(?:\.[0-9]+)*)", req)
                check(match and versions.get(key(match[1])) == match[2], "expected exact locked dependency")
        check(not files.keys() & batch.keys() and len(files) + len(batch) <= 128, "file conflict")
        files.update(batch)
    return sorted(name + "==" + version for name, version in versions.items()), files


def install(lock, target, root=None):
    selected, files = wheel_plan(lock, root)
    stage = target.with_name(target.name + ".installing")
    check(not target.exists() and not target.is_symlink(), "destination exists")
    stage.mkdir()
    try:
        for name, data in files.items():
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as out:
                check(out.write(data) == len(data), "short write")
        stage.rename(target)
    except BaseException:
        shutil.rmtree(stage)
        raise
    return selected


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: compact_linux_wheels.py LOCK NEW_DIRECTORY")
    print("installed", *install(Path(sys.argv[1]), Path(sys.argv[2])))
