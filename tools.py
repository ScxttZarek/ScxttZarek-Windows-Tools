"""ScxttZarek Windows Tools v0.1.0-beta — local, no admin required."""
import argparse
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
from pathlib import Path

VERSION = "0.1.0-beta"


def directory(value):
    p = Path(value).expanduser()
    if p.is_symlink() or not p.is_dir():
        raise ValueError(f"Diretório inválido: {p}")
    return p.resolve()


def files(root, errors):
    root = directory(root)
    def onerror(e):
        errors.append(str(e))
    for folder, dirs, names in os.walk(root, followlinks=False, onerror=onerror):
        dirs[:] = sorted(d for d in dirs if not (Path(folder) / d).is_symlink()
                         and not getattr(Path(folder) / d, "is_junction", lambda: False)())
        for name in sorted(names):
            p = Path(folder) / name
            try:
                if not p.is_symlink() and p.is_file():
                    yield p, p.stat().st_size
            except OSError as e:
                errors.append(str(e))


def disk_analyzer(root, limit=20):
    if limit < 1:
        raise ValueError("Limite deve ser positivo.")
    root = directory(root)
    errors, largest, buckets = [], [], {}
    count = total = 0
    for p, size in files(root, errors):
        rel = p.relative_to(root)
        group = rel.parts[0] if len(rel.parts) > 1 else "(arquivos na raiz)"
        buckets[group] = buckets.get(group, 0) + size
        count += 1
        total += size
        largest.append((size, str(rel)))
        if len(largest) > limit * 2:
            largest = sorted(largest, reverse=True)[:limit]
    return {"bytes": total, "files": count, "folders": dict(sorted(buckets.items(), key=lambda x: -x[1])),
            "largest": [{"path": name, "bytes": size} for size, name in sorted(largest, reverse=True)[:limit]],
            "errors": errors}


def sha256(path):
    p = Path(path)
    if not p.is_file() or p.is_symlink():
        raise ValueError("Informe um arquivo regular, não um link.")
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def integrity(path, expected=None):
    value = sha256(path)
    if expected is not None and (len(expected) != 64 or any(c not in "0123456789abcdefABCDEF" for c in expected)):
        raise ValueError("SHA-256 esperado deve ter 64 caracteres hexadecimais.")
    return {"sha256": value, "matches": None if expected is None else value == expected.lower()}


def duplicate_finder(root):
    errors, sizes, groups = [], {}, {}
    for p, size in files(root, errors):
        sizes.setdefault(size, []).append(p)
    for size, paths in sizes.items():
        if len(paths) < 2:
            continue
        for p in paths:
            try:
                groups.setdefault((size, sha256(p)), []).append(str(p))
            except (OSError, ValueError) as e:
                errors.append(str(e))
    return {"duplicates": [{"bytes_each": n, "sha256": h, "paths": paths}
                            for (n, h), paths in sorted(groups.items()) if len(paths) > 1], "errors": errors}


def system_info():
    return {"os": platform.system(), "release": platform.release(), "version": platform.version(),
            "architecture": platform.machine(), "processor": platform.processor(),
            "logical_cpus": os.cpu_count(), "python": platform.python_version(),
            "disk": dict(zip(("total", "used", "free"), shutil.disk_usage(Path.home())))}


def network_tester(host, port=443, ping=True, timeout=3):
    if not host or len(host) > 253 or host.startswith("-") or any(c.isspace() for c in host):
        raise ValueError("Host inválido.")
    if not 1 <= port <= 65535 or not 0 < timeout <= 30:
        raise ValueError("Porta ou timeout inválido.")
    result = {"host": host, "port": port, "dns": [], "tcp": False, "ping": None}
    try:
        result["dns"] = sorted({x[4][0] for x in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
        with socket.create_connection((host, port), timeout=timeout):
            result["tcp"] = True
    except OSError as e:
        result["error"] = str(e)
    if ping:
        try:
            command = ["ping", "-n" if os.name == "nt" else "-c", "1", host]
            p = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=timeout)
            result["ping"] = p.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as e:
            result["ping_error"] = str(e)
    return result


def rename_batch(root, prefix="", suffix="", apply=False):
    root = directory(root)
    if not (prefix or suffix):
        raise ValueError("Informe prefixo ou sufixo.")
    if any(c in prefix + suffix for c in '/\\:*?"<>|\x00') or any(ord(c)<32 for c in prefix+suffix):
        raise ValueError("Prefixo/sufixo contém caracteres inválidos.")
    pairs = []
    for p in sorted(root.iterdir()):
        if not p.is_file() or p.is_symlink():
            continue
        dst = p.with_name(prefix + p.stem + suffix + p.suffix)
        if dst.exists() or dst.is_symlink():
            raise FileExistsError(f"Destino já existe: {dst.name}")
        pairs.append((p, dst))
    if len({str(b).casefold() for _, b in pairs}) != len(pairs):
        raise ValueError("Destinos colidem.")
    if apply:
        accomplished = []
        try:
            for a, b in pairs:
                # Hard link atomically reserves a destination without overwriting.
                os.link(a, b)
                try:
                    a.unlink()
                except OSError:
                    b.unlink()
                    raise
                accomplished.append((a, b))
        except OSError:
            for a, b in reversed(accomplished):
                if not a.exists():
                    os.link(b, a)
                    b.unlink()
            raise
    return {"applied": apply, "renames": [{"from": a.name, "to": b.name} for a, b in pairs]}


def startup_paths():
    if os.name != "nt" or not os.environ.get("APPDATA"):
        raise ValueError("Startup Manager requer Windows e APPDATA.")
    base = Path(os.environ["APPDATA"])
    return base / "Microsoft/Windows/Start Menu/Programs/Startup", base / "ScxttZarek/StartupDisabled"


def startup_manager(startup, disabled, action="list", name=None, apply=False):
    startup, disabled = Path(startup), Path(disabled)
    def entries(p):
        return sorted(x.name for x in p.iterdir() if x.is_file() and not x.is_symlink() and x.name.lower() != "desktop.ini") if p.is_dir() else []
    if action == "list":
        return {"enabled": entries(startup), "disabled": entries(disabled)}
    if action not in ("enable", "disable") or not name or Path(name).name != name or "/" in name or "\\" in name or name in (".", "..") or name.lower() == "desktop.ini":
        raise ValueError("Nome ou ação inválidos.")
    source, target = (startup, disabled) if action == "disable" else (disabled, startup)
    if name not in entries(source):
        raise ValueError("Entrada não encontrada.")
    dest = target / name
    if dest.exists() or dest.is_symlink():
        raise FileExistsError("Destino já existe.")
    if apply:
        target.mkdir(parents=True, exist_ok=True)
        os.link(source / name, dest)
        try:
            (source / name).unlink()
        except OSError:
            dest.unlink()
            raise
    return {"action": action, "name": name, "applied": apply}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("disk"); p.add_argument("folder"); p.add_argument("--limit", type=int, default=20)
    p = sub.add_parser("duplicates"); p.add_argument("folder")
    sub.add_parser("system")
    p = sub.add_parser("network"); p.add_argument("host"); p.add_argument("--port", type=int, default=443); p.add_argument("--no-ping", action="store_true")
    p = sub.add_parser("integrity"); p.add_argument("file"); p.add_argument("--expected")
    p = sub.add_parser("rename"); p.add_argument("folder"); p.add_argument("--prefix", default=""); p.add_argument("--suffix", default=""); p.add_argument("--apply", action="store_true")
    p = sub.add_parser("startup"); p.add_argument("action", choices=["list","enable","disable"]); p.add_argument("name", nargs="?"); p.add_argument("--apply", action="store_true")
    a = parser.parse_args(argv)
    try:
        operations = {
            "disk": lambda: disk_analyzer(a.folder,a.limit), "duplicates": lambda: duplicate_finder(a.folder),
            "system": system_info, "network": lambda: network_tester(a.host,a.port,not a.no_ping),
            "integrity": lambda: integrity(a.file,a.expected), "rename": lambda: rename_batch(a.folder,a.prefix,a.suffix,a.apply),
            "startup": lambda: startup_manager(*startup_paths(),a.action,a.name,a.apply),
        }
        result = operations[a.cmd]()
        print(json.dumps(result, ensure_ascii=True, indent=2))
        return 1 if result.get("matches") is False else 0
    except (ValueError, OSError) as e:
        print(f"Erro: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
