"""ScxttZarek Windows Tools v0.1.1-beta — local, no admin required."""
import argparse
import hashlib
import json
import os
import platform
import shutil
import socket
import stat
import time
import subprocess
import sys
from pathlib import Path

VERSION = "0.1.1-beta"


def is_special(info):
    """Symlinks and Windows reparse points (including junctions on Python 3.11)."""
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) &
                                             getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def directory(value):
    p = Path(value).expanduser()
    if not p.exists() or is_special(p.lstat()) or not p.is_dir():
        raise ValueError(f"Diretório inválido ou link: {p}")
    return p.resolve()


def files(root, errors):
    root = directory(root)
    def onerror(e):
        errors.append(str(e))
    for folder, dirs, names in os.walk(root, followlinks=False, onerror=onerror):
        allowed = []
        for name in sorted(dirs):
            try:
                if not is_special((Path(folder) / name).lstat()):
                    allowed.append(name)
            except OSError as e:
                errors.append(str(e))
        dirs[:] = allowed
        for name in sorted(names):
            p = Path(folder) / name
            try:
                info = p.lstat()
                if not is_special(info) and stat.S_ISREG(info.st_mode):
                    yield p, info
            except OSError as e:
                errors.append(str(e))


def disk_analyzer(root, limit=20):
    if limit < 1:
        raise ValueError("Limite deve ser positivo.")
    root = directory(root)
    errors, largest, buckets = [], [], {}
    count = total = 0
    for p, info in files(root, errors):
        size = info.st_size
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


def fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def sha256(path, expected_info=None):
    p = Path(path)
    before = p.lstat()
    if is_special(before) or not stat.S_ISREG(before.st_mode):
        raise ValueError("Informe um arquivo regular, não um link.")
    if expected_info is not None and fingerprint(before) != fingerprint(expected_info):
        raise ValueError(f"Arquivo mudou após a listagem: {p}")
    with p.open("rb") as f:
        if fingerprint(os.fstat(f.fileno())) != fingerprint(before):
            raise ValueError(f"Arquivo mudou antes da leitura: {p}")
        digest = hashlib.file_digest(f, "sha256").hexdigest()
        if fingerprint(os.fstat(f.fileno())) != fingerprint(before):
            raise ValueError(f"Arquivo mudou durante a leitura: {p}")
    if fingerprint(p.lstat()) != fingerprint(before):
        raise ValueError(f"Arquivo mudou durante a leitura: {p}")
    return digest


def integrity(path, expected=None):
    if expected is not None and (len(expected) != 64 or any(c not in "0123456789abcdefABCDEF" for c in expected)):
        raise ValueError("SHA-256 esperado deve ter 64 caracteres hexadecimais.")
    value = sha256(path)
    return {"sha256": value, "matches": None if expected is None else value == expected.lower()}


def duplicate_finder(root):
    errors, sizes, groups, seen, aliases = [], {}, {}, {}, []
    for p, info in files(root, errors):
        # Different hard-link names reference the same physical file.
        key = (info.st_dev, info.st_ino)
        if info.st_ino and key in seen:
            aliases.append({"path": str(p), "same_file_as": str(seen[key])})
            continue
        if info.st_ino:
            seen[key] = p
        sizes.setdefault(info.st_size, []).append((p, info))
    for size, paths in sizes.items():
        if len(paths) < 2:
            continue
        for p, info in paths:
            try:
                groups.setdefault((size, sha256(p, info)), []).append(str(p))
            except (OSError, ValueError) as e:
                errors.append(str(e))
    return {"duplicates": [{"bytes_each": n, "sha256": h, "paths": paths}
                            for (n, h), paths in sorted(groups.items()) if len(paths) > 1],
            "hardlink_aliases": aliases, "errors": errors}


def memory_total():
    if os.name == "nt":
        import ctypes
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_uint32), ("dwMemoryLoad", ctypes.c_uint32),
                        *[(name, ctypes.c_uint64) for name in ("ullTotalPhys", "ullAvailPhys",
                            "ullTotalPageFile", "ullAvailPageFile", "ullTotalVirtual", "ullAvailVirtual",
                            "ullAvailExtendedVirtual")]]
        data = MEMORYSTATUSEX()
        data.dwLength = ctypes.sizeof(data)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(data)):
            return data.ullTotalPhys
    elif hasattr(os, "sysconf"):
        try:
            pages, size = os.sysconf("SC_PHYS_PAGES"), os.sysconf("SC_PAGE_SIZE")
            if pages > 0 and size > 0:
                return pages * size
        except (ValueError, OSError):
            pass
    return None


def system_info():
    return {"os": platform.system(), "release": platform.release(), "version": platform.version(),
            "architecture": platform.machine(), "processor": platform.processor() or None,
            "logical_cpus": os.cpu_count(), "memory_bytes": memory_total(), "python": platform.python_version(),
            "disk": dict(zip(("total", "used", "free"), shutil.disk_usage(Path.home())))}


def network_tester(host, port=443, ping=True, timeout=3):
    if not host or len(host) > 253 or host.startswith("-") or any(c.isspace() for c in host):
        raise ValueError("Host inválido.")
    if not 1 <= port <= 65535 or not 0 < timeout <= 30:
        raise ValueError("Porta ou timeout inválido.")
    result = {"host": host, "port": port, "dns": [], "tcp": False, "ping": None}
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        result["dns"] = sorted({x[4][0] for x in infos})
        deadline = time.monotonic() + timeout
        last_error = None
        for family, kind, proto, _, address in infos:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                with socket.socket(family, kind, proto) as connection:
                    connection.settimeout(remaining)
                    connection.connect(address)
                    result["tcp"] = True
                    break
            except OSError as e:
                last_error = e
        if not result["tcp"]:
            result["error"] = str(last_error or "Tempo de conexão TCP excedido.")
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


def valid_filename(name):
    reserved = {"CON", "PRN", "AUX", "NUL", "CLOCK$", "CONIN$", "CONOUT$"}
    reserved.update(f"{prefix}{number}" for prefix in ("COM", "LPT") for number in "123456789¹²³")
    return bool(name and name not in (".", "..") and not name.endswith((" ", ".")) and
                not any(c in '/\\:*?"<>|' or ord(c) < 32 for c in name) and
                name.split(".")[0].rstrip(" ").upper() not in reserved and
                len(name.encode("utf-16-le", errors="surrogatepass")) <= 510)


def regular_file(path):
    try:
        info = path.lstat()
        return not is_special(info) and stat.S_ISREG(info.st_mode)
    except OSError:
        return False


def rename_batch(root, prefix="", suffix="", apply=False):
    root = directory(root)
    if not (prefix or suffix):
        raise ValueError("Informe prefixo ou sufixo.")
    if any(c in prefix + suffix for c in '/\\:*?"<>|\x00') or any(ord(c)<32 for c in prefix+suffix):
        raise ValueError("Prefixo/sufixo contém caracteres inválidos.")
    pairs = []
    for p in sorted(root.iterdir()):
        if not regular_file(p):
            continue
        name = prefix + p.stem + suffix + p.suffix
        if not valid_filename(name):
            raise ValueError(f"Nome incompatível com Windows: {name}")
        dst = p.with_name(name)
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
    for path in (startup, disabled):
        if path.is_symlink() or (path.exists() and is_special(path.lstat())):
            raise ValueError("A pasta Startup não pode ser link ou ponto de reanálise.")
    def entries(p):
        return sorted(x.name for x in p.iterdir() if regular_file(x) and x.name.lower() != "desktop.ini") if p.is_dir() else []
    if action == "list":
        return {"enabled": entries(startup), "disabled": entries(disabled)}
    if action not in ("enable", "disable") or not name or not valid_filename(name) or name.lower() == "desktop.ini":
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
    p = sub.add_parser("network"); p.add_argument("host"); p.add_argument("--port", type=int, default=443); p.add_argument("--no-ping", action="store_true"); p.add_argument("--timeout", type=float, default=3)
    p = sub.add_parser("integrity"); p.add_argument("file"); p.add_argument("--expected")
    p = sub.add_parser("rename"); p.add_argument("folder"); p.add_argument("--prefix", default=""); p.add_argument("--suffix", default=""); p.add_argument("--apply", action="store_true")
    p = sub.add_parser("startup"); p.add_argument("action", choices=["list","enable","disable"]); p.add_argument("name", nargs="?"); p.add_argument("--apply", action="store_true")
    a = parser.parse_args(argv)
    try:
        operations = {
            "disk": lambda: disk_analyzer(a.folder,a.limit), "duplicates": lambda: duplicate_finder(a.folder),
            "system": system_info, "network": lambda: network_tester(a.host,a.port,not a.no_ping,a.timeout),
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
