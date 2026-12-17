"""GPU Detector, Multi-Mirror Streaming Downloader & 7-Zip Extractor（spec item 11）。

首次运行的引擎一键安装：GPU 档位探测 → 多源测速（可选手选优选源）→ Range 断点
续传流式下载 GPT-SoVITS v5 整合包 → 大小 + 魔数 + SHA-256 校验 → 7zr 静默解压
（-bsp1 进度）→ 清理旧版残留与扁平化 → 生成启动脚本与安装标记。

关键设计：
- Proxy Immunity：所有下载请求 requests.Session trust_env=False 且逐请求
  显式 proxies={"http": None, "https": None}，本地代理工具无法拦截。
- 换源续传安全：仅当服务端返回明确的偏移语义拒绝（HTTP 416、忽略 Range
  的 200、或 206 总长小于本地断点）时，Pass 2 才允许清除 `.part`；遇到
  网络超时、`RequestException`、`429`、`5xx`、`404` 时绝不误删断点。
"""
from __future__ import annotations

import concurrent.futures
import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import zipfile

import requests

# PROJECT_ROOT 的单一事实来源是包根 mambotts/__init__.py（spec item 1）
from mambotts import PROJECT_ROOT
from mambotts.domain.models import (
    DEFAULT_REF_TEXT,
    GPT_MODEL,
    REF_WAV,
    SOVITS_MODEL,
)
from mambotts.domain.storage_repo import remove_quiet, replace_with_retry
from mambotts.infra import safe_print

from .engine_mgr import INSTALL_MARKER, _engine_default_ref_text, engine_paths

logger = logging.getLogger("mambotts.infra.installer")


class _InstallCancelled(Exception):
    """Internal control-flow signal when user cancels installation mid-step."""


class _DiskWriteError(OSError):
    """Local filesystem open/write failure (not retryable across download mirrors)."""


_INSTALL_DIRS_LOCK = threading.Lock()
_ACTIVE_INSTALL_DIRS: set[str] = set()


@contextlib.contextmanager
def _acquire_install_lock(base_dir: str):
    """Acquire an in-process + cross-process exclusive lock scoped to ``base_dir``."""
    norm_dir = os.path.normcase(os.path.abspath(base_dir or PROJECT_ROOT))
    digest = hashlib.sha1(norm_dir.encode("utf-8", errors="replace")).hexdigest()[:12]
    lock_path = os.path.join(tempfile.gettempdir(), f"mambotts_install_{digest}.lock")

    with _INSTALL_DIRS_LOCK:
        if norm_dir in _ACTIVE_INSTALL_DIRS:
            raise BlockingIOError("in-process install already active")
        _ACTIVE_INSTALL_DIRS.add(norm_dir)

    fh = None
    locked = False
    try:
        try:
            fh = open(lock_path, "a+b")
            fh.seek(0)
            if fh.tell() == 0:
                fh.seek(0, os.SEEK_END)
                if fh.tell() == 0:
                    fh.write(b"0")
                    fh.flush()
            fh.seek(0)
            if sys.platform == "win32":
                import msvcrt

                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except OSError as exc:
            raise BlockingIOError(str(exc)) from exc
        yield
    finally:
        if fh is not None:
            if locked:
                try:
                    fh.seek(0)
                    if sys.platform == "win32":
                        import msvcrt

                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                fh.close()
            except OSError:
                pass
        with _INSTALL_DIRS_LOCK:
            _ACTIVE_INSTALL_DIRS.discard(norm_dir)


def _noop(*args, **kwargs):
    pass


def _false() -> bool:
    return False


_ACTIVE_PROCS_LOCK = threading.Lock()
_ACTIVE_EXTRACT_PROCS: set[subprocess.Popen] = set()
_ACTIVE_IO_LOCK = threading.Lock()
_ACTIVE_SESSIONS: set[requests.Session] = set()
_ACTIVE_RESPONSES: set[requests.Response] = set()


def _register_extract_proc(proc: subprocess.Popen) -> None:
    with _ACTIVE_PROCS_LOCK:
        _ACTIVE_EXTRACT_PROCS.add(proc)


def _unregister_extract_proc(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    with _ACTIVE_PROCS_LOCK:
        _ACTIVE_EXTRACT_PROCS.discard(proc)


def _register_http_io(*, session: requests.Session | None = None,
                      response: requests.Response | None = None) -> None:
    with _ACTIVE_IO_LOCK:
        if session is not None:
            _ACTIVE_SESSIONS.add(session)
        if response is not None:
            _ACTIVE_RESPONSES.add(response)


def _unregister_http_io(*, session: requests.Session | None = None,
                        response: requests.Response | None = None) -> None:
    with _ACTIVE_IO_LOCK:
        if session is not None:
            _ACTIVE_SESSIONS.discard(session)
        if response is not None:
            _ACTIVE_RESPONSES.discard(response)


@contextlib.contextmanager
def _tracked_http_io(*, session: requests.Session | None = None,
                     response: requests.Response | None = None):
    _register_http_io(session=session, response=response)
    try:
        yield
    finally:
        _unregister_http_io(session=session, response=response)


def _abort_response_socket(resp: requests.Response) -> None:
    """Close underlying urllib3 socket/response so blocked reads return immediately."""
    try:
        raw = getattr(resp, "raw", None)
        conn = getattr(raw, "_connection", None)
        sock = getattr(conn, "sock", None)
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        fp = getattr(getattr(raw, "_fp", None), "fp", None)
        fp_raw_sock = getattr(getattr(fp, "raw", None), "_sock", None)
        if fp_raw_sock is not None:
            try:
                fp_raw_sock.close()
            except OSError:
                pass
        if raw is not None:
            raw.close()
    except Exception:
        pass
    try:
        resp.close()
    except Exception:
        pass


def abort_active_install_io() -> None:
    """Abort any in-flight installer HTTP requests so cancel/close returns promptly."""
    with _ACTIVE_IO_LOCK:
        responses = list(_ACTIVE_RESPONSES)
        sessions = list(_ACTIVE_SESSIONS)
    for resp in responses:
        _abort_response_socket(resp)
    for sess in sessions:
        try:
            sess.close()
        except Exception:
            pass


def _kill_proc_tree(proc: subprocess.Popen) -> None:
    if proc is None:
        return
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                capture_output=True,
                timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        proc.kill()
    except OSError:
        pass


def terminate_active_install_processes() -> None:
    """立即终止正在运行的 7zr 解压子进程与在途 HTTP 下载（窗口退出清理用）。"""
    abort_active_install_io()
    with _ACTIVE_PROCS_LOCK:
        procs = list(_ACTIVE_EXTRACT_PROCS)
    for proc in procs:
        _kill_proc_tree(proc)


# GPU 型号 → GPT-SoVITS v5 (20261005) 整合包 / ROCm 部署映射
# 源自语雀官方发布页清单（去除百度网盘后的 4 个直链/镜像通道）：
# size_bytes / sha256 取自 ModelScope 仓库 API 权威元数据（同一文件跨源 SHA256 一致）。
ROCM_REL_VERSION = "7.2.1"
ROCM_WHEEL_BASE_URL = f"https://repo.radeon.com/rocm/windows/rocm-rel-{ROCM_REL_VERSION}/"
ROCM_WHEELS = (
    {
        "remote": f"rocm_sdk_core-{ROCM_REL_VERSION}-py3-none-win_amd64.whl",
        "local": f"rocm_sdk_core-{ROCM_REL_VERSION}-py3-none-win_amd64.whl",
        "size_bytes": 644793492,
    },
    {
        "remote": f"rocm_sdk_devel-{ROCM_REL_VERSION}-py3-none-win_amd64.whl",
        "local": f"rocm_sdk_devel-{ROCM_REL_VERSION}-py3-none-win_amd64.whl",
        "size_bytes": 232840013,
    },
    {
        "remote": f"rocm_sdk_libraries_custom-{ROCM_REL_VERSION}-py3-none-win_amd64.whl",
        "local": f"rocm_sdk_libraries_custom-{ROCM_REL_VERSION}-py3-none-win_amd64.whl",
        "size_bytes": 489964648,
    },
    {
        "remote": f"rocm-{ROCM_REL_VERSION}.tar.gz",
        "local": f"rocm-{ROCM_REL_VERSION}.tar.gz",
        "size_bytes": 15940,
    },
    {
        "remote": f"torch-2.9.1%2Brocm{ROCM_REL_VERSION}-cp312-cp312-win_amd64.whl",
        "local": f"torch-2.9.1+rocm{ROCM_REL_VERSION}-cp312-cp312-win_amd64.whl",
        "size_bytes": 821065907,
    },
    {
        "remote": f"torchaudio-2.9.1%2Brocm{ROCM_REL_VERSION}-cp312-cp312-win_amd64.whl",
        "local": f"torchaudio-2.9.1+rocm{ROCM_REL_VERSION}-cp312-cp312-win_amd64.whl",
        "size_bytes": 514708,
    },
    {
        "remote": f"torchvision-0.24.1%2Brocm{ROCM_REL_VERSION}-cp312-cp312-win_amd64.whl",
        "local": f"torchvision-0.24.1+rocm{ROCM_REL_VERSION}-cp312-cp312-win_amd64.whl",
        "size_bytes": 1863312,
    },
)
ROCM_PRETRAINED_REPO = "XXXXRT/GPT-SoVITS-Pretrained"
ROCM_PRETRAINED_ARCHIVES = (
    {
        "file": "G2PWModel.zip",
        "size_bytes": 588856634,
        "sha256": "46292be0374a49308069233cd5c147ae4c41806558e4781a2467a31a4d8099da",
    },
    {
        "file": "nltk_data.zip",
        "size_bytes": 9924448,
        "sha256": "eb3ec26ace3f9ccbb08a6d333e26f0941c47e230ece0717dc992bdb7e99808dd",
    },
    {
        "file": "open_jtalk_dic_utf_8-1.11.tar.gz",
        "size_bytes": 23646843,
        "sha256": "fe6ba0e43542cef98339abdffd903e062008ea170b04e7e2a35da805902f382a",
    },
)
# Lean inference pretrained files (~1.78 GiB total vs 4.25 GiB full training archive):
# covers chinese-hubert-base, chinese-roberta-wwm-ext-large, sv (v2Pro), fast_langdetect,
# and gsv-v4-pretrained (s2Gv4.pth + vocoder.pth required by Mambo v4 LoRA voice).
ROCM_PRETRAINED_FILES = (
    ("pretrained_models/chinese-hubert-base/config.json", 1449, "c3e5060a1277e0f078cc6be9da4528a605dba6ece93018981fe2c820e5c7b103"),
    ("pretrained_models/chinese-hubert-base/preprocessor_config.json", 212, "dcd684124d06722947939d41ea6ae58dbf10968c60a11a29f23ddc602c64a29b"),
    ("pretrained_models/chinese-hubert-base/pytorch_model.bin", 188811417, "24164f129c66499d1346e2aa55f183250c223161ec2770c0da3d3b08cf432d3c"),
    ("pretrained_models/chinese-roberta-wwm-ext-large/config.json", 963, "3d57de2fd7e80d0e5c8ff194f0bbb6baa10df7e43fc262a0cc71298a78b0a3e5"),
    ("pretrained_models/chinese-roberta-wwm-ext-large/pytorch_model.bin", 651225145, "e53a693acc59ace251d143d068096ae0d7b79e4b1b503fa84c9dcf576448c1d8"),
    ("pretrained_models/chinese-roberta-wwm-ext-large/tokenizer.json", 268962, "173796956820ea27bd14f76bf28162607ff4254807e2948253eb5b46f5bb643b"),
    ("pretrained_models/sv/pretrained_eres2netv2w24s4ep4.ckpt", 107528697, "4f5a0bf73c61eb41b174e1bb54e7ee3c83233892be8e0af1f187024e8e581a35"),
    ("pretrained_models/fast_langdetect/lid.176.bin", 131266198, "7e69ec5451bc261cc7844e49e4792a85d7f09c06789ec800fc4a44aec362764e"),
    ("pretrained_models/fast_langdetect/lid.176.ftz", 938013, "8f3472cfe8738a7b6099e8e999c3cbfae0dcd15696aac7d7738a8039db603e83"),
    ("pretrained_models/gsv-v4-pretrained/s2Gv4.pth", 769025545, "906fe22f48c3e037a389df291d4d32a9414e15dbb8f9628643e83aaced109ea4"),
    ("pretrained_models/gsv-v4-pretrained/vocoder.pth", 57781109, "4d611913df7b12d49e8976c944558d2d096816365edfc6c35a9e85b67dd14ed9"),
)
ROCM_PRETRAINED_ASSETS = ROCM_PRETRAINED_ARCHIVES
ROCM_GSV_SOURCE_ZIP_URLS = (
    "https://github.com/RVC-Boss/GPT-SoVITS/archive/refs/heads/main.zip",
    "https://ghfast.top/https://github.com/RVC-Boss/GPT-SoVITS/archive/refs/heads/main.zip",
)
ROCM_GSV_GIT_URLS = (
    "https://github.com/RVC-Boss/GPT-SoVITS.git",
)
ROCM_PIP_MIRRORS = (
    ("aliyun", "https://mirrors.aliyun.com/pypi/simple"),
    ("tuna", "https://pypi.tuna.tsinghua.edu.cn/simple"),
    ("tencent", "https://mirrors.cloud.tencent.com/pypi/simple"),
    ("pypi", "https://pypi.org/simple"),
)

GPU_PACKAGES = {
    "amd_rocm": {
        "file": "G2PWModel.zip",
        "label": "AMD Radeon / 锐龙核显 (ROCm 7.2.1)",
        "size_bytes": 588856634,   # ~0.55 GiB（G2PWModel.zip，ModelScope API 实测）
        "sha256": "46292be0374a49308069233cd5c147ae4c41806558e4781a2467a31a4d8099da",
        "install_mode": "rocm",
        "extra_download_bytes": 4140000000,  # ~2.09 GiB ROCm 轮子 + ~1.78 GiB 推理底模 + ~32 MiB 词典
    },
    "nvidia50": {
        "file": "GPT-SoVITS-v5-20261005nvidia50x0.7z",
        "label": "NVIDIA 50 系显卡 (RTX 5070/5080/5090 等)",
        "size_bytes": 10644626883,   # ~9.91 GiB（ModelScope repo API 实测）
        "sha256": "27b269fc1c53823dc9d404ada83f4444b300e455011db9861ec72e01b6fc5d5e",
        "install_mode": "bundle_7z",
    },
    "general": {
        "file": "GPT-SoVITS-v5-20261005.7z",
        "label": "其他显卡 (NVIDIA RTX 30/40 系等)",
        "size_bytes": 10869111823,   # ~10.12 GiB（ModelScope repo API 实测）
        "sha256": "2c1cd034af0e76854a8023d0f1fd6156ef2414bcfd5c88aae3309e1263e0fffe",
        "install_mode": "bundle_7z",
    },
}

MODELSCOPE_REPO = "FlowerCry/gpt-sovits-7z-pacakges"
HF_PKG_REPO = "lj1995/GPT-SoVITS-windows-package"
DISK_SPACE_FACTOR = 3.6
_ROCM_DISK_SPACE_FACTOR = 2.6
_SEVEN_Z_MAGIC = b"7z\xbc\xaf\x27\x1c"
_ZIP_MAGIC = b"PK\x03\x04"

ROCM_SOURCE_META = [
    {
        "id": "rocm_modelscope_direct",
        "name": "ModelScope 直链（推荐 · 预训练模型）",
        "channel": "ModelScope 直链",
        "url_template": "https://www.modelscope.cn/models/" + ROCM_PRETRAINED_REPO + "/resolve/master/{file}",
    },
    {
        "id": "rocm_modelscope_api",
        "name": "ModelScope API 通道（备用）",
        "channel": "ModelScope API",
        "url_template": "https://modelscope.cn/api/v1/models/" + ROCM_PRETRAINED_REPO + "/repo?Revision=master&FilePath={file}",
    },
    {
        "id": "rocm_hf_mirror",
        "name": "HF-Mirror 国内镜像（高速下载）",
        "channel": "HF-Mirror",
        "url_template": "https://hf-mirror.com/" + ROCM_PRETRAINED_REPO + "/resolve/main/{file}?download=true",
    },
    {
        "id": "rocm_huggingface",
        "name": "HuggingFace 官方（直连 · 需 TUN）",
        "channel": "HF 官方",
        "url_template": "https://huggingface.co/" + ROCM_PRETRAINED_REPO + "/resolve/main/{file}?download=true",
    },
]

BUILTIN_SOURCE_META = [
    {
        "id": "modelscope_direct",
        "name": "ModelScope 直链（推荐 · 多线程满速）",
        "channel": "ModelScope 直链",
        "url_template": "https://www.modelscope.cn/models/" + MODELSCOPE_REPO + "/resolve/master/{file}",
    },
    {
        "id": "modelscope_api",
        "name": "ModelScope API 通道（备用）",
        "channel": "ModelScope API",
        "url_template": "https://modelscope.cn/api/v1/models/" + MODELSCOPE_REPO + "/repo?Revision=master&FilePath={file}",
    },
    {
        "id": "hf_mirror",
        "name": "HF-Mirror 国内镜像（高速下载）",
        "channel": "HF-Mirror",
        "url_template": "https://hf-mirror.com/" + HF_PKG_REPO + "/resolve/main/{file}?download=true",
    },
    {
        "id": "huggingface",
        "name": "HuggingFace 官方（直连 · 需 TUN）",
        "channel": "HF 官方",
        "url_template": "https://huggingface.co/" + HF_PKG_REPO + "/resolve/main/{file}?download=true",
    },
]

# 候选直链源模板（兼容外部调用与单测，不含百度网盘）。
BUILTIN_SOURCES = [entry["url_template"] for entry in BUILTIN_SOURCE_META]

# 安装阶段定义（阶段名, 权重），用于整体进度条计算
STAGES = [
    ("下载整合包", 0.50),    # 多源测速 + Range 续传
    ("校验完整性", 0.05),    # 大小 + SHA256
    ("解压整合包", 0.35),    # 7zr 解压（-bsp1 进度）
    ("收尾配置", 0.10),      # 目录整理 + 启动脚本
]

_PROBE_BYTES = 2 * 1024 * 1024      # 每源测速采样 2MB
_PROBE_TIMEOUT = (6, 15)
_DL_CHUNK = 1024 * 1024             # 下载写盘块 1MB
_NO_PROXY = {"http": None, "https": None}
_EXTRACT_TIMEOUT_SEC = 1800         # 7zr 解压硬超时（30 分钟）
_BAD_BINARY_CTYPES = ("text/html", "application/json", "application/xml", "text/xml")

_PCT_RE = re.compile(r"(\d{1,3})%")


# ============================================================
# GPU 探测 / 镜像清单
# ============================================================

_AMD_GFX_PATTERNS = (
    (re.compile(r"880M|890M|Ryzen\s+AI\s+9", re.IGNORECASE), "gfx1150"),
    (re.compile(r"8060S|8050S|8040S|Strix\s+Halo", re.IGNORECASE), "gfx1151"),
    (re.compile(r"RX\s*9070|R9700", re.IGNORECASE), "gfx1201"),
    (re.compile(r"RX\s*9060", re.IGNORECASE), "gfx1200"),
    (re.compile(r"RX\s*7900|W7900|W7800", re.IGNORECASE), "gfx1100"),
    (re.compile(r"RX\s*7[78]00|W7700", re.IGNORECASE), "gfx1101"),
    (re.compile(r"RX\s*7600|780M|760M", re.IGNORECASE), "gfx1102"),
)


def _infer_amd_gfx_target(gpu_name: str, pnp_id: str = "") -> str:
    """Best-effort ROCm gfx target guess from Windows adapter name / PCI ID."""
    for pat, target in _AMD_GFX_PATTERNS:
        if pat.search(gpu_name or ""):
            return target
    pnp_upper = (pnp_id or "").upper()
    if "DEV_150E" in pnp_upper:
        return "gfx1150"
    if "DEV_1586" in pnp_upper:
        return "gfx1151"
    return ""


def detect_amd_gpu_info() -> dict[str, str] | None:
    """Detect local AMD Radeon dGPU / Ryzen AI iGPU on Windows.

    Returns ``{"name", "driver", "gfx_target", "hip_runtime"}`` or ``None``.
    """
    if sys.platform != "win32":
        return None
    try:
        out = subprocess.check_output(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance Win32_VideoController | "
                "Select-Object Name,DriverVersion,PNPDeviceID | ConvertTo-Json -Compress",
            ],
            stderr=subprocess.DEVNULL,
            timeout=6,
            creationflags=subprocess.CREATE_NO_WINDOW,
        ).decode("utf-8", "replace").strip()
    except (OSError, subprocess.SubprocessError):
        return None
    if not out:
        return None
    try:
        parsed = json.loads(out)
    except ValueError:
        return None
    adapters = parsed if isinstance(parsed, list) else [parsed]
    amd_adapters = []
    for item in adapters:
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name") or "").strip()
        pnp = str(item.get("PNPDeviceID") or "").strip()
        if "VEN_1002" in pnp.upper() or re.search(r"\bAMD\b|Radeon", name, re.IGNORECASE):
            amd_adapters.append((name, str(item.get("DriverVersion") or "").strip(), pnp))
    if not amd_adapters:
        return None
    # Prefer discrete / higher-tier Radeon if multiple AMD adapters exist.
    name, driver, pnp = amd_adapters[0]
    sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    if os.path.isfile(os.path.join(sys32, "amdhip64_7.dll")):
        hip_runtime = "hip7"
    elif os.path.isfile(os.path.join(sys32, "amdhip64_6.dll")):
        hip_runtime = "hip6"
    else:
        hip_runtime = "missing"
    return {
        "name": name,
        "driver": driver,
        "gfx_target": _infer_amd_gfx_target(name, pnp),
        "hip_runtime": hip_runtime,
    }


def detect_gpu_type() -> str | None:
    """探测本机 NVIDIA 或 AMD ROCm 显卡，返回建议的引擎安装类型。

    优先级：
    1. ``nvidia-smi`` 命中 RTX 50 系 → ``'nvidia50'``，其余 NVIDIA → ``'general'``；
    2. Windows 下检测到 AMD Radeon 独显或锐龙核显（如 880M/890M/8060S/RX 7000/9000）→ ``'amd_rocm'``；
    3. 均未命中 → ``None``，交由调用方兜底。"""
    try:
        kwargs: dict = {"stderr": subprocess.DEVNULL, "timeout": 6}
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        out = subprocess.check_output(
            ["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"],
            **kwargs,
        ).decode("utf-8", "replace")
        if re.search(r"RTX\s*50\d0|50\d0\s+Ti|B\d\d\d", out, re.IGNORECASE):
            return "nvidia50"
        if "NVIDIA" in out or "RTX" in out or "GTX" in out:
            return "general"
    except (OSError, subprocess.SubprocessError):
        pass
    amd_info = detect_amd_gpu_info()
    if amd_info is not None:
        return "amd_rocm"
    return None


def _is_valid_http_mirror_url(candidate: str) -> bool:
    if not candidate or any(ch.isspace() for ch in candidate):
        return False
    try:
        parts = urllib.parse.urlsplit(candidate)
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.netloc)


def load_mirror_urls(file_name, base_dir):
    """读取 mirrors.txt（应用根目录）中的自定义镜像。

    每行一个 URL 模板，{file} 会替换为整合包文件名，# 开头为注释。
    用途：内置源整体失效时，用户可自行添加可用镜像自救，无需改代码。"""
    path = os.path.join(base_dir, "mirrors.txt")
    urls = []
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                candidate = line.replace("{file}", file_name).strip()
                if not _is_valid_http_mirror_url(candidate):
                    logger.warning("忽略 mirrors.txt 非法镜像地址: %s", candidate[:80])
                    continue
                urls.append(candidate)
    except FileNotFoundError:
        pass
    except OSError:
        pass
    return urls


def describe_sources(gpu_pkg: dict, base_dir: str = PROJECT_ROOT) -> list[dict[str, str]]:
    """返回完整可展示与测速的下载源列表（mirrors.txt 自定义源置顶 + 内置 4 源）。"""
    fname = gpu_pkg["file"]
    source_meta = ROCM_SOURCE_META if gpu_pkg.get("install_mode") == "rocm" else BUILTIN_SOURCE_META
    by_url = {
        meta["url_template"].replace("{file}", fname): meta
        for meta in source_meta
    }
    described: list[dict[str, str]] = []
    seen: set[str] = set()
    for custom_idx, url in enumerate(load_mirror_urls(fname, base_dir), start=1):
        if url in seen:
            continue
        seen.add(url)
        meta = by_url.get(url)
        if meta is not None:
            described.append({
                "id": meta["id"],
                "name": meta["name"],
                "channel": meta["channel"],
                "url": url,
            })
        else:
            described.append({
                "id": f"custom_{custom_idx}",
                "name": f"自定义镜像 #{custom_idx}（mirrors.txt）",
                "channel": "mirrors.txt",
                "url": url,
            })
    for meta in source_meta:
        url = meta["url_template"].replace("{file}", fname)
        if url in seen:
            continue
        seen.add(url)
        described.append({
            "id": meta["id"],
            "name": meta["name"],
            "channel": meta["channel"],
            "url": url,
        })
    return described


def build_source_urls(gpu_pkg, base_dir):
    """候选直链列表：用户自定义镜像优先（往往是用户确认可用的源），
    随后是内置四源。实际顺序稍后由测速重排。"""
    return [entry["url"] for entry in describe_sources(gpu_pkg, base_dir)]


def _is_valid_archive_header(file_path: str) -> bool:
    """Validate archive magic bytes (.7z or .zip) to guard against sparse preallocations."""
    low = file_path.lower()
    if low.endswith(".7z"):
        return _is_valid_7z_header(file_path)
    if low.endswith(".zip"):
        try:
            with open(file_path, "rb") as f:
                return f.read(len(_ZIP_MAGIC)) == _ZIP_MAGIC
        except OSError:
            return False
    return True


def classify_local_cache(gpu_pkg: dict, base_dir: str = PROJECT_ROOT) -> tuple[str, int]:
    """Inspect ``engine_temp/`` for ``gpu_pkg`` without double-counting archive and ``.part``.

    Returns ``(state, usable_bytes)`` where state is one of
    ``"complete"``, ``"unverified"``, ``"partial"``, ``"none"``.
    """
    base_dir = base_dir or PROJECT_ROOT
    target_dir = os.path.join(base_dir, "engine_temp")
    target_file = gpu_pkg["file"]
    expected = int(gpu_pkg["size_bytes"])
    src_pkg = os.path.join(target_dir, target_file)
    part_path = src_pkg + ".part"
    try:
        if os.path.isfile(src_pkg):
            size = os.path.getsize(src_pkg)
            if size == expected and _is_valid_archive_header(src_pkg):
                return "complete", size
            return "unverified", min(size, expected)
    except OSError:
        pass
    try:
        if os.path.isfile(part_path):
            part_size = os.path.getsize(part_path)
            return "partial", min(part_size, expected)
    except OSError:
        pass
    return "none", 0


def estimate_disk_requirement(gpu_pkg: dict, base_dir: str = PROJECT_ROOT) -> tuple[int, int]:
    """统一估算安装所需净空闲字节，仅扣除 ``engine_temp/`` 中当前目标包或断点缓存。

    返回 ``(required_bytes, matched_cache_bytes)``。
    """
    _state, matched_cache = classify_local_cache(gpu_pkg, base_dir)
    if gpu_pkg.get("install_mode") == "rocm":
        extra = int(gpu_pkg.get("extra_download_bytes", 0) or 0)
        gross = int((int(gpu_pkg["size_bytes"]) + extra) * _ROCM_DISK_SPACE_FACTOR)
        wheels_dir = os.path.join(base_dir or PROJECT_ROOT, "engine_temp", "rocm_wheels")
        if os.path.isdir(wheels_dir):
            for wheel in ROCM_WHEELS:
                wp = os.path.join(wheels_dir, wheel["local"])
                try:
                    if os.path.isfile(wp):
                        matched_cache += min(os.path.getsize(wp), wheel["size_bytes"])
                except OSError:
                    pass
    else:
        gross = int(gpu_pkg["size_bytes"] * DISK_SPACE_FACTOR)
    return max(0, gross - matched_cache), matched_cache


def _is_valid_7z_header(file_path: str) -> bool:
    """校验文件前 6 字节是否为 7z 魔数，防止外部预分配全零文件误跳下载。"""
    try:
        with open(file_path, "rb") as f:
            return f.read(len(_SEVEN_Z_MAGIC)) == _SEVEN_Z_MAGIC
    except OSError:
        return False


def _sanitize_bat_arg(text: str) -> str:
    """清理/转义批处理双引号参数中的控制字符、尾随反斜杠与 cmd 元字符。"""
    no_ctrl = "".join(
        ch if (ord(ch) >= 32 and ord(ch) != 127) else " "
        for ch in (text or "")
    )
    single_line = " ".join(no_ctrl.split())
    # 双引号内部仍会展开 %VAR%，且未闭合引号/尾随反斜杠会破坏引号转义
    cleaned = single_line.replace('"', "").replace("&", " ").replace("|", " ")
    cleaned = cleaned.replace("^", " ").replace("<", " ").replace(">", " ")
    cleaned = " ".join(cleaned.split()).rstrip("\\").strip()
    if not cleaned:
        cleaned = DEFAULT_REF_TEXT
    return cleaned.replace("%", "%%")


# ============================================================
# 多源测速
# ============================================================

def probe_source_metrics(
    url: str,
    expected_bytes: int = 0,
    cancel_cb=None,
) -> tuple[float | None, int | None]:
    """单源测速与可达性检测：返回 ``(throughput_bps, ttfb_ms)``。

    过滤 HTML/JSON/XML 错误页，并在响应携带 Content-Range / Content-Length
    时核验包体一致；测速吞吐自收到响应头起以 ``time.monotonic()`` 精确计时。
    """
    try:
        if cancel_cb is not None and cancel_cb():
            return None, None
        with requests.Session() as session:
            session.trust_env = False  # 直连测速，免疫环境/注册表代理
            _register_http_io(session=session)
            try:
                t_start = time.monotonic()
                with session.get(
                    url,
                    headers={"Range": f"bytes=0-{_PROBE_BYTES - 1}", "Accept-Encoding": "identity"},
                    stream=True,
                    timeout=_PROBE_TIMEOUT,
                    proxies=_NO_PROXY,
                ) as r:
                    _register_http_io(response=r)
                    try:
                        t_body = time.monotonic()
                        ttfb_ms = max(1, int(round((t_body - t_start) * 1000)))
                        if r.status_code not in (200, 206):
                            return None, None
                        ctype = (r.headers.get("Content-Type") or "").lower()
                        if any(bad in ctype for bad in _BAD_BINARY_CTYPES):
                            return None, None
                        if r.status_code == 206 and expected_bytes > 0:
                            cr = r.headers.get("Content-Range", "")
                            total_str = cr.rsplit("/", 1)[-1].strip()
                            if total_str.isdigit() and int(total_str) != expected_bytes:
                                return None, None
                        elif r.status_code == 200 and expected_bytes > 0:
                            cl_str = (r.headers.get("Content-Length") or "").strip()
                            if cl_str.isdigit() and int(cl_str) != expected_bytes:
                                return None, None
                        got = 0
                        for chunk in r.iter_content(chunk_size=65536):
                            if cancel_cb is not None and cancel_cb():
                                return None, None
                            if chunk:
                                got += len(chunk)
                                if got >= _PROBE_BYTES:
                                    break
                    finally:
                        _unregister_http_io(response=r)
                dt = max(time.monotonic() - t_body, 1e-6)
                if got <= 0:
                    return None, None
                return got / dt, ttfb_ms
            finally:
                _unregister_http_io(session=session)
    except Exception:
        return None, None


def benchmark_sources(urls, log_cb, cancel_cb=None, expected_bytes: int = 0):
    """并发（最多 4 路）测速，返回按速度降序的 URL 列表（不可达垫底保留原序）。"""
    log = log_cb or _noop
    if not urls:
        return []
    results: dict[int, tuple[float | None, int | None]] = {}
    pool = concurrent.futures.ThreadPoolExecutor(
        max_workers=min(4, max(1, len(urls))),
        thread_name_prefix="src-probe",
    )
    try:
        futures = {
            pool.submit(probe_source_metrics, u, expected_bytes, cancel_cb): i
            for i, u in enumerate(urls)
        }
        pending = set(futures.keys())
        while pending:
            if cancel_cb is not None and cancel_cb():
                for fut in pending:
                    fut.cancel()
                log("[提示] 测速已取消，按默认顺序尝试下载。")
                return list(urls)
            done, pending = concurrent.futures.wait(pending, timeout=0.2)
            for fut in done:
                idx = futures[fut]
                try:
                    results[idx] = fut.result()
                except Exception:
                    results[idx] = (None, None)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    scored = [(i, results.get(i, (None, None))) for i in range(len(urls))]
    ok = sorted(
        ((bps, ttfb, i) for i, (bps, ttfb) in scored if bps),
        key=lambda item: (item[0], -(item[1] or 99999)),
        reverse=True,
    )
    dead = [urls[i] for i, (bps, _ttfb) in scored if not bps]
    for rank, (bps, ttfb, i) in enumerate(ok, 1):
        lat = f" · {ttfb}ms" if ttfb is not None else ""
        log(f"[测速] 第{rank}名 ≈{bps / (1024 * 1024):.1f}MB/s{lat}  {urls[i][:88]}")
    for u in dead:
        log(f"[测速] 不可达，暂排除：{u[:88]}")
    if not ok:
        log("[警告] 所有源测速失败（网络波动或无法连通），将按默认顺序尝试直连...")
        return list(urls)
    return [urls[i] for _, _, i in ok] + dead


# ============================================================
# 下载 / 校验
# ============================================================

def compute_sha256(file_path, progress_cb=None, stage_base=0.0, stage_weight=0.0, cancel_cb=None):
    """分块（8MB）计算大文件的 SHA256，支持进度与协作式取消回调。"""
    h = hashlib.sha256()
    file_size = os.path.getsize(file_path)
    read = 0
    with open(file_path, "rb") as f:
        while True:
            if cancel_cb is not None and cancel_cb():
                raise _InstallCancelled("已在文件校验期间取消，下载缓存已保留。")
            chunk = f.read(8 * 1024 * 1024)  # 8MB 块
            if not chunk:
                break
            h.update(chunk)
            read += len(chunk)
            if progress_cb and file_size > 0 and stage_weight > 0:
                pct = stage_base + (read / file_size) * stage_weight
                progress_cb(pct)
    return h.hexdigest()


# Pinned 7zr.exe standalone CLI release (verified against official 7-zip.org download).
SEVEN_Z_VERSION = "26.04"
SEVEN_Z_SHA256 = "256feca8e274e5da655e2a284fabafd9f554365eb164862089dacd4e8276d282"


def _file_sha256_hex(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def _valid_pe_tool(path):
    """7zr.exe 体检：大小 >= 100KB、MZ 魔数头，且严格匹配固定的 SHA-256。"""
    try:
        if os.path.getsize(path) < 100 * 1024:
            return False
        with open(path, "rb") as f:
            if f.read(2) != b"MZ":
                return False
        return _file_sha256_hex(path) == SEVEN_Z_SHA256
    except OSError:
        return False


def _sleep_cancelable(seconds: float, cancel_cb) -> bool:
    """Sleep up to ``seconds`` in short steps; return True if cancelled."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if cancel_cb is not None and cancel_cb():
            return True
        time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))
    return bool(cancel_cb is not None and cancel_cb())


_TRANSIENT_DIR_LOCK_WINERRORS = frozenset({5, 32, 33})


def _is_transient_dir_lock(exc: OSError) -> bool:
    """Return True for Windows transient directory/file lock errors (AV/indexer)."""
    if isinstance(exc, PermissionError):
        return True
    return getattr(exc, "winerror", None) in _TRANSIENT_DIR_LOCK_WINERRORS


def _rmtree_safe(path: str, *, ignore_errors: bool = False, retries: int = 3) -> None:
    """Remove a directory tree, clearing read-only flags and retrying brief locks."""
    if not os.path.exists(path):
        return

    attempts = max(1, int(retries))
    last_err: OSError | None = None
    for attempt in range(attempts):
        is_last = attempt == attempts - 1

        def _handle_readonly(func, target, _exc):
            try:
                os.chmod(target, stat.S_IWRITE)
                func(target)
            except FileNotFoundError:
                return
            except OSError:
                if not (ignore_errors and is_last):
                    raise

        rm_kw = (
            {"onexc": _handle_readonly}
            if sys.version_info >= (3, 12)
            else {"onerror": _handle_readonly}
        )
        try:
            shutil.rmtree(path, **rm_kw)
            return
        except FileNotFoundError:
            return
        except OSError as exc:
            last_err = exc
            if not is_last and _is_transient_dir_lock(exc):
                time.sleep(0.3 * (attempt + 1))
                continue
            break
    if last_err is not None and not ignore_errors:
        raise last_err


def _move_dir_with_retry(
    src: str,
    dst: str,
    *,
    log_cb=None,
    cancel_cb=None,
    timeout_sec: float = 30.0,
) -> None:
    """Atomically move/rename a directory, retrying transient Windows AV/indexer locks.

    On Windows NTFS, any open handle to a file inside ``src`` (such as Windows
    Defender scanning freshly extracted ``.exe``/``.dll`` binaries right after
    7-Zip exits) causes ``os.replace`` on the directory to fail immediately with
    ``WinError 5 (ERROR_ACCESS_DENIED)``. Retrying with progressive backoff lets
    the scanner release its handle without discarding a multi-gigabyte extraction.
    """
    log = log_cb if log_cb is not None else _noop
    deadline = time.monotonic() + max(0.0, float(timeout_sec))
    attempt = 0
    last_log = 0.0
    while True:
        if cancel_cb is not None and cancel_cb():
            raise _InstallCancelled("收尾阶段被取消：已清理暂存目录，原有引擎未改动（下载已缓存）。")
        try:
            os.replace(src, dst)
            return
        except OSError as exc:
            if not _is_transient_dir_lock(exc):
                raise
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                raise
            attempt += 1
            if attempt == 1 or (now - last_log) >= 6.0:
                log(
                    "[提示] 目录正被系统或安全软件短暂扫描占用，等待解锁后重试"
                    f"（第 {attempt} 次）..."
                )
                last_log = now
            delay = min(0.5 * attempt, 2.0, remaining)
            if _sleep_cancelable(delay, cancel_cb):
                raise _InstallCancelled("收尾阶段被取消：已清理暂存目录，原有引擎未改动（下载已缓存）。")


def _locate_extracted_engine_root(staging_dir: str) -> str | None:
    """Return the extracted directory containing ``api.py`` and ``runtime/python.exe``.

    Supports both flat archives (files directly in ``staging_dir``) and single
    nested top-level folder archives (e.g. ``GPT-SoVITS-v5-20261006/``), avoiding
    redundant in-place flattening renames inside ``staging_dir``.
    """
    def _has_engine_files(root: str) -> bool:
        return (
            os.path.isfile(os.path.join(root, "api.py"))
            and os.path.isfile(os.path.join(root, "runtime", "python.exe"))
        )

    if _has_engine_files(staging_dir):
        return staging_dir
    try:
        entries = os.listdir(staging_dir)
    except OSError:
        return None
    nested_candidates = [
        os.path.join(staging_dir, name)
        for name in entries
        if os.path.isdir(os.path.join(staging_dir, name))
        and _has_engine_files(os.path.join(staging_dir, name))
    ]
    if len(nested_candidates) == 1:
        return nested_candidates[0]
    return None


def download_7z_tool(target_path, log_cb=None, cancel_cb=None):
    """下载 7zr.exe 解压工具，执行大小 + MZ 魔数 + 固定 SHA-256 校验与协作取消。

    官方站点对国内网络偶发抖动，重试 3 次；仍失败或 SHA-256 不符时给出明确提示
    并抛 RuntimeError。"""
    log = log_cb or safe_print
    if _valid_pe_tool(target_path):
        return
    if cancel_cb is not None and cancel_cb():
        raise _InstallCancelled("已取消获取解压工具。")
    url = "https://www.7-zip.org/a/7zr.exe"
    log("[状态] 正在获取 7z 解压工具 (约 590KB)...")

    last_err = None
    part_path = target_path + ".part"
    with requests.Session() as session:
        session.trust_env = False
        _register_http_io(session=session)
        try:
            for attempt in range(1, 4):
                if cancel_cb is not None and cancel_cb():
                    remove_quiet(part_path)
                    raise _InstallCancelled("已取消获取解压工具。")
                try:
                    with session.get(url, stream=True, timeout=20, proxies=_NO_PROXY) as r:
                        _register_http_io(response=r)
                        try:
                            r.raise_for_status()
                            with open(part_path, "wb") as f:
                                for chunk in r.iter_content(chunk_size=8192):
                                    if cancel_cb is not None and cancel_cb():
                                        raise _InstallCancelled("已取消获取解压工具。")
                                    if chunk:
                                        f.write(chunk)
                        finally:
                            _unregister_http_io(response=r)
                    # 完整性与供应链安全校验：PE 魔数 + 固定官方 SHA-256
                    if os.path.getsize(part_path) < 100 * 1024:
                        raise OSError(
                            f"下载内容异常（大小 {os.path.getsize(part_path)} 字节），疑似错误页"
                        )
                    with open(part_path, "rb") as pf:
                        if pf.read(2) != b"MZ":
                            raise OSError("下载内容缺少 PE 文件头（MZ），疑似网页/错误页")
                    actual_sha = _file_sha256_hex(part_path)
                    if actual_sha != SEVEN_Z_SHA256:
                        raise OSError(
                            f"7zr.exe SHA-256 校验未通过（预期 {SEVEN_Z_VERSION}: {SEVEN_Z_SHA256[:16]}...，"
                            f"实际: {actual_sha[:16]}...），已拒绝执行未经验证的可执行文件"
                        )
                    replace_with_retry(part_path, target_path)
                    log("[状态] 解压工具获取与 SHA-256 校验通过！")
                    return
                except _InstallCancelled:
                    remove_quiet(part_path)
                    raise
                except Exception as e:
                    last_err = e
                    log(f"[提示] 第 {attempt} 次获取失败: {e}")
                    remove_quiet(part_path)
                    if cancel_cb is not None and cancel_cb():
                        raise _InstallCancelled("已取消获取解压工具。")
                    if attempt < 3 and _sleep_cancelable(2.0, cancel_cb):
                        raise _InstallCancelled("已取消获取解压工具。")
        finally:
            _unregister_http_io(session=session)
    msg = (f"无法自动获取通过 SHA-256 校验的 7z 解压工具（{last_err}）。\n"
           f"请手动下载官方 7-Zip {SEVEN_Z_VERSION} 的 7zr.exe（SHA-256: {SEVEN_Z_SHA256}）"
           f"并保存到 {target_path}，然后重新运行安装。")
    log(f"[错误] {msg}")
    raise RuntimeError(msg)


def _parse_content_range(header: str) -> tuple[int, int, int | None] | None:
    """Parse ``Content-Range: bytes start-end/total`` header."""
    m = re.match(r"^\s*bytes\s+(\d+)-(\d+)/(\d+|\*)\s*$", header or "", re.IGNORECASE)
    if not m:
        return None
    start = int(m.group(1))
    end = int(m.group(2))
    total = int(m.group(3)) if m.group(3).isdigit() else None
    if start > end or (total is not None and end >= total):
        return None
    return start, end, total


def download_file_resumable(url, dest_path, expected_bytes, progress_cb, log_cb,
                            cancel_cb, stage_base=0.0, stage_weight=0.0,
                            allow_reset_part=False):
    """流式下载单源：.part 临时文件 + Range 断点续传 + 每块检查取消。"""
    log = log_cb or safe_print
    part = dest_path + ".part"
    is_7z_target = dest_path.lower().endswith(".7z")
    fobj = None
    try:
        with requests.Session() as session, _tracked_http_io(session=session):
            session.trust_env = False
            try:
                offset = os.path.getsize(part) if os.path.exists(part) else 0
            except OSError:
                offset = 0
            if offset > expected_bytes > 0:
                log("[警告] 本地断点超出文件大小（源内容可能已更新），重置断点从头下载...")
                remove_quiet(part)
                offset = 0
            if expected_bytes > 0 and offset == expected_bytes:
                if is_7z_target and not _is_valid_7z_header(part):
                    log("[警告] 本地已满断点缺少合法 7z 文件头，无法直接转正。")
                    if not allow_reset_part:
                        return False
                    remove_quiet(part)
                    offset = 0
                else:
                    try:
                        replace_with_retry(part, dest_path)
                        return True
                    except OSError:
                        return False

            # --- 服务端 Range 能力探测（仅当已有断点时） ---
            resumed = False
            if offset > 0:
                log(f"[状态] 检测到断点 {offset / (1024 ** 3):.2f}GiB，探测当前源是否支持续传...")
                range_supported = False
                range_rejected = False
                server_total = None
                try:
                    with (
                        session.get(
                            url,
                            headers={"Range": "bytes=0-0", "Accept-Encoding": "identity"},
                            stream=True,
                            timeout=(10, 15),
                            proxies=_NO_PROXY,
                        ) as probe,
                        _tracked_http_io(response=probe),
                    ):
                        probe_ctype = (probe.headers.get("Content-Type") or "").lower()
                        if any(bad in probe_ctype for bad in _BAD_BINARY_CTYPES):
                            log(f"[警告] 源探测返回非二进制类型（{probe_ctype}），保留断点换源...")
                            return False
                        if probe.status_code == 206:
                            content_range = probe.headers.get("Content-Range", "")
                            total = content_range.rsplit("/", 1)[-1].strip()
                            if total.isdigit():
                                server_total = int(total)
                            if server_total is not None and server_total < offset:
                                range_rejected = True
                            else:
                                range_supported = True
                        elif probe.status_code in (200, 416):
                            range_rejected = True
                        else:
                            log(f"[警告] 源探测返回 HTTP {probe.status_code}，保留断点换源...")
                            return False
                except requests.RequestException as e:
                    log(f"[警告] 源探测网络异常（{type(e).__name__}），保留断点换源...")
                    return False

                if range_rejected or not range_supported:
                    if not allow_reset_part:
                        log("[状态] 当前源不支持断点续传，保留断点尝试下一个源...")
                        return False
                    log("[警告] 当前源拒绝旧断点（Range 200/416/短于偏移），将在新响应就绪后从头下载...")
                    offset = 0
                else:
                    resumed = True

            headers = {"Accept-Encoding": "identity"}
            if offset > 0:
                headers["Range"] = f"bytes={offset}-"
            with (
                session.get(
                    url,
                    headers=headers,
                    stream=True,
                    timeout=(15, 30),
                    proxies=_NO_PROXY,
                ) as r,
                _tracked_http_io(response=r),
            ):
                dl_ctype = (r.headers.get("Content-Type") or "").lower()
                if any(bad in dl_ctype for bad in _BAD_BINARY_CTYPES):
                    log(f"[警告] 源返回非二进制响应（{dl_ctype}），换源：{url[:64]}")
                    return False

                if offset > 0 and r.status_code == 206:
                    parsed_cr = _parse_content_range(r.headers.get("Content-Range", ""))
                    if parsed_cr is None or parsed_cr[0] != offset:
                        log("[警告] 源 206 Content-Range 与本地偏移不一致，保留断点换源...")
                        return False
                    if parsed_cr[2] is not None and expected_bytes > 0 and parsed_cr[2] != expected_bytes:
                        log("[警告] 源 206 文件总长与预期不符，保留断点换源...")
                        return False
                elif offset > 0 and r.status_code == 200:
                    if not allow_reset_part:
                        log("[状态] 当前源忽略了 Range，保留断点尝试下一个源...")
                        return False
                    log("[提示] 下载时源忽略了 Range，将在首块校验通过后从头重新下载...")
                    offset = 0
                    resumed = False
                elif offset > 0 and r.status_code == 416:
                    if not allow_reset_part:
                        log("[状态] 当前源返回 HTTP 416，保留断点尝试下一个源...")
                        return False
                    log("[警告] 当前源返回 HTTP 416（断点偏移越界或源文件已更新），清理失效断点...")
                    remove_quiet(part)
                    return False
                elif r.status_code not in (200, 206):
                    log(f"[警告] 源返回 HTTP {r.status_code}，换源：{url[:64]}")
                    return False

                if offset == 0 and expected_bytes > 0 and r.status_code == 200:
                    cl_str = (r.headers.get("Content-Length") or "").strip()
                    if cl_str.isdigit() and int(cl_str) != expected_bytes:
                        log(f"[警告] 源 Content-Length ({cl_str}) 与预期 ({expected_bytes}) 不符，换源...")
                        return False

                # 首块先取到且校验魔数后再建/覆盖 .part：绝不破坏已有断点或留 0 字节文件
                chunk = r.raw.read(_DL_CHUNK, decode_content=False)
                if not chunk:
                    log("[警告] 源未返回任何数据（空响应），换源...")
                    return False
                while is_7z_target and offset == 0 and len(chunk) < len(_SEVEN_Z_MAGIC):
                    if cancel_cb():
                        return False
                    more = r.raw.read(_DL_CHUNK, decode_content=False)
                    if not more:
                        break
                    chunk += more
                if is_7z_target and offset == 0 and not chunk.startswith(_SEVEN_Z_MAGIC):
                    log("[警告] 源返回内容缺少 7z 魔数头（疑似网页/错误页），换源...")
                    return False
                if cancel_cb():
                    return False

                if resumed and offset > 0:
                    off_str = (f"{offset / (1024 ** 3):.2f}GB" if offset >= 1024 ** 3
                               else f"{offset / (1024 ** 2):.0f}MB")
                    log(f"[状态] 断点续传：从 {off_str} 处继续")
                elif offset <= 0:
                    log("[状态] 开始下载...")
                mode = "ab" if offset > 0 else "wb"
                try:
                    fobj = open(part, mode)
                except OSError as disk_exc:
                    raise _DiskWriteError(f"无法打开本地缓存文件：{disk_exc}") from disk_exc
                last_log = time.monotonic()
                last_log_bytes = offset
                while chunk:
                    try:
                        fobj.write(chunk)
                    except OSError as disk_exc:
                        raise _DiskWriteError(f"写入磁盘失败：{disk_exc}") from disk_exc
                    offset += len(chunk)
                    if progress_cb and stage_weight > 0:
                        progress_cb(stage_base
                                    + min(offset / max(expected_bytes, 1), 0.95) * stage_weight)
                    now = time.monotonic()
                    if now - last_log >= 5:
                        mbps = (offset - last_log_bytes) / (now - last_log) / (1024 * 1024)
                        remain = max(expected_bytes - offset, 0) / (1024 ** 3)
                        log(f"[状态] 已下载 {offset / (1024 ** 3):.2f}GB / "
                            f"{expected_bytes / (1024 ** 3):.2f}GB | "
                            f"速度 {mbps:.1f}MB/s | 剩余 {remain:.2f}GB")
                        last_log = now
                        last_log_bytes = offset
                    chunk = r.raw.read(_DL_CHUNK, decode_content=False)
                    if cancel_cb():
                        return False
                try:
                    fobj.flush()
                except OSError as disk_exc:
                    raise _DiskWriteError(f"刷新磁盘缓冲失败：{disk_exc}") from disk_exc
            if expected_bytes > 0 and offset == expected_bytes:
                if fobj is not None:
                    try:
                        fobj.close()
                    except OSError:
                        pass
                    fobj = None
                try:
                    replace_with_retry(part, dest_path)
                except OSError as disk_exc:
                    raise _DiskWriteError(f"重命名临时文件失败：{disk_exc}") from disk_exc
                return True
            if expected_bytes > 0 and offset > expected_bytes:
                log(f"[错误] 接收字节数超出预期（{offset} > {expected_bytes}），丢弃损坏临时文件...")
                if fobj is not None:
                    try:
                        fobj.close()
                    except OSError:
                        pass
                    fobj = None
                remove_quiet(part)
                return False
            log(f"[警告] 该源中途截断（{offset}/{expected_bytes} 字节），尝试下一个源续传...")
            return False
    except _DiskWriteError:
        raise
    except Exception as e:
        log(f"[警告] 源下载异常（{type(e).__name__}），尝试下一个源：{str(e)[:100]}")
        return False
    finally:
        if fobj is not None:
            try:
                fobj.close()
            except OSError:
                pass


# ============================================================
# 安装主流程
# ============================================================

def _progress_for_stages(idx):
    """计算第 idx 阶段（0-based）开始时的累计进度（0-1）"""
    return sum(w for _, w in STAGES[:idx])


def _weight_for_stage(idx):
    """获取第 idx 阶段的权重"""
    return STAGES[idx][1]


# ============================================================
# AMD ROCm 7.2.1 原生 Windows 部署流水线
# ============================================================

def _is_python312(exe: str) -> bool:
    """Return True if ``exe`` is a 64-bit Python 3.12 interpreter."""
    if not exe or not os.path.isfile(exe):
        return False
    try:
        kwargs: dict = {"stderr": subprocess.DEVNULL, "timeout": 8}
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        out = subprocess.check_output(
            [exe, "-c", "import sys, struct; print(sys.version_info[:2], struct.calcsize('P') * 8)"],
            **kwargs,
        ).decode("utf-8", "replace").strip()
        return out == "(3, 12) 64"
    except (OSError, subprocess.SubprocessError):
        return False


def _find_python312() -> str | None:
    """Locate a 64-bit Python 3.12 executable required by official ROCm 7.2.1 Windows wheels."""
    # 1) Current interpreter (unwrapping venv to its base python when possible is handled by venv itself)
    if sys.version_info[:2] == (3, 12):
        base_exe = os.path.join(getattr(sys, "base_prefix", ""), "python.exe")
        if _is_python312(base_exe):
            return base_exe
        if _is_python312(sys.executable):
            return sys.executable

    # 2) Windows py launcher
    if sys.platform == "win32":
        try:
            out = subprocess.check_output(
                ["py", "-3.12", "-c", "import sys; print(sys.executable)"],
                stderr=subprocess.DEVNULL,
                timeout=8,
                creationflags=subprocess.CREATE_NO_WINDOW,
            ).decode("utf-8", "replace").strip()
            if _is_python312(out):
                return out
        except (OSError, subprocess.SubprocessError):
            pass

    # 3) uv managed/discovered Python 3.12
    uv_bin = shutil.which("uv")
    if uv_bin:
        try:
            kwargs: dict = {"stderr": subprocess.DEVNULL, "timeout": 8}
            if sys.platform == "win32":
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            out = subprocess.check_output([uv_bin, "python", "find", "3.12"], **kwargs).decode(
                "utf-8", "replace"
            ).strip()
            if _is_python312(out):
                return out
        except (OSError, subprocess.SubprocessError):
            pass

    # 4) PATH fallbacks
    for name in ("python3.12", "python3", "python"):
        cand = shutil.which(name)
        if cand and _is_python312(cand):
            return cand
    return None


def _run_tracked_cmd(
    cmd: list[str],
    *,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    log_cb=None,
    cancel_cb=None,
    timeout_sec: float = 1800.0,
) -> tuple[int, str]:
    """Run a subprocess while tracking it for cancellation and streaming logs."""
    log = log_cb or _noop
    cancel = cancel_cb or _false
    creation_flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        creationflags=creation_flags,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    _register_extract_proc(proc)
    stop_evt = threading.Event()
    cancel_hit = threading.Event()
    timeout_hit = threading.Event()

    def _watch() -> None:
        started = time.monotonic()
        while not stop_evt.wait(0.25):
            if cancel():
                cancel_hit.set()
                _kill_proc_tree(proc)
                return
            if time.monotonic() - started > timeout_sec:
                timeout_hit.set()
                _kill_proc_tree(proc)
                return

    watcher = threading.Thread(target=_watch, daemon=True, name="rocm-cmd-watchdog")
    watcher.start()
    tail_lines: list[str] = []
    try:
        assert proc.stdout is not None
        for raw_line in iter(proc.stdout.readline, ""):
            line = raw_line.strip()
            if not line:
                continue
            tail_lines.append(line)
            if len(tail_lines) > 40:
                tail_lines.pop(0)
            log(f"  {line[:200]}")
        proc.stdout.close()
        rc = proc.wait()
    finally:
        stop_evt.set()
        _unregister_extract_proc(proc)
        if watcher.is_alive():
            watcher.join(timeout=2)

    if cancel_hit.is_set() or cancel():
        raise _InstallCancelled("安装已取消。")
    if timeout_hit.is_set():
        return -1, f"命令执行超时（{int(timeout_sec)} 秒）：{' '.join(cmd[:4])}"
    return rc, "\n".join(tail_lines)


def _extract_zip_safe(zip_path: str, dest_dir: str, cancel_cb=None) -> None:
    """Extract a ZIP archive into ``dest_dir`` safely with path-traversal guard and cancel checks."""
    cancel = cancel_cb or _false
    abs_dest = os.path.abspath(dest_dir)
    os.makedirs(abs_dest, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            if cancel():
                raise _InstallCancelled("解压阶段已取消。")
            member = info.filename
            if not member or member.startswith("/") or member.startswith("\\"):
                continue
            target = os.path.abspath(os.path.join(abs_dest, member))
            if not (target == abs_dest or target.startswith(abs_dest + os.sep)):
                continue
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
            else:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with zf.open(info, "r") as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)


def _extract_tar_safe(tar_path: str, dest_dir: str, cancel_cb=None) -> None:
    """Extract a .tar.gz archive into ``dest_dir`` safely with path-traversal guard."""
    cancel = cancel_cb or _false
    abs_dest = os.path.abspath(dest_dir)
    os.makedirs(abs_dest, exist_ok=True)
    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf.getmembers():
            if cancel():
                raise _InstallCancelled("解压阶段已取消。")
            if member.issym() or member.islnk():
                continue
            target = os.path.abspath(os.path.join(abs_dest, member.name))
            if not (target == abs_dest or target.startswith(abs_dest + os.sep)):
                continue
            if member.isdir():
                os.makedirs(target, exist_ok=True)
            elif member.isfile():
                os.makedirs(os.path.dirname(target), exist_ok=True)
                src = tf.extractfile(member)
                if src is not None:
                    with src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst, length=1024 * 1024)


def _patch_rocm_gsv_compat(gsv_dir: str, log_cb=None) -> None:
    """Apply minimal Windows ROCm compatibility patches to GPT-SoVITS runtime/source.

    1. Windows ROCm PyTorch is built with ``USE_DISTRIBUTED=0``, so
       ``torch.distributed.ReduceOp`` and ``is_initialized()`` are unavailable at
       import time in ``GPT_SoVITS/module/distrib.py``.
    2. ``torchaudio 2.9+`` defaults ``torchaudio.load()`` to ``torchcodec``,
       which has no Windows ROCm wheel; install a ``sitecustomize.py`` shim in
       ``runtime/Lib/site-packages/`` that falls back to ``soundfile``/``librosa``.
    """
    log = log_cb or _noop
    distrib_path = os.path.join(gsv_dir, "GPT_SoVITS", "module", "distrib.py")
    if os.path.isfile(distrib_path):
        try:
            with open(distrib_path, "r", encoding="utf-8", errors="replace") as fh:
                src = fh.read()
            if "_REDUCE_SUM" not in src:
                old_block = (
                    "def rank():\n"
                    "    if torch.distributed.is_initialized():\n"
                    "        return torch.distributed.get_rank()\n"
                    "    else:\n"
                    "        return 0\n\n\n"
                    "def world_size():\n"
                    "    if torch.distributed.is_initialized():\n"
                    "        return torch.distributed.get_world_size()\n"
                    "    else:\n"
                    "        return 1\n\n\n"
                    "def is_distributed():\n"
                    "    return world_size() > 1\n\n\n"
                    "def all_reduce(tensor: torch.Tensor, op=torch.distributed.ReduceOp.SUM):\n"
                )
                new_block = (
                    '_REDUCE_SUM = getattr(getattr(getattr(torch, "distributed", None), "ReduceOp", None), "SUM", None)\n\n\n'
                    "def rank():\n"
                    "    if torch.distributed.is_available() and torch.distributed.is_initialized():\n"
                    "        return torch.distributed.get_rank()\n"
                    "    else:\n"
                    "        return 0\n\n\n"
                    "def world_size():\n"
                    "    if torch.distributed.is_available() and torch.distributed.is_initialized():\n"
                    "        return torch.distributed.get_world_size()\n"
                    "    else:\n"
                    "        return 1\n\n\n"
                    "def is_distributed():\n"
                    "    return world_size() > 1\n\n\n"
                    "def all_reduce(tensor: torch.Tensor, op=_REDUCE_SUM):\n"
                )
                normalized = src.replace("\r\n", "\n")
                if old_block in normalized:
                    patched = normalized.replace(old_block, new_block, 1)
                    with open(distrib_path, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write(patched)
                    log("[状态] 已应用 Windows ROCm 兼容补丁（module/distrib.py）。")
        except OSError as exc:
            log(f"[警告] 应用 ROCm distrib.py 补丁失败（忽略）：{exc}")

    site_pkgs = os.path.join(gsv_dir, "runtime", "Lib", "site-packages")
    for stale in ("mambo_rocm_compat.pth", "_mambo_rocm_compat.py"):
        remove_quiet(os.path.join(site_pkgs, stale))

    torchaudio_patch = (
        "\n# MamboTTS ROCm compat: torchaudio 2.9 defaults load() to torchcodec (unavailable on Win ROCm).\n"
        "def _mambo_patch_torchaudio_load():\n"
        "    orig = getattr(torchaudio, 'load', None)\n"
        "    if orig is None or getattr(orig, '_mambo_patched', False):\n"
        "        return\n"
        "    def _compat_load(uri, *args, **kwargs):\n"
        "        try:\n"
        "            return orig(uri, *args, **kwargs)\n"
        "        except ImportError:\n"
        "            pass\n"
        "        try:\n"
        "            import soundfile as _sf\n"
        "            _data, _sr = _sf.read(uri, dtype='float32', always_2d=True)\n"
        "            return torch.from_numpy(_data.T.copy()), int(_sr)\n"
        "        except Exception:\n"
        "            import librosa as _lb\n"
        "            _data, _sr = _lb.load(uri, sr=None, mono=False)\n"
        "            _t = torch.as_tensor(_data, dtype=torch.float32)\n"
        "            if _t.ndim == 1:\n"
        "                _t = _t.unsqueeze(0)\n"
        "            return _t, int(_sr)\n"
        "    _compat_load._mambo_patched = True\n"
        "    torchaudio.load = _compat_load\n"
        "_mambo_patch_torchaudio_load()\n"
    )
    for entry_name in ("api.py", "api_v2.py"):
        entry_path = os.path.join(gsv_dir, entry_name)
        if not os.path.isfile(entry_path):
            continue
        try:
            with open(entry_path, "r", encoding="utf-8", errors="replace") as fh:
                src = fh.read()
            if "_mambo_patch_torchaudio_load" in src:
                continue
            normalized = src.replace("\r\n", "\n")
            if "import torchaudio\n" in normalized:
                patched = normalized.replace("import torchaudio\n", "import torchaudio\n" + torchaudio_patch, 1)
                with open(entry_path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(patched)
                log(f"[状态] 已为 {entry_name} 注入 torchaudio 2.9 soundfile 兼容层。")
        except OSError as exc:
            log(f"[警告] 应用 {entry_name} torchaudio 兼容补丁失败（忽略）：{exc}")

    # 3) Inference performance patches (idempotent, zero quality loss):
    #    - api.py: default v4 sample_steps=8 (upstream omits v4 -> 32 steps),
    #      torch.inference_mode() around encp/CFM, and LRU reference-audio cache.
    #    - dit.py: omit redundant all-True mask for single-sample inference to unlock
    #      AOTriton Flash Attention (~10x faster SDPA on RDNA 3/3.5).
    #    - t2s_model.py: pre-allocated static KV cache, GPU-resident PE, O(1) repetition
    #      penalty mask, and batched async EOS checks (exact token match).
    _patch_gsv_perf_optimizations(gsv_dir, log_cb=log)


def _patch_gsv_perf_optimizations(gsv_dir: str, log_cb=None) -> None:
    """Apply idempotent GPT-SoVITS inference speedups (v4 steps, ref cache, Flash DiT, static-KV T2S)."""
    log = log_cb or _noop

    # 3a) api.py: v4 default 8 steps + inference_mode + reference feature LRU cache
    api_path = os.path.join(gsv_dir, "api.py")
    if os.path.isfile(api_path):
        try:
            with open(api_path, "r", encoding="utf-8", errors="replace") as fh:
                src = fh.read()
            normalized = src.replace("\r\n", "\n")
            changed = False

            if "_mambo_ref_cache" not in normalized:
                old_steps = (
                    "    if sample_steps is None:\n"
                    '        sample_steps = 4 if version == "v5turbo" else 32\n'
                )
                new_steps = (
                    "    # MamboTTS perf: v4 CFM DiT default is 8 steps (v3=32, v5turbo=4).\n"
                    "    if sample_steps is None:\n"
                    '        sample_steps = 4 if version == "v5turbo" else (8 if version == "v4" else 32)\n'
                )
                if old_steps in normalized:
                    normalized = normalized.replace(old_steps, new_steps, 1)
                    changed = True

                ref_cache_helper = (
                    "\n# MamboTTS perf: LRU cache for reference audio/text/mel features across requests & clauses.\n"
                    "from collections import OrderedDict as _MamboOrderedDict\n"
                    "_mambo_ref_cache = _MamboOrderedDict()\n"
                    "_MAMBO_REF_CACHE_MAX = 8\n\n"
                    "def _mambo_ref_cache_key(ref_wav_path, prompt_text, prompt_language, version, vq_model, is_half_flag, inp_refs):\n"
                    "    if inp_refs:\n"
                    "        return None\n"
                    "    try:\n"
                    "        abs_wav = os.path.abspath(ref_wav_path)\n"
                    "        st = os.stat(abs_wav)\n"
                    "        return (abs_wav, st.st_mtime_ns, st.st_size, prompt_text, prompt_language, version, id(vq_model), bool(is_half_flag))\n"
                    "    except OSError:\n"
                    "        return None\n\n"
                )
                old_ref_start = (
                    "def get_tts_wav(\n"
                )
                if old_ref_start in normalized:
                    normalized = normalized.replace(old_ref_start, ref_cache_helper + old_ref_start, 1)
                    changed = True

                old_ref_block = (
                    '    zero_wav = np.zeros(int(hps.data.sampling_rate * 0.3), dtype=np.float16 if is_half == True else np.float32)\n'
                    '    with torch.no_grad():\n'
                    '        wav16k, sr = librosa.load(ref_wav_path, sr=16000)\n'
                    '        wav16k = torch.from_numpy(wav16k)\n'
                    '        zero_wav_torch = torch.from_numpy(zero_wav)\n'
                    '        if is_half == True:\n'
                    '            wav16k = wav16k.half().to(device)\n'
                    '            zero_wav_torch = zero_wav_torch.half().to(device)\n'
                    '        else:\n'
                    '            wav16k = wav16k.to(device)\n'
                    '            zero_wav_torch = zero_wav_torch.to(device)\n'
                    '        wav16k = torch.cat([wav16k, zero_wav_torch])\n'
                    '        ssl_content = ssl_model.model(wav16k.unsqueeze(0))["last_hidden_state"].transpose(1, 2)  # .float()\n'
                    '        codes = vq_model.extract_latent(ssl_content)\n'
                    '        prompt_semantic = codes[0, 0]\n'
                    '        prompt = prompt_semantic.unsqueeze(0).to(device)\n'
                    '\n'
                    '        is_v2pro = version in {"v2Pro", "v2ProPlus"}\n'
                    '        if version not in {"v3", "v4"} | V5_VERSIONS:\n'
                    '            refers = []\n'
                    '            if is_v2pro:\n'
                    '                sv_emb = []\n'
                    '                if sv_cn_model == None:\n'
                    '                    init_sv_cn()\n'
                    '            if inp_refs:\n'
                    '                for path in inp_refs:\n'
                    '                    try:  #####这里加上提取sv的逻辑，要么一堆sv一堆refer，要么单个sv单个refer\n'
                    '                        refer, audio_tensor = get_spepc(hps, path.name, dtype, device, is_v2pro)\n'
                    '                        refers.append(refer)\n'
                    '                        if is_v2pro:\n'
                    '                            sv_emb.append(sv_cn_model.compute_embedding3(audio_tensor))\n'
                    '                    except Exception as e:\n'
                    '                        logger.error(e)\n'
                    '            if len(refers) == 0:\n'
                    '                refers, audio_tensor = get_spepc(hps, ref_wav_path, dtype, device, is_v2pro)\n'
                    '                refers = [refers]\n'
                    '                if is_v2pro:\n'
                    '                    sv_emb = [sv_cn_model.compute_embedding3(audio_tensor)]\n'
                    '        else:\n'
                    '            refer, audio_tensor = get_spepc(hps, ref_wav_path, dtype, device)\n'
                    '\n'
                    '    t1 = ttime()\n'
                    '    # os.environ[\'version\'] = version\n'
                    '    prompt_language = dict_language[prompt_language.lower()]\n'
                    '    text_language = dict_language[text_language.lower()]\n'
                    '    phones1, bert1, norm_text1 = get_phones_and_bert(prompt_text, prompt_language, version)\n'
                )
                new_ref_block = (
                    '    zero_wav = np.zeros(int(hps.data.sampling_rate * 0.3), dtype=np.float16 if is_half == True else np.float32)\n'
                    '    prompt_language = dict_language[prompt_language.lower()]\n'
                    '    text_language = dict_language[text_language.lower()]\n'
                    '    is_v2pro = version in {"v2Pro", "v2ProPlus"}\n'
                    '    _cache_key = _mambo_ref_cache_key(ref_wav_path, prompt_text, prompt_language, version, vq_model, is_half, inp_refs)\n'
                    '    _cached_ref = _mambo_ref_cache.get(_cache_key) if _cache_key is not None else None\n'
                    '    if _cached_ref is not None:\n'
                    '        _mambo_ref_cache.move_to_end(_cache_key)\n'
                    '        prompt = _cached_ref["prompt"]\n'
                    '        refer = _cached_ref["refer"]\n'
                    '        refers = _cached_ref["refers"]\n'
                    '        sv_emb = _cached_ref["sv_emb"]\n'
                    '        phones1 = _cached_ref["phones1"]\n'
                    '        bert1 = _cached_ref["bert1"]\n'
                    '        norm_text1 = _cached_ref["norm_text1"]\n'
                    '        _cached_v34 = _cached_ref["v34"]\n'
                    '    else:\n'
                    '        refer = None\n'
                    '        refers = []\n'
                    '        sv_emb = []\n'
                    '        with torch.inference_mode():\n'
                    '            wav16k, sr = librosa.load(ref_wav_path, sr=16000)\n'
                    '            wav16k = torch.from_numpy(wav16k)\n'
                    '            zero_wav_torch = torch.from_numpy(zero_wav)\n'
                    '            if is_half == True:\n'
                    '                wav16k = wav16k.half().to(device)\n'
                    '                zero_wav_torch = zero_wav_torch.half().to(device)\n'
                    '            else:\n'
                    '                wav16k = wav16k.to(device)\n'
                    '                zero_wav_torch = zero_wav_torch.to(device)\n'
                    '            wav16k = torch.cat([wav16k, zero_wav_torch])\n'
                    '            ssl_content = ssl_model.model(wav16k.unsqueeze(0))["last_hidden_state"].transpose(1, 2)\n'
                    '            codes = vq_model.extract_latent(ssl_content)\n'
                    '            prompt_semantic = codes[0, 0]\n'
                    '            prompt = prompt_semantic.unsqueeze(0).to(device)\n'
                    '            if version not in {"v3", "v4"} | V5_VERSIONS:\n'
                    '                if is_v2pro and sv_cn_model == None:\n'
                    '                    init_sv_cn()\n'
                    '                if inp_refs:\n'
                    '                    for path in inp_refs:\n'
                    '                        try:\n'
                    '                            _ref_i, audio_tensor = get_spepc(hps, path.name, dtype, device, is_v2pro)\n'
                    '                            refers.append(_ref_i)\n'
                    '                            if is_v2pro:\n'
                    '                                sv_emb.append(sv_cn_model.compute_embedding3(audio_tensor))\n'
                    '                        except Exception as e:\n'
                    '                            logger.error(e)\n'
                    '                if len(refers) == 0:\n'
                    '                    _ref_0, audio_tensor = get_spepc(hps, ref_wav_path, dtype, device, is_v2pro)\n'
                    '                    refers = [_ref_0]\n'
                    '                    if is_v2pro:\n'
                    '                        sv_emb = [sv_cn_model.compute_embedding3(audio_tensor)]\n'
                    '            else:\n'
                    '                refer, audio_tensor = get_spepc(hps, ref_wav_path, dtype, device)\n'
                    '        phones1, bert1, norm_text1 = get_phones_and_bert(prompt_text, prompt_language, version)\n'
                    '        _cached_v34 = None\n'
                    '        if version in {"v3", "v4"} | V5_VERSIONS:\n'
                    '            with torch.inference_mode():\n'
                    '                _ph0 = torch.LongTensor(phones1).to(device).unsqueeze(0)\n'
                    '                _fea_ref0, _ge0 = vq_model.decode_encp(prompt.unsqueeze(0), _ph0, refer)\n'
                    '                _ref_aud, _rsr = torchaudio.load(ref_wav_path)\n'
                    '                _ref_aud = _ref_aud.to(device).float()\n'
                    '                if _ref_aud.shape[0] == 2:\n'
                    '                    _ref_aud = _ref_aud.mean(0).unsqueeze(0)\n'
                    '                _tgt_sr = 24000 if version == "v3" else 32000\n'
                    '                if _rsr != _tgt_sr:\n'
                    '                    _ref_aud = resample(_ref_aud, _rsr, _tgt_sr, device)\n'
                    '                _mel2_0 = mel_fn(_ref_aud) if version == "v3" else mel_fn_v4(_ref_aud)\n'
                    '                _mel2_0 = norm_spec(_mel2_0)\n'
                    '                _cached_v34 = (_fea_ref0, _ge0, _mel2_0)\n'
                    '        if _cache_key is not None:\n'
                    '            _mambo_ref_cache[_cache_key] = {\n'
                    '                "prompt": prompt, "refer": refer, "refers": refers, "sv_emb": sv_emb,\n'
                    '                "phones1": phones1, "bert1": bert1, "norm_text1": norm_text1, "v34": _cached_v34,\n'
                    '            }\n'
                    '            while len(_mambo_ref_cache) > _MAMBO_REF_CACHE_MAX:\n'
                    '                _mambo_ref_cache.popitem(last=False)\n'
                    '\n'
                    '    t1 = ttime()\n'
                )
                if old_ref_block in normalized:
                    normalized = normalized.replace(old_ref_block, new_ref_block, 1)
                    changed = True

                old_decode_block = (
                    '        with torch.no_grad():\n'
                    '            pred_semantic, idx = t2s_model.model.infer_panel(\n'
                    '                all_phoneme_ids,\n'
                    '                all_phoneme_len,\n'
                    '                prompt,\n'
                    '                bert,\n'
                    '                # prompt_phone_len=ph_offset,\n'
                    '                top_k=top_k,\n'
                    '                top_p=top_p,\n'
                    '                temperature=temperature,\n'
                    '                early_stop_num=hz * max_sec,\n'
                    '            )\n'
                    '            pred_semantic = pred_semantic[:, -idx:].unsqueeze(0)\n'
                    '        t3 = ttime()\n'
                    '\n'
                    '        if version not in {"v3", "v4"} | V5_VERSIONS:\n'
                    '            if is_v2pro:\n'
                    '                audio = (\n'
                    '                    vq_model.decode(\n'
                    '                        pred_semantic,\n'
                    '                        torch.LongTensor(phones2).to(device).unsqueeze(0),\n'
                    '                        refers,\n'
                    '                        speed=speed,\n'
                    '                        sv_emb=sv_emb,\n'
                    '                    )\n'
                    '                    .detach()\n'
                    '                    .cpu()\n'
                    '                    .numpy()[0, 0]\n'
                    '                )\n'
                    '            else:\n'
                    '                audio = (\n'
                    '                    vq_model.decode(\n'
                    '                        pred_semantic, torch.LongTensor(phones2).to(device).unsqueeze(0), refers, speed=speed\n'
                    '                    )\n'
                    '                    .detach()\n'
                    '                    .cpu()\n'
                    '                    .numpy()[0, 0]\n'
                    '                )\n'
                    '        else:\n'
                    '            phoneme_ids0 = torch.LongTensor(phones1).to(device).unsqueeze(0)\n'
                    '            phoneme_ids1 = torch.LongTensor(phones2).to(device).unsqueeze(0)\n'
                    '\n'
                    '            fea_ref, ge = vq_model.decode_encp(prompt.unsqueeze(0), phoneme_ids0, refer)\n'
                    '            ref_audio, sr = torchaudio.load(ref_wav_path)\n'
                    '            ref_audio = ref_audio.to(device).float()\n'
                    '            if ref_audio.shape[0] == 2:\n'
                    '                ref_audio = ref_audio.mean(0).unsqueeze(0)\n'
                    '\n'
                    '            tgt_sr = 24000 if version == "v3" else 32000\n'
                    '            if sr != tgt_sr:\n'
                    '                ref_audio = resample(ref_audio, sr, tgt_sr, device)\n'
                    '            mel2 = mel_fn(ref_audio) if version == "v3" else mel_fn_v4(ref_audio)\n'
                    '            mel2 = norm_spec(mel2)\n'
                    '            if version in V5_VERSIONS:\n'
                    '                fea_todo, ge = vq_model.decode_encp(pred_semantic, phoneme_ids1, refer, ge, speed)\n'
                    '                cfm_res = synthesize_v5_mel(\n'
                    '                    vq_model, fea_ref, fea_todo, mel2.to(dtype), sample_steps, cfg_rate\n'
                    '                ).to(dtype)\n'
                    '            else:\n'
                    '                T_min = min(mel2.shape[2], fea_ref.shape[2])\n'
                    '                mel2 = mel2[:, :, :T_min]\n'
                    '                fea_ref = fea_ref[:, :, :T_min]\n'
                    '                Tref = 468 if version == "v3" else 500\n'
                    '                Tchunk = 934 if version == "v3" else 1000\n'
                    '                if T_min > Tref:\n'
                    '                    mel2 = mel2[:, :, -Tref:]\n'
                    '                    fea_ref = fea_ref[:, :, -Tref:]\n'
                    '                    T_min = Tref\n'
                    '                chunk_len = Tchunk - T_min\n'
                    '                mel2 = mel2.to(dtype)\n'
                    '                fea_todo, ge = vq_model.decode_encp(pred_semantic, phoneme_ids1, refer, ge, speed)\n'
                    '                cfm_resss = []\n'
                    '                idx = 0\n'
                    '                while 1:\n'
                    '                    fea_todo_chunk = fea_todo[:, :, idx : idx + chunk_len]\n'
                    '                    if fea_todo_chunk.shape[-1] == 0:\n'
                    '                        break\n'
                    '                    idx += chunk_len\n'
                    '                    fea = torch.cat([fea_ref, fea_todo_chunk], 2).transpose(2, 1)\n'
                    '                    cfm_res = vq_model.cfm.inference(\n'
                    '                        fea, torch.LongTensor([fea.size(1)]).to(fea.device), mel2, sample_steps, inference_cfg_rate=0\n'
                    '                    )\n'
                    '                    cfm_res = cfm_res[:, :, mel2.shape[2] :]\n'
                    '                    mel2 = cfm_res[:, :, -T_min:]\n'
                    '                    fea_ref = fea_todo_chunk[:, :, -T_min:]\n'
                    '                    cfm_resss.append(cfm_res)\n'
                    '                cfm_res = torch.cat(cfm_resss, 2)\n'
                    '            cfm_res = denorm_spec(cfm_res)\n'
                )
                new_decode_block = (
                    '        with torch.inference_mode():\n'
                    '            pred_semantic, idx = t2s_model.model.infer_panel(\n'
                    '                all_phoneme_ids,\n'
                    '                all_phoneme_len,\n'
                    '                prompt,\n'
                    '                bert,\n'
                    '                # prompt_phone_len=ph_offset,\n'
                    '                top_k=top_k,\n'
                    '                top_p=top_p,\n'
                    '                temperature=temperature,\n'
                    '                early_stop_num=hz * max_sec,\n'
                    '            )\n'
                    '            pred_semantic = pred_semantic[:, -idx:].unsqueeze(0)\n'
                    '        t3 = ttime()\n'
                    '\n'
                    '        if version not in {"v3", "v4"} | V5_VERSIONS:\n'
                    '            with torch.inference_mode():\n'
                    '                if is_v2pro:\n'
                    '                    audio = (\n'
                    '                        vq_model.decode(\n'
                    '                            pred_semantic,\n'
                    '                            torch.LongTensor(phones2).to(device).unsqueeze(0),\n'
                    '                            refers,\n'
                    '                            speed=speed,\n'
                    '                            sv_emb=sv_emb,\n'
                    '                        )\n'
                    '                        .detach()\n'
                    '                        .cpu()\n'
                    '                        .numpy()[0, 0]\n'
                    '                    )\n'
                    '                else:\n'
                    '                    audio = (\n'
                    '                        vq_model.decode(\n'
                    '                            pred_semantic, torch.LongTensor(phones2).to(device).unsqueeze(0), refers, speed=speed\n'
                    '                        )\n'
                    '                        .detach()\n'
                    '                        .cpu()\n'
                    '                        .numpy()[0, 0]\n'
                    '                    )\n'
                    '        else:\n'
                    '            with torch.inference_mode():\n'
                    '                phoneme_ids1 = torch.LongTensor(phones2).to(device).unsqueeze(0)\n'
                    '                fea_ref, ge, mel2 = _cached_v34\n'
                    '                if version in V5_VERSIONS:\n'
                    '                    fea_todo, _ge_out = vq_model.decode_encp(pred_semantic, phoneme_ids1, refer, ge, speed)\n'
                    '                    cfm_res = synthesize_v5_mel(\n'
                    '                        vq_model, fea_ref, fea_todo, mel2.to(dtype), sample_steps, cfg_rate\n'
                    '                    ).to(dtype)\n'
                    '                else:\n'
                    '                    T_min = min(mel2.shape[2], fea_ref.shape[2])\n'
                    '                    mel2 = mel2[:, :, :T_min]\n'
                    '                    fea_ref = fea_ref[:, :, :T_min]\n'
                    '                    Tref = 468 if version == "v3" else 500\n'
                    '                    Tchunk = 934 if version == "v3" else 1000\n'
                    '                    if T_min > Tref:\n'
                    '                        mel2 = mel2[:, :, -Tref:]\n'
                    '                        fea_ref = fea_ref[:, :, -Tref:]\n'
                    '                        T_min = Tref\n'
                    '                    chunk_len = Tchunk - T_min\n'
                    '                    mel2 = mel2.to(dtype)\n'
                    '                    fea_todo, _ge_out = vq_model.decode_encp(pred_semantic, phoneme_ids1, refer, ge, speed)\n'
                    '                    cfm_resss = []\n'
                    '                    idx = 0\n'
                    '                    while 1:\n'
                    '                        fea_todo_chunk = fea_todo[:, :, idx : idx + chunk_len]\n'
                    '                        if fea_todo_chunk.shape[-1] == 0:\n'
                    '                            break\n'
                    '                        idx += chunk_len\n'
                    '                        fea = torch.cat([fea_ref, fea_todo_chunk], 2).transpose(2, 1)\n'
                    '                        cfm_res = vq_model.cfm.inference(\n'
                    '                            fea, torch.LongTensor([fea.size(1)]).to(fea.device), mel2, sample_steps, inference_cfg_rate=0\n'
                    '                        )\n'
                    '                        cfm_res = cfm_res[:, :, mel2.shape[2] :]\n'
                    '                        mel2 = cfm_res[:, :, -T_min:]\n'
                    '                        fea_ref = fea_todo_chunk[:, :, -T_min:]\n'
                    '                        cfm_resss.append(cfm_res)\n'
                    '                    cfm_res = torch.cat(cfm_resss, 2)\n'
                    '                cfm_res = denorm_spec(cfm_res)\n'
                )
                if old_decode_block in normalized:
                    normalized = normalized.replace(old_decode_block, new_decode_block, 1)
                    changed = True

                if changed:
                    with open(api_path, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write(normalized)
                    log("[状态] 已应用推理性能优化补丁（api.py: v4 默认 8 步 / inference_mode / 参考音频缓存）。")
        except OSError as exc:
            log(f"[警告] 应用 api.py 性能优化补丁失败（忽略）：{exc}")

    # 3b) dit.py: skip all-True attention mask for batch=1 unpadded inference (unlocks AOTriton Flash Attention)
    dit_path = os.path.join(gsv_dir, "GPT_SoVITS", "f5_tts", "model", "backbones", "dit.py")
    if os.path.isfile(dit_path):
        try:
            with open(dit_path, "r", encoding="utf-8", errors="replace") as fh:
                src = fh.read()
            normalized = src.replace("\r\n", "\n")
            if "_mambo_dit_nomask" not in normalized:
                changed = False
                old_static_mask = (
                    '            "mask": sequence_mask(x_lens, max_length=seq_len).to(cond.device),\n'
                )
                new_static_mask = (
                    '            # _mambo_dit_nomask: omit all-True mask for single-sample inference to unlock Flash SDPA\n'
                    '            "mask": None if (cond.shape[0] == 1 and int(x_lens[0]) >= seq_len) else sequence_mask(x_lens, max_length=seq_len).to(cond.device),\n'
                )
                if old_static_mask in normalized:
                    normalized = normalized.replace(old_static_mask, new_static_mask, 1)
                    changed = True

                old_trunk_mask = (
                    '        mask = (static_cache["mask"] if static_cache is not None\n'
                    '                else sequence_mask(x_lens, max_length=x.size(1)).to(x.device))\n'
                )
                new_trunk_mask = (
                    '        # _mambo_dit_nomask: omit all-True mask for single-sample inference to unlock Flash SDPA\n'
                    '        if static_cache is not None:\n'
                    '            mask = static_cache["mask"]\n'
                    '        elif x.shape[0] == 1 and int(x_lens[0]) >= x.size(1):\n'
                    '            mask = None\n'
                    '        else:\n'
                    '            mask = sequence_mask(x_lens, max_length=x.size(1)).to(x.device)\n'
                )
                if old_trunk_mask in normalized:
                    normalized = normalized.replace(old_trunk_mask, new_trunk_mask, 1)
                    changed = True

                if changed:
                    with open(dit_path, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write(normalized)
                    log("[状态] 已应用 DiT Flash Attention 优化补丁（f5_tts/model/backbones/dit.py）。")
        except OSError as exc:
            log(f"[警告] 应用 dit.py 性能优化补丁失败（忽略）：{exc}")

    # 3c) t2s_model.py: pre-allocated static KV cache + GPU PE + O(1) repetition mask + batched async EOS check
    t2s_path = os.path.join(gsv_dir, "GPT_SoVITS", "AR", "models", "t2s_model.py")
    if os.path.isfile(t2s_path):
        try:
            with open(t2s_path, "r", encoding="utf-8", errors="replace") as fh:
                src = fh.read()
            normalized = src.replace("\r\n", "\n")
            if "_mambo_fast_infer_panel" not in normalized:
                old_entry = (
                    "    def infer_panel_naive(\n"
                    "        self,\n"
                    "        x: torch.LongTensor,  #####全部文本token\n"
                    "        x_lens: torch.LongTensor,\n"
                    "        prompts: torch.LongTensor,  ####参考音频token\n"
                    "        bert_feature: torch.LongTensor,\n"
                    "        top_k: int = -100,\n"
                    "        top_p: int = 100,\n"
                    "        early_stop_num: int = -1,\n"
                    "        temperature: float = 1.0,\n"
                    "        repetition_penalty: float = 1.35,\n"
                    "        streaming_mode: bool = False,\n"
                    "        chunk_length: int = 24,\n"
                    "        **kwargs,\n"
                    "    ):\n"
                )
                fast_method = (
                    "    def _mambo_fast_infer_panel(\n"
                    "        self,\n"
                    "        x: torch.LongTensor,\n"
                    "        prompts: torch.LongTensor,\n"
                    "        bert_feature: torch.LongTensor,\n"
                    "        top_k: int = -100,\n"
                    "        top_p: float = 1.0,\n"
                    "        early_stop_num: int = -1,\n"
                    "        temperature: float = 1.0,\n"
                    "        repetition_penalty: float = 1.35,\n"
                    "        eos_check_interval: int = 4,\n"
                    "    ):\n"
                    "        # MamboTTS perf: pre-allocated static KV cache + GPU PE + O(1) seen_mask + async batched EOS.\n"
                    "        x_emb = self.ar_text_embedding(x)\n"
                    "        x_emb = x_emb + self.bert_proj(bert_feature.transpose(1, 2))\n"
                    "        x_emb = self.ar_text_position(x_emb)\n"
                    "        x_len = x_emb.shape[1]\n"
                    "        device = x_emb.device\n"
                    "        dtype = x_emb.dtype\n"
                    "\n"
                    "        y_emb = self.ar_audio_embedding(prompts)\n"
                    "        y_len = y_emb.shape[1]\n"
                    "        prefix_len = prompts.shape[1]\n"
                    "        y_pos = self.ar_audio_position(y_emb)\n"
                    "        xy_pos = torch.concat([x_emb, y_pos], dim=1)\n"
                    "        src_len = x_len + y_len\n"
                    "\n"
                    "        max_steps = 1500\n"
                    "        if early_stop_num != -1:\n"
                    "            max_steps = min(1500, int(early_stop_num) + 1)\n"
                    "        need_len = src_len + max_steps + 4\n"
                    "\n"
                    "        blocks = self.t2s_transformer.blocks\n"
                    "        num_layers = len(blocks)\n"
                    "        num_heads = self.num_head\n"
                    "        hidden_dim = self.model_dim\n"
                    "        head_dim = hidden_dim // num_heads\n"
                    "\n"
                    "        kv_state = getattr(self, '_mambo_kv_state', None)\n"
                    "        if (\n"
                    "            kv_state is None\n"
                    "            or kv_state['device'] != device\n"
                    "            or kv_state['dtype'] != dtype\n"
                    "            or kv_state['max_len'] < need_len\n"
                    "        ):\n"
                    "            alloc_len = max(2048, need_len)\n"
                    "            kv_state = {\n"
                    "                'device': device,\n"
                    "                'dtype': dtype,\n"
                    "                'max_len': alloc_len,\n"
                    "                'k': [torch.empty(1, num_heads, alloc_len, head_dim, device=device, dtype=dtype) for _ in range(num_layers)],\n"
                    "                'v': [torch.empty(1, num_heads, alloc_len, head_dim, device=device, dtype=dtype) for _ in range(num_layers)],\n"
                    "                'w_qkv': [(b.qkv_w, b.qkv_b) for b in blocks],\n"
                    "                'w_out': [(b.out_w, b.out_b) for b in blocks],\n"
                    "                'w_n1': [(b.norm_w1, b.norm_b1, b.norm_eps1) for b in blocks],\n"
                    "                'w_n2': [(b.norm_w2, b.norm_b2, b.norm_eps2) for b in blocks],\n"
                    "                'w_mlp': [(b.mlp.w1, b.mlp.b1, b.mlp.w2, b.mlp.b2) for b in blocks],\n"
                    "            }\n"
                    "            self._mambo_kv_state = kv_state\n"
                    "\n"
                    "        if self.ar_audio_position.pe.shape[1] < y_len + max_steps + 2:\n"
                    "            self.ar_audio_position.extend_pe(torch.empty(1, y_len + max_steps + 2, device=device, dtype=dtype))\n"
                    "        pe_gpu = getattr(self, '_mambo_pe_gpu', None)\n"
                    "        if pe_gpu is None or pe_gpu.device != device or pe_gpu.dtype != dtype or pe_gpu.shape[1] < y_len + max_steps + 2:\n"
                    "            pe_gpu = self.ar_audio_position.pe.to(device=device, dtype=dtype)\n"
                    "            self._mambo_pe_gpu = pe_gpu\n"
                    "\n"
                    "        k_bufs = kv_state['k']\n"
                    "        v_bufs = kv_state['v']\n"
                    "        w_qkv = kv_state['w_qkv']\n"
                    "        w_out = kv_state['w_out']\n"
                    "        w_n1 = kv_state['w_n1']\n"
                    "        w_n2 = kv_state['w_n2']\n"
                    "        w_mlp = kv_state['w_mlp']\n"
                    "        x_scale = self.ar_audio_position.x_scale\n"
                    "        alpha = self.ar_audio_position.alpha\n"
                    "\n"
                    "        x_mask = F.pad(torch.zeros((x_len, x_len), dtype=torch.bool, device=device), (0, y_len), value=True)\n"
                    "        y_mask = F.pad(torch.triu(torch.ones((y_len, y_len), dtype=torch.bool, device=device), diagonal=1), (x_len, 0), value=False)\n"
                    "        attn_mask = ~torch.concat([x_mask, y_mask], dim=0).view(1, 1, src_len, src_len)\n"
                    "\n"
                    "        h = xy_pos\n"
                    "        for i in range(num_layers):\n"
                    "            q, k, v = F.linear(h, w_qkv[i][0], w_qkv[i][1]).chunk(3, dim=-1)\n"
                    "            q = q.view(1, src_len, num_heads, head_dim).transpose(1, 2)\n"
                    "            k = k.view(1, src_len, num_heads, head_dim).transpose(1, 2)\n"
                    "            v = v.view(1, src_len, num_heads, head_dim).transpose(1, 2)\n"
                    "            k_bufs[i][:, :, :src_len, :] = k\n"
                    "            v_bufs[i][:, :, :src_len, :] = v\n"
                    "            attn = F.scaled_dot_product_attention(q, k, v, attn_mask=attn_mask)\n"
                    "            attn = attn.transpose(1, 2).reshape(1, src_len, hidden_dim)\n"
                    "            attn = F.linear(attn, w_out[i][0], w_out[i][1])\n"
                    "            h = F.layer_norm(h + attn, (hidden_dim,), w_n1[i][0], w_n1[i][1], w_n1[i][2])\n"
                    "            ff = F.linear(F.relu(F.linear(h, w_mlp[i][0], w_mlp[i][1])), w_mlp[i][2], w_mlp[i][3])\n"
                    "            h = F.layer_norm(h + ff, (hidden_dim,), w_n2[i][0], w_n2[i][1], w_n2[i][2])\n"
                    "\n"
                    "        y_buf = torch.empty((1, prefix_len + max_steps), device=device, dtype=torch.long)\n"
                    "        y_buf[:, :prefix_len] = prompts.long()\n"
                    "        seen_mask = torch.zeros((1, self.vocab_size), device=device, dtype=torch.bool)\n"
                    "        seen_mask.scatter_(1, prompts.long(), True)\n"
                    "        eos_flags = torch.zeros((eos_check_interval,), device=device, dtype=torch.bool)\n"
                    "\n"
                    "        cur_h = h[:, -1:]\n"
                    "        final_idx = max_steps - 1\n"
                    "        inv_temp = 1.0 / max(float(temperature), 1e-5)\n"
                    "        use_top_p = (top_p is not None) and (top_p < 1.0)\n"
                    "        use_top_k = (top_k is not None) and (top_k > 0)\n"
                    "\n"
                    "        for idx in range(max_steps):\n"
                    "            if idx > 0:\n"
                    "                pos = src_len + idx - 1\n"
                    "                end = pos + 1\n"
                    "                h_step = cur_h\n"
                    "                for i in range(num_layers):\n"
                    "                    q, k, v = F.linear(h_step, w_qkv[i][0], w_qkv[i][1]).chunk(3, dim=-1)\n"
                    "                    q = q.view(1, 1, num_heads, head_dim).transpose(1, 2)\n"
                    "                    k = k.view(1, 1, num_heads, head_dim).transpose(1, 2)\n"
                    "                    v = v.view(1, 1, num_heads, head_dim).transpose(1, 2)\n"
                    "                    k_bufs[i][:, :, pos:end, :] = k\n"
                    "                    v_bufs[i][:, :, pos:end, :] = v\n"
                    "                    attn = F.scaled_dot_product_attention(q, k_bufs[i][:, :, :end, :], v_bufs[i][:, :, :end, :])\n"
                    "                    attn = attn.transpose(1, 2).reshape(1, 1, hidden_dim)\n"
                    "                    attn = F.linear(attn, w_out[i][0], w_out[i][1])\n"
                    "                    h_step = F.layer_norm(h_step + attn, (hidden_dim,), w_n1[i][0], w_n1[i][1], w_n1[i][2])\n"
                    "                    ff = F.linear(F.relu(F.linear(h_step, w_mlp[i][0], w_mlp[i][1])), w_mlp[i][2], w_mlp[i][3])\n"
                    "                    h_step = F.layer_norm(h_step + ff, (hidden_dim,), w_n2[i][0], w_n2[i][1], w_n2[i][2])\n"
                    "                cur_h = h_step\n"
                    "\n"
                    "            logits = self.ar_predict_layer(cur_h[:, -1])\n"
                    "            if idx < 11:\n"
                    "                logits = logits[:, :-1]\n"
                    "\n"
                    "            if repetition_penalty != 1.0:\n"
                    "                sm = seen_mask[:, :logits.shape[1]]\n"
                    "                penalized = torch.where(logits < 0, logits * repetition_penalty, logits / repetition_penalty)\n"
                    "                logits = torch.where(sm, penalized, logits)\n"
                    "\n"
                    "            if use_top_p:\n"
                    "                sorted_logits, sorted_indices = torch.sort(logits, descending=True)\n"
                    "                cum_probs = torch.cumsum(F.softmax(sorted_logits, dim=-1), dim=-1)\n"
                    "                sorted_remove = cum_probs > top_p\n"
                    "                sorted_remove[:, 0] = False\n"
                    "                remove = sorted_remove.scatter(1, sorted_indices, sorted_remove)\n"
                    "                logits = logits.masked_fill(remove, -float('inf'))\n"
                    "\n"
                    "            logits = logits * inv_temp\n"
                    "            if use_top_k:\n"
                    "                v_top, _ = torch.topk(logits, min(int(top_k), logits.size(-1)))\n"
                    "                logits = torch.where(logits < v_top[:, -1:], -float('inf'), logits)\n"
                    "\n"
                    "            probs = F.softmax(logits, dim=-1)\n"
                    "            q_exp = torch.empty_like(probs).exponential_(1)\n"
                    "            tok = torch.argmax(probs / q_exp, dim=-1, keepdim=True)\n"
                    "\n"
                    "            y_buf[:, prefix_len + idx:prefix_len + idx + 1] = tok\n"
                    "            seen_mask.scatter_(1, tok, True)\n"
                    "\n"
                    "            slot = idx % eos_check_interval\n"
                    "            if idx >= 11:\n"
                    "                eos_flags[slot] = (torch.argmax(logits, dim=-1)[0] == self.EOS) | (tok[0, 0] == self.EOS)\n"
                    "            else:\n"
                    "                eos_flags[slot] = False\n"
                    "\n"
                    "            if slot == eos_check_interval - 1 or idx == max_steps - 1:\n"
                    "                if eos_flags[:slot + 1].any().item():\n"
                    "                    hit_offset = int(torch.nonzero(eos_flags[:slot + 1], as_tuple=False)[0].item())\n"
                    "                    final_idx = idx - slot + hit_offset\n"
                    "                    break\n"
                    "\n"
                    "            y_emb_step = self.ar_audio_embedding(tok.clamp(max=self.vocab_size - 1))\n"
                    "            cur_h = y_emb_step * x_scale + alpha * pe_gpu[:, y_len + idx:y_len + idx + 1]\n"
                    "\n"
                    "        y_out = y_buf[:, :prefix_len + final_idx]\n"
                    "        if y_out.shape[1] == 0:\n"
                    "            y_out = torch.zeros((1, 1), device=device, dtype=torch.long)\n"
                    "        return y_out, final_idx\n\n"
                )
                fast_dispatch = (
                    "        if not streaming_mode and prompts is not None and x.shape[0] == 1:\n"
                    "            yield self._mambo_fast_infer_panel(\n"
                    "                x, prompts, bert_feature,\n"
                    "                top_k=top_k, top_p=top_p, early_stop_num=early_stop_num,\n"
                    "                temperature=temperature, repetition_penalty=repetition_penalty,\n"
                    "            )\n"
                    "            return\n"
                )
                if old_entry in normalized:
                    normalized = normalized.replace(old_entry, fast_method + old_entry + fast_dispatch, 1)
                    with open(t2s_path, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write(normalized)
                    log("[状态] 已应用 T2S 静态 KV 缓存与异步 EOS 加速补丁（AR/models/t2s_model.py）。")
        except OSError as exc:
            log(f"[警告] 应用 t2s_model.py 性能优化补丁失败（忽略）：{exc}")


def _filter_rocm_requirements(req_path: str, out_path: str) -> None:
    """Sanitize upstream GPT-SoVITS requirements.txt for Windows ROCm Python 3.12.

    - Preserves preinstalled ROCm torch/torchaudio/torchvision (strips them from pip solve).
    - Replaces CUDA-only ``onnxruntime-gpu`` with CPU ``onnxruntime``.
    - Strips ``--no-binary=opencc`` so Windows without MSVC uses prebuilt wheels.
    """
    skip_pkgs = {"torch", "torchaudio", "torchvision", "torchcodec"}
    filtered: list[str] = []
    has_onnxruntime = False
    with open(req_path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.lower().startswith("--no-binary=opencc"):
                continue
            pkg_head = re.split(r"[<>=!;~\[\s]", line, maxsplit=1)[0].strip().lower()
            if pkg_head in skip_pkgs:
                continue
            if pkg_head == "onnxruntime-gpu":
                if not has_onnxruntime:
                    filtered.append("onnxruntime")
                    has_onnxruntime = True
                continue
            if pkg_head == "onnxruntime":
                if not has_onnxruntime:
                    filtered.append("onnxruntime")
                    has_onnxruntime = True
                continue
            if pkg_head == "opencc":
                filtered.append("opencc-python-reimplemented")
                continue
            filtered.append(line)
    if not has_onnxruntime:
        filtered.append("onnxruntime")
    # Ensure soundfile is available for torchaudio/librosa on Windows
    if not any(re.split(r"[<>=!;~\[\s]", x, maxsplit=1)[0].strip().lower() == "soundfile" for x in filtered):
        filtered.append("soundfile")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(filtered) + "\n")


def _download_with_mirrors(
    urls: list[str],
    dest_path: str,
    expected_bytes: int,
    progress_cb,
    log_cb,
    cancel_cb,
    stage_base: float,
    stage_weight: float,
) -> bool:
    """Download a single asset with resumable two-pass mirror fallback."""
    if os.path.isfile(dest_path) and expected_bytes > 0 and os.path.getsize(dest_path) == expected_bytes:
        if _is_valid_archive_header(dest_path):
            log_cb(f"[状态] 检测到完整缓存，跳过下载：{os.path.basename(dest_path)}")
            return True
    for attempt, allow_reset in enumerate((False, True), 1):
        if cancel_cb():
            raise _InstallCancelled("下载期间已取消（断点已保留）。")
        for url in urls:
            if cancel_cb():
                raise _InstallCancelled("下载期间已取消（断点已保留）。")
            dl_ok = download_file_resumable(
                url,
                dest_path,
                expected_bytes,
                progress_cb,
                log_cb,
                cancel_cb,
                stage_base=stage_base,
                stage_weight=stage_weight,
                allow_reset_part=allow_reset,
            )
            if dl_ok:
                return True
            if cancel_cb():
                raise _InstallCancelled("下载期间已取消（断点已保留）。")
        if attempt == 1 and not os.path.exists(dest_path + ".part"):
            break
    return False


def _install_rocm_engine(
    *,
    gpu_pkg: dict,
    base_dir: str,
    progress_cb,
    log_cb,
    state_cb,
    cancel_cb,
    preferred_url: str | None = None,
    pre_ranked_urls: list[str] | None = None,
) -> tuple[bool, str]:
    """Native Windows AMD ROCm 7.2.1 deployment for GPT-SoVITS v5."""
    log_cb("===================================================")
    log_cb("        MamboTTS AMD ROCm 7.2.1 引擎一键安装程序")
    log_cb("===================================================")

    p = engine_paths(base_dir)
    target_dir = os.path.join(base_dir, "engine_temp")
    wheels_dir = os.path.join(target_dir, "rocm_wheels")
    extract_dir = p["gsv_dir"]
    os.makedirs(target_dir, exist_ok=True)
    os.makedirs(wheels_dir, exist_ok=True)

    # ===== 阶段 0: 环境预检 + 下载 ROCm 7.2.1 轮子与预训练模型 =====
    state_cb(STAGES[0][0])

    try:
        free_bytes = shutil.disk_usage(base_dir).free
        need_bytes, existing_cache = estimate_disk_requirement(gpu_pkg, base_dir)
        if free_bytes < need_bytes:
            return False, (
                f"磁盘剩余空间不足：ROCm 部署还需约 {need_bytes / (1024**3):.1f}GiB"
                f"（已扣除匹配缓存 {existing_cache / (1024**3):.1f}GiB），当前仅剩 {free_bytes / (1024**3):.1f}GiB。\n"
                "请清理磁盘后重试。"
            )
    except OSError:
        pass

    if cancel_cb():
        return False, "下载尚未开始。"

    py312 = _find_python312()
    if not py312:
        return False, (
            f"未找到 64 位 Python 3.12：AMD 官方 Windows ROCm {ROCM_REL_VERSION} PyTorch 轮子"
            "目前仅提供 cp312 构建。\n"
            "请安装 Python 3.12 (x64)（勾选 Add Python to PATH）后重新运行安装。"
        )
    log_cb(f"[状态] 检测到 Python 3.12: {py312}")

    amd_info = detect_amd_gpu_info()
    if amd_info:
        gfx_hint = f" ({amd_info['gfx_target']})" if amd_info["gfx_target"] else ""
        log_cb(
            f"[状态] 检测到 AMD 显卡: {amd_info['name']}{gfx_hint} "
            f"| 驱动 {amd_info['driver'] or '未知'} | HIP 运行库: {amd_info['hip_runtime']}"
        )
        if amd_info["hip_runtime"] == "missing":
            log_cb(
                "[警告] System32 中未检测到 amdhip64_7.dll / amdhip64_6.dll，"
                "如部署后无法识别 GPU，请升级至 AMD Software: Adrenalin 26.2.2 或更高版本驱动。"
            )
    else:
        log_cb("[提示] 未自动识别到 AMD 显卡信息，仍将按 ROCm 7.2.1 方案继续部署。")

    # Rank pretrained mirrors once using pretrained_models.zip
    all_urls = build_source_urls(gpu_pkg, base_dir)
    base0 = _progress_for_stages(0)
    w0 = _weight_for_stage(0)
    progress_cb(base0 + 0.02 * w0)
    if preferred_url:
        ordered_primary = [preferred_url] + [u for u in (pre_ranked_urls or all_urls) if u != preferred_url]
        log_cb(f"[状态] 使用选定模型源优先传输：{preferred_url[:88]}")
    elif pre_ranked_urls:
        ordered_primary = list(dict.fromkeys(list(pre_ranked_urls) + all_urls))
        log_cb("[状态] 复用界面测速排名开始下载预训练模型...")
    else:
        log_cb(f"[状态] 正在对 {len(all_urls)} 个预训练模型镜像测速...")
        ordered_primary = benchmark_sources(
            all_urls, log_cb, cancel_cb=cancel_cb, expected_bytes=gpu_pkg["size_bytes"]
        )
    if cancel_cb():
        return False, "下载期间取消（已下载部分保留在 engine_temp，重试自动续传）。"

    # Helper to rewrite ranked mirror URLs for other files in the same pretrained repo
    primary_file = gpu_pkg["file"]

    def _urls_for_pretrained(filename: str) -> list[str]:
        if filename == primary_file:
            return list(ordered_primary)
        rewritten = [u.replace(primary_file, filename) for u in ordered_primary if primary_file in u]
        defaults = [meta["url_template"].replace("{file}", filename) for meta in ROCM_SOURCE_META]
        return list(dict.fromkeys(rewritten + defaults))

    # 0a) Download official ROCm 7.2.1 Windows wheels (~2.09 GiB total, cached in engine_temp/rocm_wheels/)
    log_cb(f"[状态] 正在获取 AMD 官方 ROCm {ROCM_REL_VERSION} Windows PyTorch 轮子...")
    pretrained_cache_dir = os.path.join(target_dir, "rocm_pretrained")
    os.makedirs(pretrained_cache_dir, exist_ok=True)
    total_rocm_bytes = sum(w["size_bytes"] for w in ROCM_WHEELS)
    total_archives_bytes = sum(a["size_bytes"] for a in ROCM_PRETRAINED_ARCHIVES)
    total_files_bytes = sum(sz for _, sz, _ in ROCM_PRETRAINED_FILES)
    grand_dl_bytes = max(1, total_rocm_bytes + total_archives_bytes + total_files_bytes)
    done_dl_bytes = 0

    for wheel in ROCM_WHEELS:
        if cancel_cb():
            return False, "下载期间取消（已下载的 ROCm 轮子已缓存，重试自动续传）。"
        w_dest = os.path.join(wheels_dir, wheel["local"])
        w_url = ROCM_WHEEL_BASE_URL + wheel["remote"]
        sub_base = base0 + (done_dl_bytes / grand_dl_bytes) * w0
        sub_weight = (wheel["size_bytes"] / grand_dl_bytes) * w0
        try:
            ok_w = _download_with_mirrors(
                [w_url],
                w_dest,
                wheel["size_bytes"],
                progress_cb,
                log_cb,
                cancel_cb,
                sub_base,
                sub_weight,
            )
        except _DiskWriteError as disk_exc:
            return False, f"本地磁盘写入失败：{disk_exc}"
        if not ok_w:
            return False, (
                f"下载 ROCm 轮子失败：{wheel['local']}\n"
                f"下载地址：{w_url}\n"
                "请检查网络连接后重试（已下载文件已保留在 engine_temp/rocm_wheels/）。"
            )
        done_dl_bytes += wheel["size_bytes"]
        progress_cb(base0 + (done_dl_bytes / grand_dl_bytes) * w0)

    # 0b) Download GPT-SoVITS archives (G2PWModel / nltk_data / open_jtalk_dic)
    for asset in ROCM_PRETRAINED_ARCHIVES:
        if cancel_cb():
            return False, "下载期间取消（已下载部分保留在 engine_temp，重试自动续传）。"
        a_dest = os.path.join(target_dir, asset["file"])
        a_urls = _urls_for_pretrained(asset["file"])
        sub_base = base0 + (done_dl_bytes / grand_dl_bytes) * w0
        sub_weight = (asset["size_bytes"] / grand_dl_bytes) * w0
        log_cb(f"[状态] 正在获取预训练资源：{asset['file']} ({asset['size_bytes'] / (1024**2):.1f} MiB)...")
        try:
            ok_a = _download_with_mirrors(
                a_urls,
                a_dest,
                asset["size_bytes"],
                progress_cb,
                log_cb,
                cancel_cb,
                sub_base,
                sub_weight,
            )
        except _DiskWriteError as disk_exc:
            return False, f"本地磁盘写入失败：{disk_exc}"
        if not ok_a:
            return False, (
                f"所有镜像源均无法下载 {asset['file']}。\n"
                f"请手动下载后放入 {target_dir}，再重试安装。"
            )
        done_dl_bytes += asset["size_bytes"]
        progress_cb(base0 + (done_dl_bytes / grand_dl_bytes) * w0)

    # 0c) Download lean GPT-SoVITS inference pretrained files (~1.01 GiB)
    for rel_path, expected_sz, _sha in ROCM_PRETRAINED_FILES:
        if cancel_cb():
            return False, "下载期间取消（已下载部分保留在 engine_temp，重试自动续传）。"
        f_dest = os.path.join(pretrained_cache_dir, *rel_path.split("/"))
        os.makedirs(os.path.dirname(f_dest), exist_ok=True)
        f_urls = _urls_for_pretrained(rel_path)
        sub_base = base0 + (done_dl_bytes / grand_dl_bytes) * w0
        sub_weight = (expected_sz / grand_dl_bytes) * w0
        if expected_sz >= 1024 * 1024:
            log_cb(f"[状态] 正在获取推理底模：{rel_path} ({expected_sz / (1024**2):.1f} MiB)...")
        try:
            ok_f = _download_with_mirrors(
                f_urls,
                f_dest,
                expected_sz,
                progress_cb,
                log_cb,
                cancel_cb,
                sub_base,
                sub_weight,
            )
        except _DiskWriteError as disk_exc:
            return False, f"本地磁盘写入失败：{disk_exc}"
        if not ok_f:
            return False, f"所有镜像源均无法下载推理底模文件：{rel_path}，请重试。"
        done_dl_bytes += expected_sz
        progress_cb(base0 + (done_dl_bytes / grand_dl_bytes) * w0)

    log_cb("[状态] ROCm 轮子与预训练资源下载完成。")
    progress_cb(_progress_for_stages(1))

    # ===== 阶段 1: 校验完整性 =====
    state_cb(STAGES[1][0])
    if cancel_cb():
        return False, "已在下载完成后取消，缓存已保留。"

    base1 = _progress_for_stages(1)
    w1 = _weight_for_stage(1)
    verify_items: list[tuple[str, str, int, str]] = [
        (a["file"], os.path.join(target_dir, a["file"]), a["size_bytes"], a["sha256"])
        for a in ROCM_PRETRAINED_ARCHIVES
    ] + [
        (rel, os.path.join(pretrained_cache_dir, *rel.split("/")), sz, sha)
        for rel, sz, sha in ROCM_PRETRAINED_FILES
    ]
    for idx, (label_name, fpath, exp_sz, exp_sha) in enumerate(verify_items):
        actual_size = os.path.getsize(fpath)
        if actual_size != exp_sz:
            return False, (
                f"{label_name} 大小校验失败（实际 {actual_size} / 预期 {exp_sz}），请重试。"
            )
        if exp_sz >= 5 * 1024 * 1024:
            log_cb(f"[状态] 校验 SHA-256: {label_name}...")
        actual_sha = compute_sha256(
            fpath,
            progress_cb=progress_cb,
            stage_base=base1 + (idx / len(verify_items)) * w1,
            stage_weight=w1 / len(verify_items),
            cancel_cb=cancel_cb,
        )
        if actual_sha.lower() != exp_sha.lower():
            return False, (
                f"{label_name} SHA-256 校验未通过（预期 {exp_sha[:16]}...，"
                f"实际 {actual_sha[:16]}...）。请删除该文件后重试。"
            )
    for wheel in ROCM_WHEELS:
        w_dest = os.path.join(wheels_dir, wheel["local"])
        if not os.path.isfile(w_dest) or os.path.getsize(w_dest) != wheel["size_bytes"]:
            return False, f"ROCm 轮子 {wheel['local']} 大小不完整，请删除后重试。"
    log_cb("[状态] 全部文件完整性校验通过。")
    progress_cb(_progress_for_stages(2))

    # ===== 阶段 2: 获取 GPT-SoVITS 源码 + 构建 Python 3.12 ROCm 运行时 + 解压模型 =====
    state_cb(STAGES[2][0])
    base2 = _progress_for_stages(2)
    w2 = _weight_for_stage(2)

    staging_dir = os.path.join(base_dir, "GPT-SoVITS._staging")
    backup_dir = os.path.join(base_dir, "GPT-SoVITS._old")
    if os.path.exists(staging_dir):
        try:
            _rmtree_safe(staging_dir)
        except OSError as exc:
            return False, f"清理上次失败的暂存目录失败：{exc}"
    os.makedirs(staging_dir, exist_ok=True)

    try:
        # 2a) Fetch GPT-SoVITS source (git clone --depth 1 preferred, zip archive fallback)
        git_bin = shutil.which("git")
        source_ready = False
        if git_bin:
            for git_url in ROCM_GSV_GIT_URLS:
                log_cb(f"[状态] 正在克隆 GPT-SoVITS 源码 ({git_url})...")
                rc, tail = _run_tracked_cmd(
                    [git_bin, "clone", "--depth", "1", git_url, staging_dir],
                    log_cb=log_cb,
                    cancel_cb=cancel_cb,
                    timeout_sec=300,
                )
                if rc == 0 and os.path.isfile(os.path.join(staging_dir, "api.py")):
                    source_ready = True
                    break
                _rmtree_safe(staging_dir, ignore_errors=True)
                os.makedirs(staging_dir, exist_ok=True)
                log_cb(f"[警告] git clone 失败（rc={rc}），尝试源码压缩包回退...")

        if not source_ready:
            src_zip = os.path.join(target_dir, "GPT-SoVITS-main.zip")
            zip_ok = False
            for z_url in ROCM_GSV_SOURCE_ZIP_URLS:
                log_cb(f"[状态] 正在下载 GPT-SoVITS 源码包：{z_url[:80]}...")
                try:
                    with requests.Session() as sess, _tracked_http_io(session=sess):
                        sess.trust_env = False
                        with sess.get(z_url, stream=True, timeout=(15, 60), proxies=_NO_PROXY) as r, _tracked_http_io(response=r):
                            r.raise_for_status()
                            with open(src_zip + ".part", "wb") as fh:
                                for chunk in r.iter_content(chunk_size=1024 * 1024):
                                    if cancel_cb():
                                        raise _InstallCancelled("下载源码期间已取消。")
                                    if chunk:
                                        fh.write(chunk)
                    replace_with_retry(src_zip + ".part", src_zip)
                    zip_ok = True
                    break
                except _InstallCancelled:
                    remove_quiet(src_zip + ".part")
                    raise
                except Exception as exc:
                    remove_quiet(src_zip + ".part")
                    log_cb(f"[警告] 源码包下载失败：{exc}")
            if not zip_ok:
                return False, "无法获取 GPT-SoVITS 源码，请检查 GitHub 网络连接后重试。"
            tmp_src = os.path.join(target_dir, "_gsv_src_extract")
            _rmtree_safe(tmp_src, ignore_errors=True)
            _extract_zip_safe(src_zip, tmp_src, cancel_cb=cancel_cb)
            entries = [os.path.join(tmp_src, e) for e in os.listdir(tmp_src) if os.path.isdir(os.path.join(tmp_src, e))]
            src_root = entries[0] if len(entries) == 1 else tmp_src
            _rmtree_safe(staging_dir, ignore_errors=True)
            _move_dir_with_retry(src_root, staging_dir, log_cb=log_cb, cancel_cb=cancel_cb)
            _rmtree_safe(tmp_src, ignore_errors=True)
            remove_quiet(src_zip)
        progress_cb(base2 + 0.12 * w2)

        # 2b) Install lean inference pretrained models & G2PWModel
        log_cb("[状态] 正在部署推理预训练底模（chinese-hubert-base / roberta / sv / fast_langdetect）...")
        for rel_path, _sz, _sha in ROCM_PRETRAINED_FILES:
            if cancel_cb():
                raise _InstallCancelled("部署底模期间已取消。")
            src_f = os.path.join(pretrained_cache_dir, *rel_path.split("/"))
            dst_f = os.path.join(staging_dir, "GPT_SoVITS", *rel_path.split("/"))
            os.makedirs(os.path.dirname(dst_f), exist_ok=True)
            shutil.copy2(src_f, dst_f)
        progress_cb(base2 + 0.30 * w2)

        log_cb("[状态] 正在解压中文多音字模型 (G2PWModel.zip)...")
        _extract_zip_safe(
            os.path.join(target_dir, "G2PWModel.zip"),
            os.path.join(staging_dir, "GPT_SoVITS", "text"),
            cancel_cb=cancel_cb,
        )
        progress_cb(base2 + 0.38 * w2)

        # 2c) Create isolated Python 3.12 venv at staging/runtime
        runtime_dir = os.path.join(staging_dir, "runtime")
        log_cb(f"[状态] 正在创建独立 Python 3.12 运行时 ({runtime_dir})...")
        rc, tail = _run_tracked_cmd(
            [py312, "-m", "venv", runtime_dir],
            log_cb=log_cb,
            cancel_cb=cancel_cb,
            timeout_sec=180,
        )
        if rc != 0:
            return False, f"创建 Python 3.12 虚拟环境失败（退出码 {rc}）：\n{tail}"

        rt_python = os.path.join(runtime_dir, "Scripts", "python.exe")
        if not os.path.isfile(rt_python):
            return False, f"虚拟环境缺少解释器：{rt_python}"
        progress_cb(base2 + 0.44 * w2)

        # 2d) Install ROCm 7.2.1 SDK + PyTorch/TorchAudio/TorchVision wheels
        uv_bin = shutil.which("uv")
        rocm_sdk_paths = [os.path.join(wheels_dir, w["local"]) for w in ROCM_WHEELS[:4]]
        rocm_torch_paths = [os.path.join(wheels_dir, w["local"]) for w in ROCM_WHEELS[4:]]

        def _pip_env(domestic: bool) -> dict[str, str]:
            env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
            if domestic:
                for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "PIP_PROXY"):
                    env.pop(key, None)
                env["NO_PROXY"] = "*"
                env["no_proxy"] = "*"
                env["PIP_NO_PROXY"] = "*"
            return env

        def _ranked_pip_mirrors() -> list[tuple[str, str]]:
            try:
                from mambotts.infra import ensure_deps

                ranked = ensure_deps.benchmark_mirrors()
                if ranked:
                    return [(n, ensure_deps.MIRRORS[n]) for n, _ in ranked if n in ensure_deps.MIRRORS]
            except Exception:
                pass
            return list(ROCM_PIP_MIRRORS)

        pip_mirrors_cache: list[tuple[str, str]] | None = None

        def _install_pkgs(args_list: list[str], *, allow_mirrors: bool = True, desc: str = "") -> tuple[bool, str]:
            nonlocal pip_mirrors_cache
            if desc:
                log_cb(f"[状态] {desc}")
            if allow_mirrors:
                if pip_mirrors_cache is None:
                    log_cb("[状态] 正在测速 PyPI 镜像源以加速依赖安装...")
                    pip_mirrors_cache = _ranked_pip_mirrors()
                mirrors = pip_mirrors_cache
            else:
                mirrors = [("local", "")]
            last_tail = ""
            for m_name, m_url in mirrors:
                if cancel_cb():
                    raise _InstallCancelled("依赖安装期间已取消。")
                if uv_bin:
                    cmd = [uv_bin, "pip", "install", "--python", rt_python, "--no-cache"]
                    if m_url:
                        cmd += ["-i", m_url]
                    cmd += args_list
                else:
                    cmd = [rt_python, "-m", "pip", "install", "--no-cache-dir", "--disable-pip-version-check"]
                    if m_url:
                        cmd += ["-i", m_url, "--timeout", "30", "--retries", "2"]
                    cmd += args_list
                rc_i, tail_i = _run_tracked_cmd(
                    cmd,
                    cwd=staging_dir,
                    env=_pip_env(domestic=(m_name not in ("pypi", "local"))),
                    log_cb=log_cb,
                    cancel_cb=cancel_cb,
                    timeout_sec=1200,
                )
                if rc_i == 0:
                    return True, tail_i
                last_tail = tail_i
                if allow_mirrors:
                    log_cb(f"[警告] PyPI 源 {m_name} 安装失败（rc={rc_i}），切换下一个源...")
            return False, last_tail

        ok_sdk, tail_sdk = _install_pkgs(
            rocm_sdk_paths,
            allow_mirrors=True,
            desc=f"正在安装 AMD ROCm {ROCM_REL_VERSION} SDK 核心库...",
        )
        if not ok_sdk:
            return False, f"安装 ROCm SDK 失败：\n{tail_sdk}"
        progress_cb(base2 + 0.62 * w2)

        ok_torch, tail_torch = _install_pkgs(
            rocm_torch_paths,
            allow_mirrors=True,
            desc=f"正在安装 PyTorch ROCm {ROCM_REL_VERSION} (torch / torchaudio / torchvision)...",
        )
        if not ok_torch:
            return False, f"安装 PyTorch ROCm 失败：\n{tail_torch}"
        progress_cb(base2 + 0.74 * w2)

        # 2e) Install sanitized GPT-SoVITS requirements (never overwriting ROCm torch/torchaudio)
        raw_req = os.path.join(staging_dir, "requirements.txt")
        rocm_req = os.path.join(staging_dir, "requirements_rocm.txt")
        if os.path.isfile(raw_req):
            _filter_rocm_requirements(raw_req, rocm_req)
            ok_req, tail_req = _install_pkgs(
                ["-r", rocm_req],
                allow_mirrors=True,
                desc="正在安装 GPT-SoVITS 推理依赖（已替换 onnxruntime 为 AMD 兼容版）...",
            )
            if not ok_req:
                return False, f"安装 GPT-SoVITS 依赖失败：\n{tail_req}"
        progress_cb(base2 + 0.90 * w2)

        # 2f) Extract nltk_data and open_jtalk_dic into runtime
        log_cb("[状态] 正在解压 NLTK 与 OpenJTalk 词典...")
        _extract_zip_safe(
            os.path.join(target_dir, "nltk_data.zip"),
            runtime_dir,
            cancel_cb=cancel_cb,
        )
        try:
            ojt_dir = subprocess.check_output(
                [rt_python, "-c", "import os, pyopenjtalk; print(os.path.dirname(pyopenjtalk.__file__))"],
                stderr=subprocess.DEVNULL,
                timeout=15,
                creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
            ).decode("utf-8", "replace").strip()
            if ojt_dir and os.path.isdir(ojt_dir):
                _extract_tar_safe(
                    os.path.join(target_dir, "open_jtalk_dic_utf_8-1.11.tar.gz"),
                    ojt_dir,
                    cancel_cb=cancel_cb,
                )
        except (OSError, subprocess.SubprocessError) as exc:
            log_cb(f"[提示] 解压 OpenJTalk 词典跳过（仅日语前端需要）：{exc}")

        # 2g) Apply Windows ROCm compatibility patches & copy ffmpeg/ffprobe
        _patch_rocm_gsv_compat(staging_dir, log_cb=log_cb)
        for tool_name in ("ffmpeg.exe", "ffprobe.exe"):
            found = shutil.which(tool_name)
            if found and os.path.isfile(found):
                try:
                    shutil.copy2(found, os.path.join(runtime_dir, "Scripts", tool_name))
                except OSError:
                    pass

        progress_cb(_progress_for_stages(3))

        # ===== 阶段 3: 验证 ROCm GPU + 原子部署目录 + 生成启动脚本 =====
        state_cb(STAGES[3][0])
        if cancel_cb():
            _rmtree_safe(staging_dir, ignore_errors=True)
            return False, "收尾阶段被取消：已清理暂存目录，原有引擎未改动。"

        log_cb("[状态] 正在验证 ROCm GPU 推理环境...")
        probe_code = (
            "import torch\n"
            "hip = getattr(torch.version, 'hip', None)\n"
            "avail = torch.cuda.is_available()\n"
            "name = torch.cuda.get_device_name(0) if avail else 'CPU'\n"
            "print(f'torch={torch.__version__} hip={hip} cuda_avail={avail} device={name}')\n"
            "assert hip, 'PyTorch is not ROCm build'\n"
            "if avail:\n"
            "    x = torch.randn(64, 64, device='cuda')\n"
            "    y = (x @ x.T).sum().item()\n"
            "    print(f'gpu_matmul_ok={y:.2f}')\n"
        )
        rc_v, tail_v = _run_tracked_cmd(
            [rt_python, "-c", probe_code],
            cwd=staging_dir,
            log_cb=log_cb,
            cancel_cb=cancel_cb,
            timeout_sec=120,
        )
        if rc_v != 0:
            return False, f"ROCm PyTorch 自检失败：\n{tail_v}"

        if os.path.exists(backup_dir):
            _rmtree_safe(backup_dir)
        moved_old = False
        try:
            if os.path.exists(extract_dir):
                log_cb("[状态] 正在替换旧版引擎目录...")
                _move_dir_with_retry(extract_dir, backup_dir, log_cb=log_cb, cancel_cb=cancel_cb)
                moved_old = True
            _move_dir_with_retry(staging_dir, extract_dir, log_cb=log_cb, cancel_cb=cancel_cb)
        except (_InstallCancelled, OSError) as exc:
            if moved_old and not os.path.exists(extract_dir) and os.path.exists(backup_dir):
                try:
                    _move_dir_with_retry(backup_dir, extract_dir, timeout_sec=5.0)
                except OSError:
                    pass
            _rmtree_safe(staging_dir, ignore_errors=True)
            if isinstance(exc, _InstallCancelled):
                return False, "收尾阶段被取消：已清理暂存目录，原有引擎未改动。"
            return False, f"更新引擎目录失败（目录被占用或拒绝访问）：{exc}"
        if moved_old:
            _rmtree_safe(backup_dir, ignore_errors=True)

        # Refresh ROCm console-script launchers after staging -> final directory rename
        # so uv trampoline executables point to the final GPT-SoVITS/runtime path.
        final_rt_py = os.path.join(extract_dir, "runtime", "Scripts", "python.exe")
        if uv_bin and os.path.isfile(final_rt_py):
            rocm_refresh = [
                os.path.join(wheels_dir, ROCM_WHEELS[0]["local"]),
                os.path.join(wheels_dir, ROCM_WHEELS[3]["local"]),
            ]
            if all(os.path.isfile(x) for x in rocm_refresh):
                log_cb("[状态] 正在刷新 ROCm 工具脚本路径...")
                _run_tracked_cmd(
                    [uv_bin, "pip", "install", "--python", final_rt_py, "--reinstall", "--no-deps", "--no-cache", *rocm_refresh],
                    cwd=extract_dir,
                    log_cb=log_cb,
                    cancel_cb=cancel_cb,
                    timeout_sec=180,
                )

        log_cb("[状态] 正在生成 ROCm 本地引擎启动脚本...")
        sovits_rel = os.path.join("..", "models", SOVITS_MODEL)
        gpt_rel = os.path.join("..", "models", GPT_MODEL)
        ref_rel = os.path.join("..", "models", REF_WAV)
        safe_ref_text = _sanitize_bat_arg(_engine_default_ref_text(p["ref_wav"]))
        api_bat_content = (
            "@echo off\n"
            "title GPT-SoVITS Local API Server (AMD ROCm)\n"
            "chcp 65001 >nul\n"
            "cd /d \"%~dp0\"\n"
            "set \"MIOPEN_FIND_MODE=FAST\"\n"
            "set \"TORCH_ROCM_AOTRITON_ENABLE_EXPERIMENTAL=1\"\n"
            "set \"NLTK_DATA=%~dp0runtime\\nltk_data\"\n"
            "set \"PATH=%~dp0runtime\\Scripts;%PATH%\"\n"
            "echo Starting GPT-SoVITS ROCm API on http://127.0.0.1:9880 ...\n"
            "runtime\\Scripts\\python.exe api.py -a 127.0.0.1 -p 9880 ^\n"
            f"  -s \"{sovits_rel}\" ^\n"
            f"  -g \"{gpt_rel}\" ^\n"
            f"  -dr \"{ref_rel}\" ^\n"
            f"  -dt \"{safe_ref_text}\" ^\n"
            "  -dl zh\n"
            "pause\n"
        )
        try:
            with open(os.path.join(extract_dir, "go-api-mambo.bat"), "w", encoding="utf-8") as f:
                f.write(api_bat_content)
        except OSError as e:
            log_cb(f"[提示] 启动脚本生成失败（不影响程序内启动引擎）: {e}")

        try:
            with open(os.path.join(extract_dir, INSTALL_MARKER), "w", encoding="utf-8") as f:
                f.write(
                    f"installed_at={time.strftime('%Y-%m-%d %H:%M:%S')}\n"
                    "package=amd_rocm\n"
                    "backend=rocm\n"
                    f"rocm_version={ROCM_REL_VERSION}\n"
                )
        except OSError:
            pass

        progress_cb(1.0)
        log_cb("===================================================")
        log_cb("恭喜！GPT-SoVITS AMD ROCm 本地 GPU 推理引擎部署成功！")
        log_cb("===================================================")
        log_cb(f"安装路径: {extract_dir}")
        return True, "ROCm 引擎安装成功"
    except _InstallCancelled:
        _rmtree_safe(staging_dir, ignore_errors=True)
        raise
    except Exception:
        _rmtree_safe(staging_dir, ignore_errors=True)
        raise


def install_engine(
    progress_cb=None,
    log_cb=None,
    state_cb=None,
    gpu_type=None,
    cancel_cb=None,
    base_dir=PROJECT_ROOT,
    preferred_url: str | None = None,
    pre_ranked_urls: list[str] | None = None,
):
    """执行完整安装流程（供 UI/CLI 调用）。

    参数:
        progress_cb:     callback(p: float)  整体进度 0.0~1.0
        log_cb:          callback(msg: str)  状态日志文本
        state_cb:        callback(stage: str) 当前阶段名（STAGES 中的名称）
        gpu_type:        None 时自动探测（detect_gpu_type），失败回落 "general"
        cancel_cb:       callback() -> bool  协作式取消检查
        base_dir:        应用根目录（GPT-SoVITS/、models/、7zr.exe、engine_temp/ 所在处）
        preferred_url:   用户选定优先源 URL；置顶并跳过冗余多源重测
        pre_ranked_urls: UI 已测速排序好的源列表（保持其降序与兜底顺位）
    返回: (success: bool, message: str)
    """
    progress_cb = progress_cb or _noop
    log_cb = log_cb or safe_print
    state_cb = state_cb or _noop
    cancel_cb = cancel_cb or _false

    # 显卡档位：未指定 → 自动探测 → 兜底通用包（兼容面最大）
    if gpu_type is None:
        gpu_type = detect_gpu_type() or "general"
    gpu_pkg = GPU_PACKAGES.get(gpu_type, GPU_PACKAGES["general"])
    target_file = gpu_pkg["file"]

    base_dir = base_dir or PROJECT_ROOT
    try:
        lock_ctx = _acquire_install_lock(base_dir)
        lock_ctx.__enter__()
    except BlockingIOError:
        msg = "另一个安装任务正在操作该目录，请等待其完成后再试（勿同时运行 GUI 与终端安装）。"
        log_cb(f"[错误] {msg}")
        return False, msg

    try:
        if gpu_pkg.get("install_mode") == "rocm":
            return _install_rocm_engine(
                gpu_pkg=gpu_pkg,
                base_dir=base_dir,
                progress_cb=progress_cb,
                log_cb=log_cb,
                state_cb=state_cb,
                cancel_cb=cancel_cb,
                preferred_url=preferred_url,
                pre_ranked_urls=pre_ranked_urls,
            )

        log_cb("===================================================")
        log_cb("               MamboTTS 引擎一键安装程序")
        log_cb("===================================================")

        p = engine_paths(base_dir)
        target_dir = os.path.join(base_dir, "engine_temp")
        extract_dir = p["gsv_dir"]
        tool_path = os.path.join(base_dir, "7zr.exe")
        os.makedirs(target_dir, exist_ok=True)

        # ===== 阶段 0: 下载整合包（多源测速或手选优选 + Range 续传 + 失败换源） =====
        state_cb(STAGES[0][0])

        # 磁盘空间预检（与 setup_view 共享 estimate_disk_requirement 唯一数据源）
        try:
            free_bytes = shutil.disk_usage(base_dir).free
            need_bytes, existing_cache = estimate_disk_requirement(gpu_pkg, base_dir)
            if free_bytes < need_bytes:
                return False, (
                    f"磁盘剩余空间不足：还需约 {need_bytes / (1024**3):.1f}GiB"
                    f"（整合包 {gpu_pkg['size_bytes'] / (1024**3):.1f}GiB + 解压产物，已扣除匹配缓存"
                    f" {existing_cache / (1024**3):.1f}GiB），当前仅剩 {free_bytes / (1024**3):.1f}GiB。\n"
                    "请清理磁盘，或把 MamboTTS 移到空间充足的磁盘后重试。"
                )
        except OSError:
            pass  # 极端环境拿不到磁盘信息时不拦截主流程

        if cancel_cb():
            return False, "下载尚未开始。"

        log_cb(f"[状态] 已选择显卡类型: {gpu_pkg['label']}")
        src_7z = os.path.join(target_dir, target_file)
        part_path = src_7z + ".part"
        downloaded_in_run = False

        # 完整缓存检查：除字节数外增加 .7z 魔数校验，防止外部下载工具预分配零文件被误删
        if os.path.exists(src_7z) and os.path.getsize(src_7z) == gpu_pkg["size_bytes"]:
            if not _is_valid_7z_header(src_7z):
                return False, (
                    f"检测到 {target_file} 文件大小已满但 7z 文件头无效（可能外部下载工具仍在"
                    "预分配或尚未写完）。请等待外部下载完成，或手动删除该文件后重试。"
                )
            log_cb("[状态] 检测到完整整合包缓存，跳过下载。")
        else:
            all_urls = build_source_urls(gpu_pkg, base_dir)
            base0 = _progress_for_stages(0)
            w0 = _weight_for_stage(0)
            progress_cb(base0 + 0.02 * w0)
            if preferred_url:
                ordered = [preferred_url]
                for u in (pre_ranked_urls or all_urls):
                    if u not in ordered:
                        ordered.append(u)
                log_cb(f"[状态] 使用选定下载源优先传输：{preferred_url[:88]}")
            elif pre_ranked_urls:
                ordered = list(dict.fromkeys(list(pre_ranked_urls) + all_urls))
                log_cb("[状态] 复用界面测速排名开始下载...")
            else:
                log_cb(
                    f"[状态] 开始下载 {target_file}（{gpu_pkg['size_bytes'] / (1024**3):.2f}GiB），"
                    f"正在对 {len(all_urls)} 个候选源测速..."
                )
                ordered = benchmark_sources(
                    all_urls, log_cb, cancel_cb=cancel_cb, expected_bytes=gpu_pkg["size_bytes"]
                )
            if cancel_cb():
                return False, "下载期间取消（已下载部分保留在 engine_temp，重试自动续传）。"
            progress_cb(base0 + 0.06 * w0)
            downloaded = False
            for attempt, allow_reset in enumerate((False, True), 1):
                if downloaded:
                    break
                if cancel_cb():
                    return False, "下载期间取消（已下载部分保留在 engine_temp，重试自动续传）。"
                if allow_reset and os.path.exists(part_path):
                    stale = os.path.getsize(part_path)
                    log_cb(
                        f"[状态] 第 2 轮容错检查（当前断点 {stale / (1024**3):.2f}GiB）："
                        "若确认源端拒绝偏移则重置断点，网络瞬断则保留继传..."
                    )
                log_cb(
                    f"[状态] 第 {attempt} 轮尝试："
                    f"{'允许校正失效断点' if allow_reset else '优先断点续传'}..."
                )
                for url in ordered:
                    if cancel_cb():
                        return False, "下载期间取消（已下载部分保留在 engine_temp，重试自动续传）。"
                    max_try = 2 if attempt == 1 else 1
                    for retry in range(max_try):
                        try:
                            dl_ok = download_file_resumable(
                                url, src_7z, gpu_pkg["size_bytes"],
                                progress_cb, log_cb, cancel_cb,
                                stage_base=base0, stage_weight=w0,
                                allow_reset_part=allow_reset,
                            )
                        except _DiskWriteError as disk_exc:
                            log_cb(f"[错误] 本地磁盘写入失败，已停止切换源重试：{disk_exc}")
                            return False, (
                                f"本地磁盘写入失败（可能磁盘空间已满、权限不足或设备离线）：{disk_exc}\n"
                                "已保留断点文件，处理完磁盘问题后重试即可继续下载。"
                            )
                        if dl_ok:
                            downloaded = True
                            downloaded_in_run = True
                            break
                        if cancel_cb():
                            return False, "下载期间取消（已下载部分保留在 engine_temp，重试自动续传）。"
                        if retry + 1 < max_try:
                            log_cb("[状态] 短暂重连同一源...")
                            time.sleep(0.5)
                    if downloaded:
                        break
                    log_cb("[状态] 当前源失败，自动切换下一个源...")
                if not downloaded and not os.path.exists(part_path):
                    break
            if not downloaded:
                if cancel_cb():
                    return False, "下载期间取消（已下载部分保留在 engine_temp，重试自动续传）。"
                return False, (
                    "所有下载源均失败，可任选以下方式自救：\n"
                    "1. 检查网络后直接重试安装——已下载部分自动续传，不浪费流量；\n"
                    f"2. 手动下载 {target_file} 放入 {target_dir}；\n"
                    "3. 若有更快镜像，把 URL 写入应用根目录的 mirrors.txt"
                    "（每行一条，{file} 为文件名占位符）。"
                )
        log_cb("[状态] 整合包下载完成。")
        progress_cb(_progress_for_stages(1))  # 阶段0结束

        # ===== 阶段 1: 校验完整性 =====
        state_cb(STAGES[1][0])
        if cancel_cb():
            return False, "已在下载完成后取消。"

        actual_size = os.path.getsize(src_7z)
        if actual_size != gpu_pkg["size_bytes"]:
            log_cb("[错误] 文件大小与记录不符："
                   f"实际 {actual_size / (1024**3):.2f}GiB / 期望 {gpu_pkg['size_bytes'] / (1024**3):.2f}GiB")
            if downloaded_in_run:
                remove_quiet(src_7z)
            return False, "整合包大小校验失败，请重试安装。"

        expected_sha = gpu_pkg.get("sha256", "")
        log_cb("[状态] 正在计算文件 SHA256...")
        actual = compute_sha256(
            src_7z,
            progress_cb=progress_cb,
            stage_base=_progress_for_stages(1),
            stage_weight=_weight_for_stage(1),
            cancel_cb=cancel_cb,
        )
        if expected_sha:
            if actual.lower() != expected_sha.lower():
                log_cb("[错误] 文件校验失败！")
                log_cb(f"  期望: {expected_sha}")
                log_cb(f"  实际: {actual}")
                if downloaded_in_run:
                    log_cb("已自动清理损坏下载缓存，请重新运行安装程序。")
                    remove_quiet(src_7z)
                    return False, "文件校验失败，缓存已清理，请重新运行。"
                return False, (
                    f"现有缓存 {target_file} 的 SHA256 校验未通过（可能外部文件未下完或版本不对），"
                    "已保留原文件未删除，请确认或移除后重试。"
                )
            log_cb("[状态] 文件校验通过。")
        else:
            log_cb(f"[提示] 本次整合包 SHA256: {actual}")
        progress_cb(_progress_for_stages(2))  # 阶段1结束

        # ===== 阶段 2: 解压整合包（先解压至 _staging 目录，成功后原子切换） =====
        state_cb(STAGES[2][0])
        if cancel_cb():
            return False, "已在校验完成后取消，整合包已缓存，重试可跳过下载。"

        if os.path.exists(tool_path) and not _valid_pe_tool(tool_path):
            log_cb("[警告] 检测到已存在的 7zr.exe 校验未通过（大小/PE头/SHA-256），重新获取...")
            remove_quiet(tool_path)
        if not os.path.exists(tool_path):
            download_7z_tool(tool_path, log_cb, cancel_cb=cancel_cb)

        try:
            free_before_extract = shutil.disk_usage(base_dir).free
            extract_need = int(actual_size * max(2.2, DISK_SPACE_FACTOR - 1.0))
            if free_before_extract < extract_need:
                return False, (
                    f"解压所需磁盘空间不足：约需 {extract_need / (1024**3):.1f}GiB，"
                    f"当前仅剩 {free_before_extract / (1024**3):.1f}GiB。\n"
                    "整合包已保存在 engine_temp/，请清理磁盘空间后重试安装（无需重新下载）。"
                )
        except OSError:
            pass

        staging_dir = os.path.join(base_dir, "GPT-SoVITS._staging")
        backup_dir = os.path.join(base_dir, "GPT-SoVITS._old")
        if os.path.exists(staging_dir):
            try:
                _rmtree_safe(staging_dir)
            except OSError as exc:
                return False, f"清理上次失败的解压暂存目录失败：{exc}"
        os.makedirs(staging_dir, exist_ok=True)

        log_cb(f"[状态] 正在使用 7-Zip 解压整合包到暂存区: {staging_dir} ...")
        log_cb("[提示] 解压大文件约需要 1-2 分钟，请不要关闭窗口...")

        extract_base = _progress_for_stages(2)
        extract_weight = _weight_for_stage(2)
        proc_holder: list[subprocess.Popen | None] = [None]
        stop_evt = threading.Event()
        cancel_hit = threading.Event()
        timeout_hit = threading.Event()

        def _kill_extract_proc():
            proc = proc_holder[0]
            if proc is not None:
                _kill_proc_tree(proc)

        def _watch_extract():
            """看护线程：协作式取消 + 解压硬超时，均通过杀 7zr 进程生效。"""
            started = time.monotonic()
            while not stop_evt.wait(0.25):
                if cancel_cb():
                    cancel_hit.set()
                    _kill_extract_proc()
                    return
                if time.monotonic() - started > _EXTRACT_TIMEOUT_SEC:
                    timeout_hit.set()
                    _kill_extract_proc()
                    return

        watcher = threading.Thread(target=_watch_extract, daemon=True, name="extract-watchdog")
        rc = -1
        proc = None
        try:
            creation_flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
            proc = subprocess.Popen(
                [tool_path, "x", src_7z, f"-o{staging_dir}", "-y", "-bsp1"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                creationflags=creation_flags,
            )
            proc_holder[0] = proc
            _register_extract_proc(proc)
            if cancel_cb():
                cancel_hit.set()
                _kill_extract_proc()
            watcher.start()
            assert proc.stdout is not None
            fd = proc.stdout.fileno()
            carry = ""
            while True:
                try:
                    data = os.read(fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                carry = (carry + data.decode("utf-8", "replace"))[-4096:]
                matches = _PCT_RE.findall(carry.replace("\r", "\n"))
                if matches and extract_weight > 0:
                    pct = min(int(matches[-1]), 99)
                    progress_cb(extract_base + pct / 100.0 * extract_weight)
            proc.stdout.close()
            rc = proc.wait()
        except OSError as e:
            log_cb(f"[错误] 启动 7zr 解压失败: {e}")
            _rmtree_safe(staging_dir, ignore_errors=True)
            return False, "启动解压工具失败，请检查杀毒软件是否拦截了 7zr.exe。"
        except BaseException:
            _kill_extract_proc()
            _rmtree_safe(staging_dir, ignore_errors=True)
            raise
        finally:
            stop_evt.set()
            _unregister_extract_proc(proc)
            if watcher.is_alive():
                watcher.join(timeout=2)
        if cancel_hit.is_set() or cancel_cb():
            _rmtree_safe(staging_dir, ignore_errors=True)
            return False, (
                "解压已取消：原有引擎目录保持完好，临时解压产物已清理（下载缓存已保留）。"
            )
        if timeout_hit.is_set():
            _rmtree_safe(staging_dir, ignore_errors=True)
            return False, "解压超时（30分钟），可能压缩包损坏或磁盘读写异常，请检查后重试。"
        if rc != 0:
            log_cb(f"[错误] 7zr 解压失败（退出码 {rc}），压缩包可能损坏。")
            _rmtree_safe(staging_dir, ignore_errors=True)
            return False, (
                f"解压失败（退出码 {rc}）。可重试安装；若反复失败，"
                "请删除 engine_temp 下的 7z 文件后重新安装。"
            )
        log_cb("[状态] 解压完成。")
        progress_cb(_progress_for_stages(3))  # 阶段2结束

        # ===== 阶段 3: 结构校验 + 原子部署目录 + 收尾配置 =====
        state_cb(STAGES[3][0])
        if cancel_cb():
            _rmtree_safe(staging_dir, ignore_errors=True)
            return False, (
                "收尾阶段被取消：已清理暂存目录，原有引擎未改动（下载已缓存）。"
            )

        # 直接定位解压产物中的引擎根目录（支持扁平包与单层嵌套包，避免多余的就地改名搬运）
        ready_dir = _locate_extracted_engine_root(staging_dir)
        if ready_dir is None:
            _rmtree_safe(staging_dir, ignore_errors=True)
            return False, (
                "解压产物缺少 api.py 或 runtime/python.exe，整合包结构异常。"
                "已保留原有引擎目录未覆盖。"
            )
        if ready_dir != staging_dir:
            log_cb("[状态] 优化文件目录结构...")

        # 原子替换 extract_dir：若旧目录存在，先移至 _old，失败回滚；对 Windows 短暂扫描锁自动退避重试
        if os.path.exists(backup_dir):
            try:
                _rmtree_safe(backup_dir)
            except OSError as exc:
                _rmtree_safe(staging_dir, ignore_errors=True)
                return False, f"清理上次遗留的旧版备份失败：{exc}"

        moved_old = False
        try:
            if os.path.exists(extract_dir):
                log_cb("[状态] 正在替换旧版引擎目录...")
                _move_dir_with_retry(
                    extract_dir,
                    backup_dir,
                    log_cb=log_cb,
                    cancel_cb=cancel_cb,
                )
                moved_old = True
            _move_dir_with_retry(
                ready_dir,
                extract_dir,
                log_cb=log_cb,
                cancel_cb=cancel_cb,
            )
        except _InstallCancelled:
            if moved_old and not os.path.exists(extract_dir) and os.path.exists(backup_dir):
                try:
                    _move_dir_with_retry(backup_dir, extract_dir, timeout_sec=5.0)
                except OSError:
                    pass
            _rmtree_safe(staging_dir, ignore_errors=True)
            return False, (
                "收尾阶段被取消：已清理暂存目录，原有引擎未改动（下载已缓存）。"
            )
        except OSError as exc:
            if moved_old and not os.path.exists(extract_dir) and os.path.exists(backup_dir):
                try:
                    _move_dir_with_retry(backup_dir, extract_dir, timeout_sec=5.0)
                except OSError:
                    pass
            _rmtree_safe(staging_dir, ignore_errors=True)
            return False, (
                f"更新引擎目录失败（目录被占用或拒绝访问）：{exc}\n"
                "请先关闭 GPT-SoVITS 相关进程、打开该目录的窗口或将 MamboTTS 加入杀毒软件排除项后再试"
                "（安装包缓存已保留，无需重新下载）。"
            )
        if ready_dir != staging_dir and os.path.exists(staging_dir):
            _rmtree_safe(staging_dir, ignore_errors=True)
        if moved_old:
            _rmtree_safe(backup_dir, ignore_errors=True)

        log_cb("[状态] 正在清理本次安装包缓存...")
        remove_quiet(src_7z)
        remove_quiet(part_path)
        try:
            if os.path.isdir(target_dir) and not os.listdir(target_dir):
                os.rmdir(target_dir)
        except OSError:
            pass

        log_cb("[状态] 正在生成本地引擎启动脚本...")
        sovits_rel = os.path.join("..", "models", SOVITS_MODEL)
        gpt_rel = os.path.join("..", "models", GPT_MODEL)
        ref_rel = os.path.join("..", "models", REF_WAV)
        # Bug B 修复：传入应用根目录下的 models/refer.wav（而非 GPT-SoVITS/models/）
        raw_ref_text = _engine_default_ref_text(p["ref_wav"])
        safe_ref_text = _sanitize_bat_arg(raw_ref_text)
        api_bat_content = (
            "@echo off\n"
            "title GPT-SoVITS Local API Server\n"
            "chcp 65001 >nul\n"
            "cd /d \"%~dp0\"\n"
            "echo Starting GPT-SoVITS API on http://127.0.0.1:9880 ...\n"
            "runtime\\python.exe api.py -a 127.0.0.1 -p 9880 ^\n"
            f"  -s \"{sovits_rel}\" ^\n"
            f"  -g \"{gpt_rel}\" ^\n"
            f"  -dr \"{ref_rel}\" ^\n"
            f"  -dt \"{safe_ref_text}\" ^\n"
            "  -dl zh\n"
            "pause\n"
        )
        try:
            with open(os.path.join(extract_dir, "go-api-mambo.bat"), "w",
                      encoding="utf-8") as f:
                f.write(api_bat_content)
        except OSError as e:
            log_cb(f"[提示] 启动脚本生成失败（不影响程序内启动引擎）: {e}")

        # 安装完成标记：is_engine_installed 用它识别「完整安装」，
        # 避免解压半途中断留下的 api.py+python.exe 被误判为已安装、
        # 之后引擎启动失败又不再进安装流程
        try:
            with open(os.path.join(extract_dir, INSTALL_MARKER), "w", encoding="utf-8") as f:
                f.write(f"installed_at={time.strftime('%Y-%m-%d %H:%M:%S')}\npackage={target_file}\n")
        except OSError:
            pass  # 标记写失败不致命：is_engine_installed 会走 torch 完整性代理

        progress_cb(1.0)  # 全部完成
        log_cb("===================================================")
        log_cb("恭喜！GPT-SoVITS 本地 GPU 推理引擎一键安装成功！")
        log_cb("===================================================")
        log_cb(f"安装路径: {extract_dir}")
        log_cb("接下来请启动 MamboTTS 客户端即可开始配音。")
        return True, "安装成功"

    except _InstallCancelled as e:
        return False, str(e)
    except Exception as e:
        logger.exception("安装过程中发生异常")
        log_cb(f"\n[错误] 安装过程中发生异常: {str(e)}")
        return False, f"安装过程中发生异常: {str(e)}"
    finally:
        lock_ctx.__exit__(None, None, None)
