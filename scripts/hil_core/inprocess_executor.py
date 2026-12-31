#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""In-Process Skill Executor & Batch PPK2 Window Engine for `bes-hil-loop`.

Eliminates the ~2.3-2.6 s per-call Windows Python `.venv` cold-start overhead
for fast/read-only skill operations (`ppk2-debug` analysis/window/list/info/power,
`ch9114f-gpio` GPIO & pulse control, `bes-download` doctor/ports/inspect-bin),
while keeping long-running or external-binary operations (`dldtool`, `ppk2 capture`,
`ppk2 power --hold`, `serial-peek`) as preemptible controlled subprocesses.

Design invariants:
  - Never calls skill `main()` or mutates global `sys.stdout` / root `logging`.
  - Explicitly passes `workdir/Results` to `ppk2-debug` handlers (no `os.chdir`).
  - Gracefully falls back to subprocess whenever the current interpreter differs
    from `python_exe`, a skill is a dummy stub, or optional deps are absent.
  - Provides single-reader batch multi-window slicing (`query_ppk2_windows`) so
    10+ PPK2 window queries complete in < 0.1 s in-process (or 1 subprocess on
    fallback) instead of ~26 s.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from .errors import classify_cli_failure

# Subcommands eligible for safe, fast, bounded in-process execution.
# Long-running / preemptible operations (`capture`, `power --hold`, `flash`,
# `ramrun`, `serial-peek`) intentionally remain controlled subprocesses.
INPROCESS_ELIGIBLE: dict[str, frozenset[str]] = {
    "ppk2-debug": frozenset(
        ("list", "info", "power", "sessions", "analyze", "window", "edges", "correlate", "compare")
    ),
    "ch9114f-gpio": frozenset(
        ("list", "info", "get", "set", "set-many", "pulse", "powerkey", "reset")
    ),
    "bes-download": frozenset(
        ("doctor", "ports", "programmers", "inspect-bin")
    ),
}

# Pure offline file/inspection commands that touch ZERO hardware and never need `_hw_lock`
HW_FREE_READONLY: dict[str, frozenset[str]] = {
    "ppk2-debug": frozenset(("sessions", "analyze", "window", "edges", "correlate", "compare")),
    "bes-download": frozenset(("doctor", "ports", "programmers", "inspect-bin")),
}

MAX_BATCH_WINDOWS = 100


def _same_python_exe(exe_a: str, exe_b: str) -> bool:
    try:
        pa = Path(exe_a).resolve()
        pb = Path(exe_b).resolve()
        if os.name == "nt":
            return str(pa).lower() == str(pb).lower()
        return pa == pb
    except OSError:
        return exe_a == exe_b


def is_hw_free_readonly(skill: str, subcmd: str) -> bool:
    return subcmd in HW_FREE_READONLY.get(skill, frozenset())


def is_inprocess_eligible(skill: str, subcmd: str, args: list[str]) -> bool:
    if subcmd not in INPROCESS_ELIGIBLE.get(skill, frozenset()):
        return False
    # `ppk2-debug power --hold` blocks on stdin to keep USB CDC open -> must remain subprocess
    if skill == "ppk2-debug" and subcmd == "power" and "--hold" in args:
        return False
    return True


def _extract_subcmd(args: list[str]) -> str:
    for tok in args:
        s = str(tok)
        if not s.startswith("-"):
            return s
    return ""


class InProcessSkillExecutor:
    """Lazy-loading, thread-safe in-process dispatcher for sibling BES hardware skills."""

    def __init__(
        self,
        *,
        python_exe: str,
        workdir: Path,
        enabled: bool | None = None,
    ) -> None:
        self.python_exe = str(python_exe)
        self.workdir = Path(workdir).resolve()
        if enabled is None:
            env_flag = os.environ.get("BES_HIL_INPROCESS", "1").strip().lower()
            env_enabled = env_flag not in ("0", "false", "no", "off")
            self.enabled = env_enabled and _same_python_exe(sys.executable, self.python_exe)
        else:
            self.enabled = bool(enabled)

        self._load_lock = threading.Lock()
        self._ch9114f_lock = threading.Lock()
        # Cache keyed by (skill, str(cli_path)) -> module object or None (unavailable)
        self._modules: dict[tuple[str, str], Any] = {}
        self._load_errors: dict[tuple[str, str], str] = {}

    def status_summary(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "same_interpreter": _same_python_exe(sys.executable, self.python_exe),
            "loaded_skills": sorted({k[0] for k, v in self._modules.items() if v is not None}),
            "unavailable_skills": {k[0]: v for k, v in self._load_errors.items()},
        }

    def _load_skill_module(self, skill: str, cli_path: Path) -> Any | None:
        if not self.enabled:
            return None
        resolved = str(cli_path.resolve())
        key = (skill, resolved)
        if key in self._modules:
            return self._modules[key]

        with self._load_lock:
            if key in self._modules:
                return self._modules[key]
            script_dir = str(cli_path.resolve().parent)
            if script_dir not in sys.path:
                sys.path.insert(0, script_dir)
            digest = hashlib.sha1(resolved.encode("utf-8")).hexdigest()[:10]
            mod_name = f"_bes_hil_inproc_{skill.replace('-', '_')}_{digest}"
            try:
                spec = importlib.util.spec_from_file_location(mod_name, resolved)
                if spec is None or spec.loader is None:
                    self._modules[key] = None
                    self._load_errors[key] = "Failed to build module spec"
                    return None
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                if not self._validate_module(skill, mod):
                    self._modules[key] = None
                    self._load_errors[key] = "Module missing expected CLI entrypoints (stub or incompatible version)"
                    return None
                self._modules[key] = mod
                return mod
            except Exception as exc:
                self._modules[key] = None
                self._load_errors[key] = f"{type(exc).__name__}: {exc}"
                return None

    @staticmethod
    def _validate_module(skill: str, mod: Any) -> bool:
        if skill == "ppk2-debug":
            return callable(getattr(mod, "build_parser", None)) and hasattr(mod, "runner")
        if skill == "ch9114f-gpio":
            return callable(getattr(mod, "_build_parser", None)) and callable(getattr(mod, "_cmd_list", None))
        if skill == "bes-download":
            return callable(getattr(mod, "build_parser", None)) and callable(getattr(mod, "_cmd_doctor", None))
        return False

    def warmup(self, skill_cli_paths: dict[str, Path]) -> dict[str, bool]:
        """Pre-load eligible skill modules so even the first request has ~0 ms import overhead."""
        results: dict[str, bool] = {}
        if not self.enabled:
            return results
        for skill, cli_path in skill_cli_paths.items():
            if skill in INPROCESS_ELIGIBLE and cli_path.is_file():
                mod = self._load_skill_module(skill, cli_path)
                results[skill] = mod is not None
        return results

    def try_exec(
        self,
        skill: str,
        args: list[str],
        cli_path: Path,
    ) -> dict[str, Any] | None:
        """Attempt in-process execution. Returns result dict, or None to fall back to subprocess."""
        if not self.enabled:
            return None
        subcmd = _extract_subcmd(args)
        if not is_inprocess_eligible(skill, subcmd, args):
            return None
        mod = self._load_skill_module(skill, cli_path)
        if mod is None:
            return None

        t0 = time.monotonic()
        try:
            if skill == "ppk2-debug":
                rc, parsed = self._exec_ppk2(mod, [str(a) for a in args])
            elif skill == "ch9114f-gpio":
                rc, parsed = self._exec_ch9114f(mod, [str(a) for a in args])
            elif skill == "bes-download":
                rc, parsed = self._exec_bes_download(mod, [str(a) for a in args])
            else:
                return None
        except SystemExit as exc:
            # argparse rejected arguments -> report cleanly without crashing host process
            code = int(exc.code) if isinstance(exc.code, int) else 2
            elapsed = round(time.monotonic() - t0, 4)
            msg = f"{skill} argument error (exit={code})"
            return {
                "ok": False,
                "skill": skill,
                "args": args,
                "returncode": code,
                "elapsed_s": elapsed,
                "execution_mode": "in_process",
                "parsed": {"ok": False, "error": msg},
                "stdout": None,
                "stderr": msg,
                "error": msg,
                "error_detail": classify_cli_failure(skill, msg, code),
            }
        except Exception as exc:
            elapsed = round(time.monotonic() - t0, 4)
            msg = str(exc) or type(exc).__name__
            return {
                "ok": False,
                "skill": skill,
                "args": args,
                "returncode": 1,
                "elapsed_s": elapsed,
                "execution_mode": "in_process",
                "parsed": {"ok": False, "error": msg},
                "stdout": None,
                "stderr": msg,
                "error": msg,
                "error_detail": classify_cli_failure(skill, msg, 1),
            }

        elapsed = round(time.monotonic() - t0, 4)
        ok = rc == 0 and bool(parsed.get("ok", True))
        res: dict[str, Any] = {
            "ok": ok,
            "skill": skill,
            "args": args,
            "returncode": rc,
            "elapsed_s": elapsed,
            "execution_mode": "in_process",
            "parsed": parsed,
            "stdout": None,
            "stderr": "",
        }
        if not ok:
            msg = str(parsed.get("error") or f"{skill} failed (rc={rc})")
            res["error"] = msg
            res["error_detail"] = classify_cli_failure(skill, msg, rc)
        return res

    def _exec_ppk2(self, mod: Any, args: list[str]) -> tuple[int, dict[str, Any]]:
        parser = mod.build_parser()
        ns = parser.parse_args(args)
        # Always bind results_dir to runtime's workdir/Results without mutating global RESULTS_ROOT
        if hasattr(ns, "results_dir") and not getattr(ns, "results_dir", None):
            ns.results_dir = str(self.workdir / "Results")
        data = ns.func(ns)
        if not isinstance(data, dict):
            return 1, {"ok": False, "error": "Unexpected non-dict return from ppk2_cli"}
        return 0, {"ok": True, **data}

    def _exec_ch9114f(self, mod: Any, args: list[str]) -> tuple[int, dict[str, Any]]:
        parser = mod._build_parser()
        ns = parser.parse_args(args)
        # Apply the same defaults that ch9114f_cli.main() sets after parse_args()
        # (common parent uses argparse.SUPPRESS so subparsers never overwrite root --port).
        if not hasattr(ns, "port"):
            ns.port = "auto"
        if not hasattr(ns, "mock"):
            ns.mock = False
        if not hasattr(ns, "verbose"):
            ns.verbose = False
        cmd = ns.command
        acquired = self._ch9114f_lock.acquire(timeout=3.0)
        try:
            if cmd == "list":
                payload = mod._cmd_list(ns)
            elif cmd == "info":
                payload = mod._cmd_info(ns)
            elif cmd == "get":
                payload = mod._cmd_get(ns)
            elif cmd == "set":
                payload = mod._cmd_set(ns)
            elif cmd == "set-many":
                payload = mod._cmd_set_many(ns)
            elif cmd == "pulse":
                payload = mod._cmd_pulse(ns)
            elif cmd in getattr(mod, "EVB_KEY_PRESETS", {}):
                payload = mod._cmd_key(ns, cmd)
            else:
                raise ValueError(f"Unsupported in-process ch9114f command: {cmd}")
        finally:
            if acquired:
                self._ch9114f_lock.release()
        ok = bool(isinstance(payload, dict) and payload.get("ok"))
        return (0 if ok else 1), payload

    def _exec_bes_download(self, mod: Any, args: list[str]) -> tuple[int, dict[str, Any]]:
        parser = mod.build_parser()
        ns = parser.parse_args(args)
        code, payload = ns.handler(ns)
        return int(code), payload

    # ------------------------------------------------------------------
    # Single-Reader Batch Multi-Window PPK2 Query
    # ------------------------------------------------------------------

    def query_ppk2_windows(
        self,
        cli_path: Path,
        *,
        windows: list[dict[str, Any]],
        session: str | None = None,
        time_ref: str = "absolute",
        buckets: int = 80,
        channels: str | None = None,
        raw_samples: bool = False,
        max_raw: int = 300,
        env: dict[str, str] | None = None,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        """Query multiple PPK2 time windows opening `CaptureReader` only ONCE.

        Fast path: runs in-process (< 50 ms for 10 windows).
        Fallback: runs 1 single subprocess in `self.python_exe` (1 cold start
        instead of N cold starts).
        """
        t0 = time.monotonic()
        if not windows:
            return {"ok": False, "error": "windows list must not be empty"}
        if len(windows) > MAX_BATCH_WINDOWS:
            return {
                "ok": False,
                "error": f"Requested {len(windows)} windows exceeds MAX_BATCH_WINDOWS ({MAX_BATCH_WINDOWS})",
            }

        mod = self._load_skill_module("ppk2-debug", cli_path)
        if mod is not None:
            try:
                res = self._query_ppk2_windows_inproc(
                    mod,
                    windows=windows,
                    session=session,
                    time_ref=time_ref,
                    buckets=buckets,
                    channels=channels,
                    raw_samples=raw_samples,
                    max_raw=max_raw,
                )
                res["execution_mode"] = "in_process"
                res["elapsed_s"] = round(time.monotonic() - t0, 4)
                return res
            except Exception as exc:
                return {
                    "ok": False,
                    "execution_mode": "in_process",
                    "elapsed_s": round(time.monotonic() - t0, 4),
                    "error": str(exc),
                }

        # Fallback: single subprocess batch execution so N windows pay only 1 Python startup
        return self._query_ppk2_windows_subprocess(
            cli_path,
            windows=windows,
            session=session,
            time_ref=time_ref,
            buckets=buckets,
            channels=channels,
            raw_samples=raw_samples,
            max_raw=max_raw,
            env=env,
            timeout=timeout,
            t0=t0,
        )

    def _query_ppk2_windows_inproc(
        self,
        mod: Any,
        *,
        windows: list[dict[str, Any]],
        session: str | None,
        time_ref: str,
        buckets: int,
        channels: str | None,
        raw_samples: bool,
        max_raw: int,
    ) -> dict[str, Any]:
        runner = mod.runner
        results_root = str(self.workdir / "Results")
        sdir = runner.resolve_session_dir(
            session,
            latest=(session is None),
            results_root=results_root,
        )
        ch_list = mod._parse_channel_list(channels)
        parsed_ch = runner._parse_channels(ch_list) if hasattr(runner, "_parse_channels") else (ch_list or list(range(8)))
        clamped_buckets = max(1, min(int(buckets), 500))

        # Check if we can share a single CaptureReader across all windows
        can_share_reader = all(
            hasattr(runner, attr)
            for attr in ("CaptureReader", "codec", "la", "_ms_to_bounds", "_summarize_digital", "_build_profile", "_round_opt")
        )
        items: list[dict[str, Any]] = []
        if can_share_reader:
            reader = runner.CaptureReader(sdir)
            try:
                for idx, spec in enumerate(windows):
                    items.append(
                        _slice_one_window(
                            runner,
                            reader,
                            sdir,
                            idx=idx,
                            spec=spec,
                            default_time_ref=time_ref,
                            default_buckets=clamped_buckets,
                            ch_list=parsed_ch,
                            default_raw=raw_samples,
                            default_max_raw=max_raw,
                        )
                    )
            finally:
                reader.close()
        else:
            for idx, spec in enumerate(windows):
                st = float(spec["start_ms"])
                en = float(spec["end_ms"])
                w_ref = str(spec.get("time_ref", time_ref))
                w_b = int(spec.get("buckets", clamped_buckets))
                w_raw = bool(spec.get("raw_samples", raw_samples))
                w_mr = int(spec.get("max_raw", max_raw))
                try:
                    w_res = runner.query_window(
                        sdir,
                        start_ms=st,
                        end_ms=en,
                        time_ref=w_ref,
                        buckets=w_b,
                        channels=ch_list,
                        raw_samples=w_raw,
                        max_raw=w_mr,
                    )
                    entry: dict[str, Any] = {"index": idx, "ok": True, **w_res}
                    if spec.get("label") is not None:
                        entry["label"] = str(spec["label"])
                    items.append(entry)
                except Exception as exc:
                    entry = {
                        "index": idx,
                        "ok": False,
                        "start_ms": st,
                        "end_ms": en,
                        "error": str(exc),
                    }
                    if spec.get("label") is not None:
                        entry["label"] = str(spec["label"])
                    items.append(entry)

        all_ok = all(item.get("ok") for item in items)
        return {
            "ok": all_ok,
            "session_dir": os.path.abspath(sdir),
            "time_ref": time_ref,
            "count": len(items),
            "windows": items,
        }

    def _query_ppk2_windows_subprocess(
        self,
        cli_path: Path,
        *,
        windows: list[dict[str, Any]],
        session: str | None,
        time_ref: str,
        buckets: int,
        channels: str | None,
        raw_samples: bool,
        max_raw: int,
        env: dict[str, str] | None,
        timeout: float,
        t0: float,
    ) -> dict[str, Any]:
        """Single-subprocess batch fallback when current interpreter differs from `python_exe`."""
        helper_code = "\n".join(
            [
                "import json, os, sys",
                "import numpy as np",
                "req = json.loads(sys.stdin.read())",
                "sys.path.insert(0, req['scripts_dir'])",
                "import ppk2_cli as cli, ppk2_runner as runner",
                "sdir = runner.resolve_session_dir(req['session'], latest=(req['session'] is None), results_root=req['results_root'])",
                "ch_list = cli._parse_channel_list(req['channels'])",
                "items = []",
                "reader = runner.CaptureReader(sdir) if hasattr(runner, 'CaptureReader') else None",
                "try:",
                "  for idx, w in enumerate(req['windows']):",
                "    try:",
                "      res = runner.query_window(sdir, start_ms=float(w['start_ms']), end_ms=float(w['end_ms']), time_ref=str(w.get('time_ref', req['time_ref'])), buckets=int(w.get('buckets', req['buckets'])), channels=ch_list, raw_samples=bool(w.get('raw_samples', req['raw_samples'])), max_raw=int(w.get('max_raw', req['max_raw'])))",
                "      if reader is not None and isinstance(res.get('window'), dict) and isinstance(res.get('current'), dict):",
                "        a = int(res['window'].get('start_index', 0)); b = int(res['window'].get('end_index', 0))",
                "        if b > a:",
                "          win_data = reader.read_window(a, b)",
                "          cur = win_data['current_A']; vi = win_data['valid_I'] & np.isfinite(cur)",
                "          vals = cur[vi]",
                "          if vals.size > 0:",
                "            exact = vals.size <= 2000000",
                "            sample_vals = vals if exact else vals[::max(1, vals.size // 2000000)]",
                "            qs = np.percentile(sample_vals * 1000.0, [5, 25, 50, 75, 95, 99])",
                "            for k, qv in zip(('p5_ma', 'p25_ma', 'median_ma', 'p75_ma', 'p95_ma', 'p99_ma'), qs.tolist()):",
                "              res['current'][k] = round(qv, 4)",
                "            res['current']['percentiles_exact'] = exact",
                "      entry = {'index': idx, 'ok': True, **res}",
                "    except Exception as exc:",
                "      entry = {'index': idx, 'ok': False, 'start_ms': w.get('start_ms'), 'end_ms': w.get('end_ms'), 'error': str(exc)}",
                "    if w.get('label') is not None:",
                "      entry['label'] = str(w['label'])",
                "    items.append(entry)",
                "finally:",
                "  if reader is not None:",
                "    reader.close()",
                "print(json.dumps({'ok': all(i.get('ok') for i in items), 'session_dir': os.path.abspath(sdir), 'time_ref': req['time_ref'], 'count': len(items), 'windows': items}, ensure_ascii=False))",
            ]
        )
        req_payload = {
            "scripts_dir": str(cli_path.resolve().parent),
            "results_root": str(self.workdir / "Results"),
            "session": session,
            "time_ref": time_ref,
            "buckets": buckets,
            "channels": channels,
            "raw_samples": raw_samples,
            "max_raw": max_raw,
            "windows": windows,
        }
        proc = subprocess.run(
            [self.python_exe, "-c", helper_code],
            input=json.dumps(req_payload, ensure_ascii=False),
            cwd=str(self.workdir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
        )
        elapsed = round(time.monotonic() - t0, 4)
        if proc.returncode != 0:
            return {
                "ok": False,
                "execution_mode": "subprocess_batch",
                "elapsed_s": elapsed,
                "error": (proc.stderr or proc.stdout or f"Batch window subprocess failed (rc={proc.returncode})").strip(),
            }
        try:
            parsed = json.loads(proc.stdout.strip())
        except json.JSONDecodeError as exc:
            return {
                "ok": False,
                "execution_mode": "subprocess_batch",
                "elapsed_s": elapsed,
                "error": f"Failed to parse batch window JSON: {exc}",
            }
        parsed["execution_mode"] = "subprocess_batch"
        parsed["elapsed_s"] = elapsed
        return parsed


def _slice_one_window(
    runner: Any,
    reader: Any,
    sdir: str,
    *,
    idx: int,
    spec: dict[str, Any],
    default_time_ref: str,
    default_buckets: int,
    ch_list: list[int],
    default_raw: bool,
    default_max_raw: int,
) -> dict[str, Any]:
    """Slice a single window from an already-open `CaptureReader` with 100% `query_window` parity."""
    import numpy as np

    start_ms = float(spec["start_ms"])
    end_ms = float(spec["end_ms"])
    label = spec.get("label")
    if end_ms <= start_ms:
        out: dict[str, Any] = {
            "index": idx,
            "ok": False,
            "start_ms": start_ms,
            "end_ms": end_ms,
            "error": "end_ms must be > start_ms",
        }
        if label is not None:
            out["label"] = str(label)
        return out

    time_ref = str(spec.get("time_ref", default_time_ref))
    buckets = max(1, min(int(spec.get("buckets", default_buckets)), 500))
    raw_samples = bool(spec.get("raw_samples", default_raw))
    max_raw = int(spec.get("max_raw", default_max_raw))

    fs = float(reader.meta.get("sample_rate") or runner.codec.SAMPLE_RATE)
    vdd_mv = reader.meta.get("vdd_mv")
    vdd_v = float(vdd_mv) / 1000.0 if vdd_mv is not None else None
    a, b = runner._ms_to_bounds(reader, start_ms, end_ms, time_ref=time_ref)
    stats = reader.interval_stats(a, b)
    win = reader.read_window(a, b)
    cur = win["current_A"]
    vi = win["valid_I"] & np.isfinite(cur)
    vd = win["valid_D"]
    logic = win["logic_u8"]
    n = b - a

    prev_logic: int | None = None
    if a > reader._start:
        left = reader.read_window(a - 1, a)
        if left["logic_u8"].size:
            prev_logic = int(left["logic_u8"][0])

    edges: list[dict[str, Any]] = []
    for ch in ch_list:
        pb = None if prev_logic is None else (prev_logic >> ch) & 1
        idxs = runner.la.bit_edges(logic, ch, "either", prev_state=pb)
        for k in idxs.tolist()[:100]:
            edges.append(
                {
                    "sample_index": a + k,
                    "time_ms": round((a + k) / fs * 1000.0, 4),
                    "channel": f"D{ch}",
                    "edge": "rising" if ((int(logic[k]) >> ch) & 1) else "falling",
                    "current_ma": runner._round_opt(
                        float(cur[k]) * 1000.0 if vi[k] else None, 4
                    ),
                }
            )
    edges.sort(key=lambda r: (r["sample_index"], r["channel"]))

    # Compute window percentiles (p5/p25/median/p75/p95/p99) for accurate steady-state distribution analysis
    valid_vals = cur[vi]
    percentiles: dict[str, Any] = {
        "p5_ma": None,
        "p25_ma": None,
        "median_ma": None,
        "p75_ma": None,
        "p95_ma": None,
        "p99_ma": None,
        "percentiles_exact": True,
    }
    if valid_vals.size > 0:
        exact_limit = 2_000_000
        exact = int(valid_vals.size) <= exact_limit
        sample_vals = valid_vals if exact else valid_vals[:: max(1, int(valid_vals.size) // exact_limit)]
        qs = np.percentile(sample_vals * 1000.0, [5, 25, 50, 75, 95, 99])
        for key, qv in zip(("p5_ma", "p25_ma", "median_ma", "p75_ma", "p95_ma", "p99_ma"), qs.tolist()):
            percentiles[key] = round(qv, 4)
        percentiles["percentiles_exact"] = exact

    result: dict[str, Any] = {
        "index": idx,
        "ok": True,
        "session_dir": os.path.abspath(sdir),
        "time_ref": time_ref,
        "window": {
            "start_index": a,
            "end_index": b,
            "start_ms": round(a / fs * 1000.0, 4),
            "end_ms": round(b / fs * 1000.0, 4),
            "duration_ms": round(n / fs * 1000.0, 4),
            "sample_count": n,
        },
        "current": {
            "min_ma": runner._round_opt(stats["min"] * 1000.0 if stats["min"] is not None else None),
            "mean_ma": runner._round_opt(stats["avg"] * 1000.0 if stats["avg"] is not None else None),
            "max_ma": runner._round_opt(stats["max"] * 1000.0 if stats["max"] is not None else None),
            **percentiles,
            "charge_uc": runner._round_opt(stats["q_c"] * 1e6 if stats["q_c"] is not None else None),
            "energy_uj": runner._round_opt(
                stats["q_c"] * vdd_v * 1e6
                if (stats["q_c"] is not None and vdd_v is not None)
                else None
            ),
            "coverage_pct": round(stats["coverage"] * 100.0, 3),
        },
        "digital": runner._summarize_digital(cur, vi, logic, vd, ch_list, fs),
        "edges": edges[:100],
        "edges_truncated": len(edges) > 100,
        "profile": runner._build_profile(a, cur, vi, logic, vd, buckets, fs),
    }
    if label is not None:
        result["label"] = str(label)

    if n == 0 and reader.sample_count > 0:
        s_lo = round(reader._start / fs * 1000.0, 4)
        s_hi = round(reader._end / fs * 1000.0, 4)
        trig = reader.meta.get("trigger_index")
        trig_hint = f", trigger at {round(trig / fs * 1000.0, 4)} ms" if trig is not None else ""
        result["warning"] = (
            f"Requested window [{start_ms}, {end_ms}] ms ({time_ref}) is outside "
            f"session range [{s_lo}, {s_hi}] ms{trig_hint}; use --time-ref session/trigger "
            f"or absolute range [{s_lo}, {s_hi}]."
        )

    if raw_samples:
        step = max(1, -(-n // max(1, int(max_raw)))) if n > max_raw else 1
        raw_u32 = win["raw_u32"]
        ph = ((raw_u32 & 0x3FFF) == 0) & win["valid_I"]
        samples_out: list[dict[str, Any]] = []
        for k in range(0, n, step):
            lg = int(logic[k])
            if not win["valid_I"][k]:
                q = "invalid"
            elif ph[k]:
                q = "hold"
            else:
                q = "ok"
            samples_out.append(
                {
                    "idx": a + k,
                    "t_ms": round((a + k) / fs * 1000.0, 4),
                    "i_ma": runner._round_opt(float(cur[k]) * 1000.0 if vi[k] else None, 4),
                    "logic": f"0x{lg:02X}",
                    "bits": {f"D{c}": (lg >> c) & 1 for c in ch_list},
                    "q": q,
                }
            )
        result["raw_samples"] = samples_out
        result["raw_stride"] = step
    return result
