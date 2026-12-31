#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Automated tests for One-Click Windows Lab Bridge Deployer (`win_bridge_deploy.py`).

Uses isolated temp directories, mock SSH subprocesses, and an ephemeral loopback
port for real detached `win_lab_bridge.py` lifecycle verification — zero real
hardware touched.
"""

from __future__ import annotations

import io
import json
import socket
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

SKILL_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

import win_bridge_deploy as wbd
from hil_core.hardware_runtime import SKILL_CLI_MAP


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestSSHConfigAndSync(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_parse_and_idempotent_patch_existing_host(self) -> None:
        cfg = self.root / "ssh_config"
        cfg.write_text(
            "Host *\n"
            "    AddKeysToAgent yes\n\n"
            "Host bsp01 bsp01-starlit\n"
            "    HostName 10.0.0.10\n"
            "    User engineer\n\n"
            "Host other\n"
            "    HostName 10.0.0.20\n",
            encoding="utf-8",
        )

        hosts = wbd.parse_ssh_config_hosts(cfg)
        self.assertEqual([h["alias"] for h in hosts], ["bsp01", "other"])
        self.assertEqual(hosts[0]["hostname"], "10.0.0.10")
        self.assertEqual(hosts[0]["user"], "engineer")

        # First patch adds RemoteForward + ServerAlive directives with backup
        res1 = wbd.patch_ssh_config(cfg, "bsp01", 18766)
        self.assertTrue(res1["ok"])
        self.assertTrue(res1["changed"])
        self.assertEqual(res1["action"], "updated")
        self.assertTrue(Path(res1["backup"]).is_file())

        text1 = cfg.read_text(encoding="utf-8")
        self.assertIn("    RemoteForward 127.0.0.1:18766 127.0.0.1:18766", text1)
        self.assertIn("    ServerAliveInterval 30", text1)
        self.assertIn("    ServerAliveCountMax 3", text1)
        # Ensure NO inline `#` comments on OpenSSH directive lines
        for line in text1.splitlines():
            if line.strip().lower().startswith("remoteforward"):
                self.assertNotIn("#", line)

        # Second patch with same port is completely idempotent
        res2 = wbd.patch_ssh_config(cfg, "bsp01", 18766)
        self.assertTrue(res2["ok"])
        self.assertFalse(res2["changed"])
        self.assertEqual(res2["action"], "unchanged")

        # Third patch with new port updates RemoteForward in-place without duplication
        res3 = wbd.patch_ssh_config(cfg, "bsp01", 18777, previous_port=18766)
        self.assertTrue(res3["ok"])
        self.assertTrue(res3["changed"])
        text3 = cfg.read_text(encoding="utf-8")
        self.assertIn("RemoteForward 127.0.0.1:18777 127.0.0.1:18777", text3)
        self.assertNotIn("18766", text3)
        self.assertEqual(text3.count("RemoteForward"), 1)
        self.assertIn("Host other", text3)

        # Parsed host now reflects new RemoteForward port
        hosts_after = wbd.parse_ssh_config_hosts(cfg)
        self.assertEqual(hosts_after[0]["remote_forward_port"], 18777)

    def test_patch_appends_new_user_at_host_block(self) -> None:
        cfg = self.root / "new_ssh_config"
        res = wbd.patch_ssh_config(cfg, "alice@buildbox.internal", 18788)
        self.assertTrue(res["ok"])
        self.assertTrue(res["changed"])
        self.assertEqual(res["action"], "added_host")
        text = cfg.read_text(encoding="utf-8")
        self.assertIn("Host buildbox.internal", text)
        self.assertIn("HostName buildbox.internal", text)
        self.assertIn("User alice", text)
        self.assertIn("RemoteForward 127.0.0.1:18788 127.0.0.1:18788", text)

    def test_token_and_port_samba_sync(self) -> None:
        local_tok = self.root / "local.token"
        local_port = self.root / "local.port"
        samba = self.root / "samba_home"
        samba.mkdir()

        t1 = wbd.resolve_or_create_token(cli_token=None, token_file=local_tok, samba_root=samba)
        self.assertEqual(t1["source"], "generated")
        self.assertTrue(t1["samba_synced"])
        self.assertEqual(local_tok.read_text(encoding="utf-8").strip(), t1["token"])
        self.assertEqual((samba / ".bes_hil_bridge.token").read_text(encoding="utf-8").strip(), t1["token"])

        # Re-running against fresh local token file picks up existing Samba token
        local_tok2 = self.root / "local2.token"
        t2 = wbd.resolve_or_create_token(cli_token=None, token_file=local_tok2, samba_root=samba)
        self.assertEqual(t2["source"], "samba_existing")
        self.assertEqual(t2["token"], t1["token"])

        p1 = wbd.sync_port_files(18766, local_port, samba_root=samba)
        self.assertTrue(p1["samba_synced"])
        self.assertEqual(local_port.read_text(encoding="utf-8").strip(), "18766")
        self.assertEqual((samba / ".bes_hil_bridge.port").read_text(encoding="utf-8").strip(), "18766")

    def test_sync_to_remote_linux_passes_secret_only_on_stdin(self) -> None:
        secret = "super_secret_token_xyz123"
        fake_proc = mock.MagicMock(
            returncode=0,
            stdout="SYNC_OK=1\nLINUX_SKILL=/home/dev/.agents/skills/bes-hil-loop\nSSHD_FWD=AllowTcpForwarding no\n",
            stderr="",
        )
        with mock.patch("shutil.which", return_value="/usr/bin/ssh"), mock.patch("subprocess.run", return_value=fake_proc) as m_run:
            res = wbd.sync_to_remote_linux("bsp01", token=secret, port=18766)

        self.assertTrue(res["ok"])
        self.assertEqual(res["linux_skill"], "/home/dev/.agents/skills/bes-hil-loop")
        self.assertTrue(res["sshd_forwarding_blocked"])

        called_cmd = m_run.call_args[0][0]
        called_input = m_run.call_args[1]["input"]
        # Secret MUST NOT appear in argv (process list safe!)
        self.assertNotIn(secret, " ".join(called_cmd))
        self.assertEqual(called_input, f"{secret}\n18766\n")

    def test_tunnel_supervisor_reconnects_and_reports_port_conflict_hint(self) -> None:
        paths = wbd._paths_for(self.root)
        calls = {"n": 0}

        class _FakeProc:
            def __init__(self, idx: int) -> None:
                self.pid = 40000 + idx
                self._idx = idx
                self._polled = 0
                self.returncode = 255
                msg = (
                    "Warning: remote port forwarding failed for listen port 18766\n"
                    if idx == 1
                    else "Connection reset by peer\n"
                )
                self.stderr = io.StringIO(msg)

            def poll(self) -> int | None:
                self._polled += 1
                return None if self._polled == 1 else self.returncode

            def terminate(self) -> None:
                pass

            def wait(self, timeout: float | None = None) -> int:
                return self.returncode

        def _fake_popen(*_a, **_kw):
            calls["n"] += 1
            return _FakeProc(calls["n"])

        with mock.patch("shutil.which", return_value="/usr/bin/ssh"), mock.patch("subprocess.Popen", side_effect=_fake_popen):
            rc = wbd.run_tunnel_supervisor(
                "bsp01",
                18766,
                paths,
                max_restarts=1,
                initial_backoff_s=0.05,
                max_backoff_s=0.1,
                healthy_hold_s=5.0,
            )

        self.assertEqual(rc, 0)
        self.assertEqual(calls["n"], 2)
        tstate = json.loads(paths["tunnel_state"].read_text(encoding="utf-8"))
        self.assertEqual(tstate["reconnect_count"], 1)
        self.assertEqual(tstate["state"], "stopped")
        log_txt = paths["tunnel_log"].read_text(encoding="utf-8")
        self.assertIn("remote port 18766 may already be forwarded", log_txt)
        self.assertIn("Reconnecting in", log_txt)

    def test_tunnel_supervisor_avoids_duplicate_r_when_ssh_config_already_forwards_port(self) -> None:
        paths = wbd._paths_for(self.root)
        paths["ssh_config"].parent.mkdir(parents=True, exist_ok=True)
        paths["ssh_config"].write_text(
            "Host bsp01\n    RemoteForward 127.0.0.1:18766 127.0.0.1:18766\n",
            encoding="utf-8",
        )
        captured_cmds: list[list[str]] = []

        class _DoneProc:
            pid = 41234
            returncode = 0
            stderr = io.StringIO("")

            def poll(self) -> int:
                return 0

        def _fake_popen(cmd, *_a, **_kw):
            captured_cmds.append(list(cmd))
            return _DoneProc()

        with mock.patch("shutil.which", return_value="/usr/bin/ssh"), mock.patch("subprocess.Popen", side_effect=_fake_popen):
            rc = wbd.run_tunnel_supervisor("bsp01", 18766, paths, max_restarts=0, initial_backoff_s=0.05)

        self.assertEqual(rc, 0)
        self.assertEqual(len(captured_cmds), 1)
        self.assertNotIn("-R", captured_cmds[0])
        self.assertIn("bsp01", captured_cmds[0])


class TestBridgeDeployLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state_dir = self.root / "home"
        self.state_dir.mkdir()
        self.skills_dir = self.root / "skills"
        for rel in SKILL_CLI_MAP.values():
            p = self.skills_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("# stub\n", encoding="utf-8")
        self.port = _pick_free_port()

    def tearDown(self) -> None:
        paths = wbd._paths_for(self.state_dir)
        wbd.stop_bridge_and_tunnel(paths, target_port=self.port)
        self.tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, dict]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = wbd.main(argv)
        raw = buf.getvalue().strip()
        return rc, json.loads(raw)

    def test_deploy_status_restart_logs_stop_end_to_end(self) -> None:
        common = [
            "--state-dir",
            str(self.state_dir),
            "--skills-dir",
            str(self.skills_dir),
            "--no-ssh",
            "--no-install-deps",
            "--no-warmup",
            "--no-board-profile",
            "--yes",
            "--json",
        ]

        # 1. One-click deploy (also verifies flags-before-subcommand shortcut!)
        rc, dep = self._run_cli(["--port", str(self.port), *common])
        self.assertEqual(rc, 0, f"deploy failed: {dep}")
        self.assertTrue(dep["ok"])
        self.assertEqual(dep["port"], self.port)
        self.assertTrue(dep["health"]["ok"])
        pid1 = dep["pid"]
        self.assertIsInstance(pid1, int)

        # Raw Bearer token must NEVER leak to stdout JSON, config, or state
        token_val = (self.state_dir / ".bes_hil_bridge.token").read_text(encoding="utf-8").strip()
        self.assertTrue(len(token_val) >= 16)
        self.assertNotIn(token_val, json.dumps(dep))
        self.assertNotIn(token_val, (self.state_dir / ".bes_hil_bridge.config.json").read_text(encoding="utf-8"))
        self.assertNotIn(token_val, (self.state_dir / ".bes_hil_bridge.state.json").read_text(encoding="utf-8"))

        # 2. Live status
        rc_s, st = self._run_cli(["status", "--state-dir", str(self.state_dir), "--json"])
        self.assertEqual(rc_s, 0)
        self.assertTrue(st["running"])
        self.assertEqual(st["pid"], pid1)
        self.assertTrue(st["pid_alive"])

        # 3. Clean restart reuses saved config without passing --port
        rc_r, rep = self._run_cli(["restart", *common])
        self.assertEqual(rc_r, 0, f"restart failed: {rep}")
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["port"], self.port)
        self.assertNotEqual(rep["pid"], pid1)

        # 4. Logs available
        rc_l, logs = self._run_cli(["logs", "--state-dir", str(self.state_dir), "--json"])
        self.assertEqual(rc_l, 0)
        self.assertTrue(logs["ok"])
        self.assertGreater(len(logs["lines"]), 0)

        # 5. Stop terminates bridge cleanly
        rc_stop, stopped = self._run_cli(["stop", "--state-dir", str(self.state_dir), "--json"])
        self.assertEqual(rc_stop, 0)
        self.assertTrue(stopped["ok"])

        rc_s2, st2 = self._run_cli(["status", "--state-dir", str(self.state_dir), "--json"])
        self.assertNotEqual(rc_s2, 0)
        self.assertFalse(st2["running"])


if __name__ == "__main__":
    unittest.main()
