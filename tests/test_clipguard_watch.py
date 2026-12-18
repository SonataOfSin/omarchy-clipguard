import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WATCH_PATH = os.path.join(REPO_ROOT, "bin", "clipguard-watch")

_loader = importlib.machinery.SourceFileLoader("clipguard_watch", WATCH_PATH)
_spec = importlib.util.spec_from_loader("clipguard_watch", _loader)
assert _spec is not None
clipguard_watch = importlib.util.module_from_spec(_spec)
_loader.exec_module(clipguard_watch)


def make_jwt(header_obj: dict, payload_obj: dict, sig: str = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c") -> str:
    def b64u(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{b64u(header_obj)}.{b64u(payload_obj)}.{sig}"


class TestClipguardScanner(unittest.TestCase):
    def test_stage1_provider_prefixes_and_masking(self) -> None:
        jwt = make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1234567890"})
        cases = [
            ("aws_access_key", "AKIA" + "IOSFODNN7EXAMPLE", "AKIA\u2022\u2022\u2022\u2022MPLE"),
            ("aws_access_key", "ASIA" + "QNZG4EXAMPLE1234", "ASIA\u2022\u2022\u2022\u20221234"),
            ("github_token", "ghp_" + "1234567890abcdef9a2f", "ghp_\u2022\u2022\u2022\u20229a2f"),
            ("github_token", "gho_" + "abcdef1234567890xy12", "gho_\u2022\u2022\u2022\u2022xy12"),
            ("github_token", "github_pat_" + "11ABCDEFG_0123456789abcdef99zz", "github_pat_\u2022\u2022\u2022\u202299zz"),
            ("gitlab_pat", "glpat-" + "AbCdEfGhIjKlMnOpQrSt12", "glpat-\u2022\u2022\u2022\u2022St12"),
            ("openai_api_key", "sk-proj-" + "AbCdEf1234567890ZyXwVuTsRq99", "sk-proj-\u2022\u2022\u2022\u2022Rq99"),
            ("anthropic_api_key", "sk-ant-" + "api03-AbCdEf1234567890ZyXwVu77", "sk-ant-\u2022\u2022\u2022\u2022Vu77"),
            ("stripe_key", "sk_live_" + "51AbCdEfGhIjKlMnOpQrSt91", "sk_live_\u2022\u2022\u2022\u2022St91"),
            ("stripe_key", "rk_live_" + "51AbCdEfGhIjKlMnOpQrSt82", "rk_live_\u2022\u2022\u2022\u2022St82"),
            ("slack_token", "xoxb-" + "123456789012-123456789012-AbCdEfGhIj34", "xoxb-\u2022\u2022\u2022\u2022Ij34"),
            ("slack_token", "xoxp-" + "123456789012-123456789012-AbCdEfGhIj56", "xoxp-\u2022\u2022\u2022\u2022Ij56"),
        ]

        for expected_rule, secret, expected_mask in cases:
            with self.subTest(rule=expected_rule, secret=secret[:8]):
                match = clipguard_watch.scan_text(f"export TOKEN_VAL={secret}\n")
                self.assertIsNotNone(match)
                assert match is not None
                self.assertEqual(match["ruleId"], expected_rule)
                self.assertEqual(match["maskedPreview"], expected_mask)
                self.assertEqual(match["hash"], hashlib.sha256(secret.encode("utf-8")).hexdigest())
                self.assertNotIn(secret, json.dumps(match))

        # Private key block
        pem = (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAA\n"
            "M3VzZXJAbWFjaGluZQECAwQFBgc=\n"
            "-----END OPENSSH PRIVATE KEY-----"
        )
        pem_match = clipguard_watch.scan_text(pem)
        self.assertIsNotNone(pem_match)
        assert pem_match is not None
        self.assertEqual(pem_match["ruleId"], "private_key")
        self.assertEqual(pem_match["maskedPreview"], "PRIVKEY\u2022\u2022\u2022\u2022Bgc=")
        self.assertEqual(pem_match["hash"], hashlib.sha256(pem.encode("utf-8")).hexdigest())

        # Bearer JWT and bare JWT
        bearer_match = clipguard_watch.scan_text(f"Authorization: Bearer {jwt}")
        self.assertIsNotNone(bearer_match)
        assert bearer_match is not None
        self.assertEqual(bearer_match["ruleId"], "jwt_token")
        self.assertTrue(bearer_match["maskedPreview"].startswith("Bearer eyJ\u2022\u2022\u2022\u2022"))
        self.assertEqual(bearer_match["hash"], hashlib.sha256(jwt.encode("utf-8")).hexdigest())

        bare_jwt_match = clipguard_watch.scan_text(jwt)
        self.assertIsNotNone(bare_jwt_match)
        assert bare_jwt_match is not None
        self.assertEqual(bare_jwt_match["ruleId"], "jwt_token")
        self.assertTrue(bare_jwt_match["maskedPreview"].startswith("eyJ\u2022\u2022\u2022\u2022"))
        self.assertEqual(bare_jwt_match["hash"], hashlib.sha256(jwt.encode("utf-8")).hexdigest())

    def test_stage2_contextual_and_entropy_filtering(self) -> None:
        # High-entropy >= 16 chars should trigger
        triggered_samples = [
            "PASSWORD=rT9#kLm4$pQ7!vX2zN8",
            'API_KEY="z8Q!mN4@vK9#pL2$xR7wT"',
            "SECRET='aB3$cD5^eF7&gH9*jK1!mN'",
            "TOKEN=Xy9!Kp4@Lm7#Qr2$St8^Uv",
            "postgres://appuser:k9X!mQ7#vP2zR8$tW4nL@db.internal:5432/app",
        ]
        for sample in triggered_samples:
            with self.subTest(sample=sample[:24]):
                res = clipguard_watch.scan_text(sample)
                self.assertIsNotNone(res, f"Expected detection for {sample}")

        # Placeholders, low-entropy values, and short tokens (<16) should be ignored
        ignored_samples = [
            "API_KEY=your_api_key_here",
            "PASSWORD=your_password_here",
            "SECRET=aaaaaaaaaaaaaaaaaaaa",
            "TOKEN=changeme_changeme",
            "API_KEY=<insert_your_api_key_here>",
            "TOKEN=${MY_RUNTIME_SECRET_TOKEN}",
            "TOKEN=Ab3$xYz9!qW2",  # 12 chars (< 16)
            "postgres://user:your_password_here@localhost:5432/mydb",
        ]
        for sample in ignored_samples:
            with self.subTest(ignored=sample):
                res = clipguard_watch.scan_text(sample)
                self.assertIsNone(res, f"Unexpected detection for placeholder/short value: {sample}")

    def test_cli_scan_schema_and_256kib_cap(self) -> None:
        secret = "ghp_" + "1234567890abcdef9a2f"
        # Secret within first 256 KiB alongside >256 KiB trailing padding must be detected
        within_cap = (secret + "\n").encode("utf-8") + (b"B" * 300_000)
        proc1 = subprocess.run(
            [sys.executable, WATCH_PATH, "--scan"],
            input=within_cap,
            capture_output=True,
            timeout=5,
        )
        self.assertEqual(proc1.returncode, 0)
        event = json.loads(proc1.stdout.decode("utf-8").strip())
        self.assertEqual(event["event"], "secret_detected")
        self.assertEqual(event["ruleId"], "github_token")
        self.assertEqual(event["label"], "GitHub Token")
        self.assertEqual(event["maskedPreview"], "ghp_\u2022\u2022\u2022\u20229a2f")
        self.assertEqual(event["hash"], hashlib.sha256(secret.encode("utf-8")).hexdigest())
        self.assertIsInstance(event["detectedAt"], int)
        self.assertNotIn(secret, proc1.stdout.decode("utf-8"))

        # Secret placed strictly past 262144 bytes must NOT be scanned
        beyond_cap = (b"A" * 262_200) + f"\n{secret}\n".encode("utf-8")
        proc2 = subprocess.run(
            [sys.executable, WATCH_PATH, "--scan"],
            input=beyond_cap,
            capture_output=True,
            timeout=5,
        )
        self.assertEqual(proc2.returncode, 0)
        self.assertEqual(proc2.stdout.strip(), b"")

    def test_watch_hook_states(self) -> None:
        for state_val, expected_event in (
            ("clear", "clipboard_cleared"),
            ("nil", "clipboard_cleared"),
            ("sensitive", "clipboard_sensitive"),
        ):
            env = os.environ.copy()
            env["CLIPBOARD_STATE"] = state_val
            proc = subprocess.run(
                [sys.executable, WATCH_PATH, "--watch-hook"],
                input=b"",
                env=env,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(proc.returncode, 0)
            obj = json.loads(proc.stdout.decode("utf-8").strip())
            self.assertEqual(obj["event"], expected_event)

        env = os.environ.copy()
        env.pop("CLIPBOARD_STATE", None)
        proc_clean = subprocess.run(
            [sys.executable, WATCH_PATH, "--watch-hook"],
            input=b"just normal notes",
            env=env,
            capture_output=True,
            timeout=5,
        )
        self.assertEqual(proc_clean.returncode, 0)
        self.assertEqual(json.loads(proc_clean.stdout.decode("utf-8"))["event"], "clipboard_clean")


class TestClipguardDaemonIntegration(unittest.TestCase):
    def test_missing_wl_paste_graceful_status(self) -> None:
        env = os.environ.copy()
        env["PATH"] = "/nonexistent-clipguard-bin"
        env["WAYLAND_DISPLAY"] = "wayland-1"
        proc = subprocess.Popen(
            [sys.executable, WATCH_PATH, "--daemon"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            assert proc.stdout is not None and proc.stdin is not None
            line = proc.stdout.readline().strip()
            status_ev = json.loads(line)
            self.assertEqual(status_ev["event"], "status")
            self.assertEqual(status_ev["state"], "missing_wl_paste")
            self.assertFalse(status_ev["ok"])

            proc.stdin.write(json.dumps({"cmd": "quit"}) + "\n")
            proc.stdin.flush()
            proc.stdin.close()
            rc = proc.wait(timeout=5)
            self.assertEqual(rc, 0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass

    def test_ephemeral_vault_wipe_cliphist_and_hyprland_socket2(self) -> None:
        secret = "ghp_" + "99887766554433221100aabbccddeeff9a2f"
        secret_hash = hashlib.sha256(secret.encode("utf-8")).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = os.path.join(tmp, "bin")
            runtime_dir = os.path.join(tmp, "runtime")
            state_home = os.path.join(tmp, "state")
            log_file = os.path.join(tmp, "tool_calls.jsonl")
            clip_file = os.path.join(tmp, "active_clip.txt")
            hist_deleted = os.path.join(tmp, "cliphist_deleted.txt")
            sock_path = os.path.join(tmp, "socket2.sock")

            os.makedirs(fake_bin, mode=0o755)
            os.makedirs(runtime_dir, mode=0o700)
            os.makedirs(os.path.join(state_home, "omarchy"), mode=0o700)

            with open(clip_file, "w", encoding="utf-8") as fh:
                fh.write(secret)

            omarchy_hist_file = os.path.join(state_home, "omarchy", "clipboard-history.json")
            with open(omarchy_hist_file, "w", encoding="utf-8") as fh:
                json.dump(
                    [
                        {"type": "text", "text": "hello world"},
                        {"type": "text", "text": f"token={secret}"},
                    ],
                    fh,
                )

            def write_fake_tool(name: str, body: str) -> None:
                path = os.path.join(fake_bin, name)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(f"#!{sys.executable}\n" + body)
                os.chmod(path, 0o755)

            write_fake_tool(
                "wl-paste",
                f"""
import json, os, subprocess, sys, time
args = sys.argv[1:]
with open({log_file!r}, "a", encoding="utf-8") as log:
    log.write(json.dumps({{"tool": "wl-paste", "argv": args}}) + "\\n")
if "--watch" in args:
    idx = args.index("--watch")
    hook = args[idx + 1:]
    with open({clip_file!r}, "rb") as fh:
        payload = fh.read()
    subprocess.run(hook, input=payload, check=False)
    time.sleep(0.5)
    sys.exit(0)
with open({clip_file!r}, "rb") as fh:
    sys.stdout.buffer.write(fh.read())
""",
            )

            write_fake_tool(
                "wl-copy",
                f"""
import json, sys
args = sys.argv[1:]
if "--help" in args:
    print("Usage: wl-copy [--sensitive] [--paste-once] [--clear]")
    sys.exit(0)
stdin_data = "" if "--clear" in args else sys.stdin.read()
with open({log_file!r}, "a", encoding="utf-8") as log:
    log.write(json.dumps({{"tool": "wl-copy", "argv": args, "stdin": stdin_data}}) + "\\n")
if "--primary" not in args:
    with open({clip_file!r}, "w", encoding="utf-8") as fh:
        fh.write("" if "--clear" in args else stdin_data)
""",
            )

            write_fake_tool(
                "cliphist",
                f"""
import json, sys
args = sys.argv[1:]
stdin_data = sys.stdin.read()
with open({log_file!r}, "a", encoding="utf-8") as log:
    log.write(json.dumps({{"tool": "cliphist", "argv": args, "stdin": stdin_data}}) + "\\n")
sub = args[0] if args else ""
if sub == "list":
    sys.stdout.write("101\\tghp_...\\n102\\tnormal text\\n")
elif sub == "decode":
    if stdin_data.startswith("101"):
        sys.stdout.write({secret!r})
    else:
        sys.stdout.write("normal text")
elif sub == "delete":
    with open({hist_deleted!r}, "a", encoding="utf-8") as out:
        out.write(stdin_data)
""",
            )

            server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server_sock.bind(sock_path)
            server_sock.listen(1)

            def accept_and_send() -> None:
                conn, _ = server_sock.accept()
                with conn:
                    conn.sendall(b"activewindow>>firefox,Top Secret Bank Tab\n")
                    threading.Event().wait(0.8)

            sock_thread = threading.Thread(target=accept_and_send, daemon=True)
            sock_thread.start()

            env = os.environ.copy()
            env["PATH"] = fake_bin + os.pathsep + env.get("PATH", "")
            env["XDG_RUNTIME_DIR"] = runtime_dir
            env["XDG_STATE_HOME"] = state_home
            env["WAYLAND_DISPLAY"] = "wayland-1"
            env["CLIPGUARD_HYPR_SOCKET2"] = sock_path

            proc = subprocess.Popen(
                [sys.executable, WATCH_PATH, "--daemon"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            events: list[dict] = []
            try:
                assert proc.stdout is not None and proc.stdin is not None

                def read_until(predicate, timeout_sec: float = 4.0) -> dict:
                    for existing in events:
                        if predicate(existing):
                            return existing
                    import time as _t

                    end = _t.monotonic() + timeout_sec
                    while _t.monotonic() < end:
                        line = proc.stdout.readline()
                        if not line:
                            break
                        obj = json.loads(line)
                        events.append(obj)
                        if predicate(obj):
                            return obj
                    self.fail(f"Timed out waiting for event; received: {events}")

                read_until(lambda e: e.get("event") == "status" and e.get("state") == "watching")
                detected = read_until(lambda e: e.get("event") == "secret_detected")
                self.assertEqual(detected["hash"], secret_hash)
                read_until(lambda e: e.get("event") == "active_window")

                # Check active_window does not leak window title
                win_ev = [e for e in events if e.get("event") == "active_window"][0]
                self.assertEqual(win_ev["windowClass"], "firefox")
                self.assertNotIn("Top Secret Bank Tab", json.dumps(win_ev))

                # 1. Pin active secret to ephemeral vault
                proc.stdin.write(json.dumps({"cmd": "pin", "hash": secret_hash}) + "\n")
                proc.stdin.flush()
                pin_ev = read_until(lambda e: e.get("event") == "scratch_updated")
                self.assertEqual(len(pin_ev["slots"]), 1)
                self.assertEqual(pin_ev["slots"][0]["hash"], secret_hash)

                vault_dir = os.path.join(runtime_dir, "clipguard")
                self.assertEqual(stat.S_IMODE(os.stat(vault_dir).st_mode), 0o700)
                vault_files = os.listdir(vault_dir)
                self.assertEqual(len(vault_files), 1)
                slot_file = os.path.join(vault_dir, vault_files[0])
                self.assertEqual(stat.S_IMODE(os.stat(slot_file).st_mode), 0o600)
                with open(slot_file, "r", encoding="utf-8") as fh:
                    disk_blob = fh.read()
                self.assertNotIn(secret, disk_blob, "Raw secret must NEVER be stored unencrypted on disk")

                # 2. Copy pinned slot with wl-copy --sensitive
                proc.stdin.write(json.dumps({"cmd": "copy_slot", "hash": secret_hash}) + "\n")
                proc.stdin.flush()
                copy_ev = read_until(lambda e: e.get("event") == "slot_copied")
                self.assertTrue(copy_ev["pasteOnce"])

                # 3. Wipe active clipboard and purge history
                proc.stdin.write(
                    json.dumps(
                        {
                            "cmd": "wipe",
                            "hash": secret_hash,
                            "selections": ["clipboard"],
                            "purgeHistory": True,
                        }
                    )
                    + "\n"
                )
                proc.stdin.flush()
                wipe_ev = read_until(lambda e: e.get("event") == "wipe_result")
                self.assertTrue(wipe_ev["ok"])
                self.assertTrue(wipe_ev["allConfirmedClear"])
                self.assertEqual(wipe_ev["selections"]["clipboard"]["status"], "cleared")
                self.assertTrue(wipe_ev["selections"]["clipboard"]["confirmedClear"])
                self.assertNotIn("primary", wipe_ev["selections"])
                self.assertGreaterEqual(wipe_ev["history"]["totalRemoved"], 2)

                # Verify omarchy clipboard-history.json purged the secret entry
                with open(omarchy_hist_file, "r", encoding="utf-8") as fh:
                    remaining_hist = json.load(fh)
                self.assertEqual(len(remaining_hist), 1)
                self.assertEqual(remaining_hist[0]["text"], "hello world")

                # Verify cliphist deleted line 101 only
                with open(hist_deleted, "r", encoding="utf-8") as fh:
                    self.assertEqual(fh.read().strip(), "101\tghp_...")

                # Verify zero secrets leaked in CLI argv across all tool invocations
                with open(log_file, "r", encoding="utf-8") as fh:
                    calls = [json.loads(line) for line in fh if line.strip()]
                for call in calls:
                    for arg in call["argv"]:
                        self.assertNotIn(secret, arg, f"Secret leaked in argv of {call['tool']}")
                copy_calls = [c for c in calls if c["tool"] == "wl-copy" and "--sensitive" in c["argv"]]
                self.assertEqual(len(copy_calls), 1)
                self.assertEqual(copy_calls[0]["stdin"], secret)
                clear_calls = [c for c in calls if c["tool"] == "wl-copy" and "--clear" in c["argv"]]
                self.assertEqual(len(clear_calls), 1)
                self.assertNotIn("--primary", clear_calls[0]["argv"])

                # 4. Quit cleans up vault files
                proc.stdin.write(json.dumps({"cmd": "quit"}) + "\n")
                proc.stdin.flush()
                proc.stdin.close()
                self.assertEqual(proc.wait(timeout=5), 0)
                self.assertEqual(os.listdir(vault_dir), [])
            finally:
                server_sock.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass

    def test_ephemeral_vault_max_3_slots_eviction(self) -> None:
        with tempfile.TemporaryDirectory() as runtime_dir:
            vault = clipguard_watch.EphemeralVault(runtime_dir=runtime_dir, max_slots=3)
            for idx in range(4):
                secret = f"ghp_secretvalue00000000000{idx}"
                meta = {
                    "ruleId": "github_token",
                    "label": "GitHub Token",
                    "maskedPreview": f"ghp_\u2022\u2022\u2022\u2022000{idx}",
                    "hash": clipguard_watch.sha256_hex(secret),
                }
                slots = vault.pin(meta, secret)

            self.assertEqual(len(slots), 3)
            slot0_hash = clipguard_watch.sha256_hex("ghp_secretvalue000000000000")
            slot3_hash = clipguard_watch.sha256_hex("ghp_secretvalue000000000003")
            self.assertIsNone(vault.get_secret_bytes(slot0_hash))
            self.assertEqual(vault.get_secret_bytes(slot3_hash), b"ghp_secretvalue000000000003")
            self.assertEqual(len(os.listdir(os.path.join(runtime_dir, "clipguard"))), 3)
            vault.clear()
            self.assertEqual(os.listdir(os.path.join(runtime_dir, "clipguard")), [])

    def test_wipe_reports_failure_when_helpers_missing_or_exit_nonzero(self) -> None:
        secret = "ghp_" + "11223344556677889900aabbccddeeff1234"
        secret_hash = clipguard_watch.sha256_hex(secret)

        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = os.path.join(tmp, "bin")
            state_home = os.path.join(tmp, "state")
            clip_file = os.path.join(tmp, "clip.txt")
            os.makedirs(fake_bin, mode=0o755)
            os.makedirs(os.path.join(state_home, "omarchy"), mode=0o700)

            with open(clip_file, "w", encoding="utf-8") as fh:
                fh.write(secret)

            hist_path = os.path.join(state_home, "omarchy", "clipboard-history.json")
            with open(hist_path, "w", encoding="utf-8") as fh:
                json.dump([{"type": "text", "text": secret}], fh)

            def put_tool(name: str, code: str) -> str:
                p = os.path.join(fake_bin, name)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(f"#!{sys.executable}\n" + code)
                os.chmod(p, 0o755)
                return p

            old_path = os.environ.get("PATH", "")
            old_state = os.environ.get("XDG_STATE_HOME")
            try:
                os.environ["PATH"] = fake_bin
                os.environ["XDG_STATE_HOME"] = state_home

                daemon = clipguard_watch.ClipGuardDaemon()
                emitted: list[dict] = []
                daemon.emit = lambda payload: emitted.append(payload)  # type: ignore[assignment]

                # Case 1: wl-paste itself is missing
                daemon.handle_wipe(secret_hash, ["clipboard"], purge_history=False)
                ev_no_paste = emitted.pop()
                self.assertFalse(ev_no_paste["ok"])
                self.assertFalse(ev_no_paste["allConfirmedClear"])
                self.assertEqual(ev_no_paste["selections"]["clipboard"]["error"], "wl-paste not found")
                self.assertFalse(ev_no_paste["selections"]["clipboard"]["confirmedClear"])

                # Install fake wl-paste reading clip_file, but leave wl-copy missing
                put_tool(
                    "wl-paste",
                    f"""
import sys
with open({clip_file!r}, "rb") as fh:
    data = fh.read()
if not data:
    sys.stderr.write("Nothing is copied\\n")
    sys.exit(1)
sys.stdout.buffer.write(data)
""",
                )

                # Case 2: wl-copy missing while history removal succeeds -> must STILL fail selection scrub
                daemon.handle_wipe(secret_hash, ["clipboard"], purge_history=True)
                ev_no_copy = emitted.pop()
                self.assertFalse(ev_no_copy["ok"])
                self.assertFalse(ev_no_copy["allConfirmedClear"])
                self.assertEqual(ev_no_copy["selections"]["clipboard"]["error"], "wl-copy not found")
                self.assertFalse(ev_no_copy["selections"]["clipboard"]["confirmedClear"])
                self.assertEqual(ev_no_copy["history"]["omarchyRemoved"], 1)
                self.assertEqual(ev_no_copy["history"]["totalRemoved"], 1)

                # Case 3: wl-copy present but exits nonzero (exit 2)
                put_tool(
                    "wl-copy",
                    """
import sys
sys.stderr.write("compositor refused clear\\n")
sys.exit(2)
""",
                )
                daemon.handle_wipe(secret_hash, ["clipboard"], purge_history=False)
                ev_nonzero_copy = emitted.pop()
                self.assertFalse(ev_nonzero_copy["ok"])
                self.assertFalse(ev_nonzero_copy["allConfirmedClear"])
                self.assertIn("wl-copy exited 2", ev_nonzero_copy["selections"]["clipboard"]["error"])

                # Case 4: wl-copy exits 0 silently without actually clearing the selection
                put_tool("wl-copy", "import sys\nsys.exit(0)\n")
                daemon.handle_wipe(secret_hash, ["clipboard"], purge_history=False)
                ev_silent_fail = emitted.pop()
                self.assertFalse(ev_silent_fail["ok"])
                self.assertFalse(ev_silent_fail["allConfirmedClear"])
                self.assertEqual(
                    ev_silent_fail["selections"]["clipboard"]["error"],
                    "Selection still contains secret after clear",
                )

                # Case 5: wl-copy times out (TimeoutExpired)
                put_tool(
                    "wl-paste",
                    f"""
import sys
with open({clip_file!r}, "rb") as fh:
    sys.stdout.buffer.write(fh.read())
""",
                )
                with mock.patch.object(
                    clipguard_watch.subprocess,
                    "run",
                    side_effect=subprocess.TimeoutExpired(cmd=["wl-copy", "--clear"], timeout=2.0),
                ):
                    daemon.handle_wipe(secret_hash, ["clipboard"], purge_history=False)
                ev_timeout = emitted.pop()
                self.assertFalse(ev_timeout["ok"])
                self.assertFalse(ev_timeout["allConfirmedClear"])
                self.assertEqual(ev_timeout["selections"]["clipboard"]["error"], "wl-copy timed out")

                # Case 6: wl-paste exits nonzero with compositor failure
                put_tool(
                    "wl-paste",
                    """
import sys
sys.stderr.write("Failed to connect to a Wayland server\\n")
sys.exit(1)
""",
                )
                daemon.handle_wipe(secret_hash, ["clipboard"], purge_history=False)
                ev_paste_err = emitted.pop()
                self.assertFalse(ev_paste_err["ok"])
                self.assertIn("wl-paste exited 1", ev_paste_err["selections"]["clipboard"]["error"])

                # Case 7: Stalled selection owner holds stdout pipe open without EOF -> must time out promptly
                put_tool(
                    "wl-paste",
                    """
import sys, time
sys.stdout.buffer.write(b"partial-stalled-bytes")
sys.stdout.buffer.flush()
time.sleep(30)
""",
                )
                fast_daemon = clipguard_watch.ClipGuardDaemon(io_timeout_sec=0.25)
                fast_emitted: list[dict] = []
                fast_daemon.emit = lambda payload: fast_emitted.append(payload)  # type: ignore[assignment]

                import time as _time

                t0 = _time.monotonic()
                fast_daemon.handle_wipe(secret_hash, ["clipboard"], purge_history=False)
                elapsed_wipe = _time.monotonic() - t0
                ev_stalled_wipe = fast_emitted.pop()
                self.assertLess(elapsed_wipe, 1.5, "Stalled selection pipe read must not block past timeout")
                self.assertFalse(ev_stalled_wipe["ok"])
                self.assertFalse(ev_stalled_wipe["allConfirmedClear"])
                self.assertEqual(ev_stalled_wipe["selections"]["clipboard"]["error"], "wl-paste timed out")

                t1 = _time.monotonic()
                fast_daemon.handle_pin(secret_hash)
                elapsed_pin = _time.monotonic() - t1
                ev_stalled_pin = fast_emitted.pop()
                self.assertLess(elapsed_pin, 1.5, "Stalled selection pipe read in handle_pin must time out")
                self.assertEqual(ev_stalled_pin["event"], "pin_failed")
                self.assertEqual(ev_stalled_pin["reason"], "Timed out reading clipboard")
            finally:
                os.environ["PATH"] = old_path
                if old_state is None:
                    os.environ.pop("XDG_STATE_HOME", None)
                else:
                    os.environ["XDG_STATE_HOME"] = old_state

    def test_delayed_wipe_preserves_replacement_and_binds_backstop_copy(self) -> None:
        secret = "ghp_" + "abcdef0123456789abcdef0123456789abcd"
        secret_hash = clipguard_watch.sha256_hex(secret)

        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = os.path.join(tmp, "bin")
            runtime_dir = os.path.join(tmp, "runtime")
            clip_file = os.path.join(tmp, "clip.txt")
            primary_file = os.path.join(tmp, "primary.txt")
            clear_log = os.path.join(tmp, "clears.jsonl")
            os.makedirs(fake_bin, mode=0o755)
            os.makedirs(runtime_dir, mode=0o700)

            with open(clip_file, "w", encoding="utf-8") as fh:
                fh.write("replacement user note")
            with open(primary_file, "w", encoding="utf-8") as fh:
                fh.write("unrelated primary highlight")

            def put_tool(name: str, code: str) -> None:
                p = os.path.join(fake_bin, name)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(f"#!{sys.executable}\n" + code)
                os.chmod(p, 0o755)

            put_tool(
                "wl-paste",
                f"""
import sys
args = sys.argv[1:]
target = {primary_file!r} if "--primary" in args else {clip_file!r}
with open(target, "rb") as fh:
    data = fh.read()
if not data:
    sys.stderr.write("Nothing is copied\\n")
    sys.exit(1)
sys.stdout.buffer.write(data)
""",
            )
            # Notice fake wl-copy omits --paste-once in --help so handle_copy_slot uses backstop mode
            put_tool(
                "wl-copy",
                f"""
import json, sys
args = sys.argv[1:]
if "--help" in args:
    print("Usage: wl-copy [--sensitive] [--clear]")
    sys.exit(0)
target = {primary_file!r} if "--primary" in args else {clip_file!r}
if "--clear" in args:
    with open({clear_log!r}, "a", encoding="utf-8") as log:
        log.write(json.dumps(args) + "\\n")
    with open(target, "w", encoding="utf-8") as fh:
        fh.write("")
else:
    data = sys.stdin.read()
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(data)
""",
            )

            old_path = os.environ.get("PATH", "")
            try:
                os.environ["PATH"] = fake_bin
                daemon = clipguard_watch.ClipGuardDaemon()
                daemon._vault = clipguard_watch.EphemeralVault(runtime_dir=runtime_dir)
                emitted: list[dict] = []
                daemon.emit = lambda payload: emitted.append(payload)  # type: ignore[assignment]

                # 1. Delayed scrub for secret_hash when clipboard & primary hold unrelated text
                daemon.handle_wipe(secret_hash, ["clipboard", "primary"], purge_history=False)
                ev_replaced = emitted.pop()
                self.assertTrue(ev_replaced["ok"])
                self.assertTrue(ev_replaced["allConfirmedClear"])
                self.assertFalse(ev_replaced["anyCleared"])
                self.assertEqual(ev_replaced["selections"]["clipboard"]["status"], "preserved")
                self.assertTrue(ev_replaced["selections"]["clipboard"]["preserved"])
                self.assertEqual(ev_replaced["selections"]["primary"]["status"], "preserved")
                self.assertFalse(os.path.exists(clear_log))

                # 2. Empty-hash wipe request must be refused without touching either selection
                daemon.handle_wipe("", ["clipboard", "primary"], purge_history=False)
                ev_empty_hash = emitted.pop()
                self.assertFalse(ev_empty_hash["ok"])
                self.assertFalse(ev_empty_hash["allConfirmedClear"])
                self.assertFalse(os.path.exists(clear_log))
                with open(clip_file, "r", encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), "replacement user note")
                with open(primary_file, "r", encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), "unrelated primary highlight")

                # 3. Pin secret and copy slot twice -> first copy's stale backstop must NOT erase second copy
                daemon._vault.pin(
                    {
                        "hash": secret_hash,
                        "ruleId": "github_token",
                        "label": "GitHub Token",
                        "maskedPreview": "ghp_\u2022\u2022\u2022\u2022abcd",
                    },
                    secret,
                )
                daemon.handle_copy_slot(secret_hash)
                copy1_ev = emitted.pop()
                self.assertEqual(copy1_ev["event"], "slot_copied")
                self.assertFalse(copy1_ev["pasteOnce"])
                copy1_id = copy1_ev["copyId"]
                self.assertTrue(bool(copy1_id))

                daemon.handle_copy_slot(secret_hash)
                copy2_ev = emitted.pop()
                copy2_id = copy2_ev["copyId"]
                self.assertNotEqual(copy1_id, copy2_id)

                # Stale backstop from copy1 arrives -> must preserve copy2's selection
                daemon.handle_wipe(
                    secret_hash,
                    ["clipboard"],
                    purge_history=False,
                    copy_id=copy1_id,
                    reason="backstop",
                )
                ev_stale_bs = emitted.pop()
                self.assertTrue(ev_stale_bs["allConfirmedClear"])
                self.assertEqual(ev_stale_bs["selections"]["clipboard"]["status"], "preserved")
                with open(clip_file, "r", encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), secret)

                # Active backstop from copy2 arrives while clipboard still holds copy2 -> clears clipboard ONLY
                daemon.handle_wipe(
                    secret_hash,
                    ["clipboard"],
                    purge_history=False,
                    copy_id=copy2_id,
                    reason="backstop",
                )
                ev_valid_bs = emitted.pop()
                self.assertTrue(ev_valid_bs["ok"])
                self.assertEqual(ev_valid_bs["selections"]["clipboard"]["status"], "cleared")
                with open(clip_file, "r", encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), "")
                # Primary selection remained untouched throughout
                with open(primary_file, "r", encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), "unrelated primary highlight")
            finally:
                os.environ["PATH"] = old_path


if __name__ == "__main__":
    unittest.main()
