#!/usr/bin/env python3
"""Debian GNU/Linux 3.1 (index tty1) local console."""

from __future__ import annotations

import base64
import getpass
import hashlib
import hmac
import json
import posixpath
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _setup_utf8() -> None:
    for stream in (sys.stdout, sys.stderr, sys.stdin):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _unlock_idx1_blob(blob: bytes, passphrase: str) -> dict[str, str] | None:
    if len(blob) < 4 + 16 + 16 + 32 or blob[:4] != b"IDX1":
        return None
    salt = blob[4:20]
    nonce = blob[20:36]
    ciphertext = blob[36:-32]
    mac_given = blob[-32:]
    dk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 200_000, dklen=64)
    enc_key, mac_key = dk[:32], dk[32:]
    expected_mac = hmac.new(mac_key, blob[:-32], hashlib.sha256).digest()
    if not hmac.compare_digest(mac_given, expected_mac):
        return None
    stream = bytearray()
    counter = 0
    while len(stream) < len(ciphertext):
        stream.extend(hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream[: len(ciphertext)]))
    return json.loads(plaintext.decode("utf-8"))


def _unlock_vault(passphrase: str) -> dict[str, str] | None:
    vault_path = BASE_DIR / "root.vault"
    if vault_path.is_file():
        res = _unlock_idx1_blob(vault_path.read_bytes(), passphrase)
        if res is not None:
            return res
    decoy_path = BASE_DIR / ".cache.vault"
    if decoy_path.is_file():
        res = _unlock_idx1_blob(decoy_path.read_bytes(), passphrase)
        if res is not None:
            return res
    return None


class VirtualNode:
    def __init__(
        self,
        kind: str,
        mode: str,
        owner: str,
        hidden: bool = False,
        root_only: bool = False,
        content_fn=None,
        children: dict[str, "VirtualNode"] | None = None,
    ) -> None:
        self.kind = kind
        self.mode = mode
        self.owner = owner
        self.hidden = hidden
        self.root_only = root_only
        self.content_fn = content_fn
        self.children = children or {}


def _read_repo_lines(rel_path: str) -> list[str]:
    target = BASE_DIR / rel_path
    if not target.is_file():
        return []
    return target.read_text(encoding="utf-8", errors="replace").splitlines()


def _build_fs(unlocked_root: dict[str, str] | None) -> VirtualNode:
    root_children: dict[str, VirtualNode] = {}
    if unlocked_root:
        for fname, text in unlocked_root.items():
            root_children[fname] = VirtualNode(
                kind="file",
                mode="-rw-------",
                owner="root",
                hidden=fname.startswith("."),
                root_only=True,
                content_fn=(lambda t=text: t.splitlines()),
            )

    return VirtualNode(
        kind="dir",
        mode="drwxr-xr-x",
        owner="root",
        children={
            "etc": VirtualNode(
                kind="dir",
                mode="drwxr-xr-x",
                owner="root",
                children={
                    "hostname": VirtualNode(
                        kind="file",
                        mode="-rw-r--r--",
                        owner="root",
                        content_fn=lambda: _read_repo_lines("etc/hostname"),
                    ),
                    "motd": VirtualNode(
                        kind="file",
                        mode="-rw-r--r--",
                        owner="root",
                        content_fn=lambda: _read_repo_lines("etc/motd"),
                    ),
                    "boot.png": VirtualNode(
                        kind="file",
                        mode="-rw-r--r--",
                        owner="root",
                        content_fn=lambda: ["[binary PNG image: inspect etc/boot.png]"],
                    ),
                    "cipher.tbl": VirtualNode(
                        kind="file",
                        mode="-rw-r--r--",
                        owner="root",
                        content_fn=lambda: _read_repo_lines("etc/cipher.tbl"),
                    ),
                },
            ),
            "home": VirtualNode(
                kind="dir",
                mode="drwxr-xr-x",
                owner="root",
                children={
                    "guest": VirtualNode(
                        kind="dir",
                        mode="drwxr-xr-x",
                        owner="guest",
                        children={
                            "08.rsa": VirtualNode(
                                kind="file",
                                mode="-rw-r--r--",
                                owner="root",
                                content_fn=lambda: _read_repo_lines("08.rsa"),
                            ),
                        },
                    )
                },
            ),
            "root": VirtualNode(
                kind="dir",
                mode="drwx------",
                owner="root",
                root_only=True,
                children=root_children,
            ),
            "var": VirtualNode(
                kind="dir",
                mode="drwxr-xr-x",
                owner="root",
                children={
                    "log": VirtualNode(
                        kind="dir",
                        mode="drwxr-xr-x",
                        owner="root",
                        children={
                            "index.log": VirtualNode(
                                kind="file",
                                mode="-rw-r--r--",
                                owner="root",
                                content_fn=lambda: _read_repo_lines("var/log/index.log"),
                            ),
                            "dump.idx": VirtualNode(
                                kind="file",
                                mode="-rw-r--r--",
                                owner="root",
                                content_fn=lambda: _read_repo_lines("var/log/dump.idx"),
                            ),
                            "tty.wav": VirtualNode(
                                kind="file",
                                mode="-rw-r--r--",
                                owner="root",
                                content_fn=lambda: ["[binary WAV audio: inspect var/log/tty.wav]"],
                            ),
                        },
                    ),
                    "spool": VirtualNode(
                        kind="dir",
                        mode="drwxr-xr-x",
                        owner="root",
                        children={
                            "rec0.wav": VirtualNode(
                                kind="file",
                                mode="-rw-r--r--",
                                owner="root",
                                content_fn=lambda: ["[binary]"],
                            ),
                            "static.mp4": VirtualNode(
                                kind="file",
                                mode="-rw-r--r--",
                                owner="root",
                                content_fn=lambda: ["[binary]"],
                            ),
                            "frames": VirtualNode(
                                kind="dir",
                                mode="drwxr-xr-x",
                                owner="root",
                                children={
                                    "01.png": VirtualNode(
                                        kind="file",
                                        mode="-rw-r--r--",
                                        owner="root",
                                        content_fn=lambda: ["[binary]"],
                                    ),
                                    "02.png": VirtualNode(
                                        kind="file",
                                        mode="-rw-r--r--",
                                        owner="root",
                                        content_fn=lambda: ["[binary]"],
                                    ),
                                    "03.png": VirtualNode(
                                        kind="file",
                                        mode="-rw-r--r--",
                                        owner="root",
                                        content_fn=lambda: ["[binary]"],
                                    ),
                                    "04.png": VirtualNode(
                                        kind="file",
                                        mode="-rw-r--r--",
                                        owner="root",
                                        content_fn=lambda: ["[binary]"],
                                    ),
                                },
                            )
                        },
                    ),
                },
            ),
        },
    )


class IndexShell:
    def __init__(self, interactive: bool) -> None:
        self.interactive = interactive
        self.is_root = False
        self.unlocked_root: dict[str, str] | None = None
        self.cwd = "/home/guest"

    def prompt(self) -> str:
        if self.is_root:
            display = "~" if self.cwd == "/root" else self.cwd
            return f"root@index:{display}# "
        display = "~" if self.cwd == "/home/guest" else self.cwd
        return f"guest@index:{display}$ "

    def _resolve(self, target: str) -> str:
        home = "/root" if self.is_root else "/home/guest"
        exp = target
        if exp == "~":
            exp = home
        elif exp.startswith("~/"):
            exp = home + exp[1:]
        if exp.startswith("/"):
            return posixpath.normpath(exp)
        return posixpath.normpath(posixpath.join(self.cwd, exp))

    def _lookup(self, fs_root: VirtualNode, abs_path: str) -> tuple[VirtualNode | None, str | None]:
        clean = "/" if abs_path == "/" else abs_path.rstrip("/")
        if clean == "/":
            return fs_root, None
        cur = fs_root
        for part in [p for p in clean.split("/") if p]:
            if cur.kind != "dir":
                return None, "not_found"
            if cur.root_only and not self.is_root:
                return None, "permission"
            nxt = cur.children.get(part)
            if nxt is None:
                return None, "not_found"
            cur = nxt
        if cur.root_only and not self.is_root:
            return None, "permission"
        return cur, None

    @staticmethod
    def _format_long(name: str, node: VirtualNode) -> str:
        size = 4096 if node.kind == "dir" else len("\n".join(node.content_fn()))
        return f"{node.mode} 1 {node.owner:<5} {node.owner:<5} {size:>5} Dec 18  2004 {name}"

    def run_line(self, raw_line: str) -> tuple[list[str], bool]:
        line = raw_line.strip()
        if not line:
            return [], False
        parts = line.split()
        cmd, args = parts[0], parts[1:]
        fs_root = _build_fs(self.unlocked_root)

        if cmd == "clear":
            if self.interactive:
                print("\033[2J\033[H", end="")
            return [], False

        if cmd == "help":
            return [
                "ls [-a|-l|-la] [path]",
                "cd [dir]",
                "pwd",
                "cat <file>",
                "whoami",
                "id",
                "uname [-a]",
                "date",
                "echo <text>",
                "su <password>",
                "unlock <key>",
                "finalize <key>",
                "exit",
                "clear",
            ], False

        if cmd == "pwd":
            return [self.cwd], False

        if cmd == "whoami":
            return ["root" if self.is_root else "guest"], False

        if cmd == "id":
            if self.is_root:
                return ["uid=0(root) gid=0(root) groups=0(root)"], False
            return ["uid=1000(guest) gid=1000(guest) groups=1000(guest)"], False

        if cmd == "uname":
            if "-a" in args:
                return ["Linux index 2.4.27-2-386 #1 Mon May 16 16:47:51 JST 2005 i686 GNU/Linux"], False
            return ["Linux"], False

        if cmd == "date":
            return ["Sat Dec 18 06:00:04 MSK 2004"], False

        if cmd == "echo":
            return [" ".join(args)], False

        if cmd == "exit":
            if self.is_root:
                self.is_root = False
                self.unlocked_root = None
                self.cwd = "/home/guest"
                return ["logout"], False
            return ["logout"], True

        if cmd == "su":
            if len(args) == 0 or (len(args) == 1 and args[0] == "root"):
                if not self.interactive:
                    return ["su: authentication required"], False
                try:
                    pw = getpass.getpass("Password: ")
                except Exception:
                    pw = input("Password: ")
            else:
                pw = args[-1]
            pw_clean = pw.strip()
            unlocked = _unlock_vault(pw_clean)
            if unlocked is None:
                if self.interactive:
                    time.sleep(2.0)
                return ["su: Authentication failure"], False
            self.is_root = True
            self.unlocked_root = unlocked
            self.cwd = "/root"
            return [], False

        if cmd == "unlock":
            if not self.is_root or not self.unlocked_root:
                return ["unlock: Permission denied"], False
            if ".s2" not in self.unlocked_root:
                return ["unlock: already unlocked"], False
            if not args:
                if not self.interactive:
                    return ["unlock: key required"], False
                try:
                    s2_key = getpass.getpass("Key: ")
                except Exception:
                    s2_key = input("Key: ")
            else:
                s2_key = args[-1]
            stage2_blob = base64.b64decode(self.unlocked_root[".s2"])
            stage2_files = _unlock_idx1_blob(stage2_blob, s2_key.strip())
            if stage2_files is None:
                if self.interactive:
                    time.sleep(2.0)
                return ["unlock: invalid key"], False
            self.unlocked_root = stage2_files
            return [], False

        if cmd == "finalize":
            if not self.is_root or not self.unlocked_root:
                return ["finalize: Permission denied"], False
            if ".s3" not in self.unlocked_root:
                if ".s2" in self.unlocked_root:
                    return ["finalize: locked"], False
                return ["finalize: already unlocked"], False
            if not args:
                if not self.interactive:
                    return ["finalize: key required"], False
                try:
                    s3_key = getpass.getpass("Key: ")
                except Exception:
                    s3_key = input("Key: ")
            else:
                s3_key = args[-1]
            stage3_blob = base64.b64decode(self.unlocked_root[".s3"])
            stage3_files = _unlock_idx1_blob(stage3_blob, s3_key.strip())
            if stage3_files is None:
                if self.interactive:
                    time.sleep(2.0)
                return ["finalize: invalid key"], False
            self.unlocked_root = stage3_files
            return [], False

        if cmd == "cd":
            target = self._resolve(args[0] if args else "~")
            node, err = self._lookup(fs_root, target)
            if err == "permission":
                return [f"bash: cd: {args[0] if args else '~'}: Permission denied"], False
            if err or node is None:
                return [f"bash: cd: {args[0] if args else '~'}: No such file or directory"], False
            if node.kind != "dir":
                return [f"bash: cd: {args[0]}: Not a directory"], False
            self.cwd = target
            return [], False

        if cmd == "ls":
            show_all = False
            long_fmt = False
            targets: list[str] = []
            for arg in args:
                if arg.startswith("-"):
                    if "a" in arg:
                        show_all = True
                    if "l" in arg:
                        long_fmt = True
                else:
                    targets.append(arg)
            target_raw = targets[0] if targets else "."
            target_abs = self._resolve(target_raw)
            node, err = self._lookup(fs_root, target_abs)
            if err == "permission":
                return [f"ls: cannot open directory {target_raw}: Permission denied"], False
            if err or node is None:
                return [f"ls: cannot access {target_raw}: No such file or directory"], False
            if node.kind == "file":
                name = posixpath.basename(target_abs)
                return [self._format_long(name, node) if long_fmt else name], False
            names = sorted(
                k for k, child in node.children.items() if show_all or not child.hidden
            )
            if long_fmt:
                return [self._format_long(name, node.children[name]) for name in names], False
            return ["  ".join(names)] if names else [], False

        if cmd == "cat":
            if not args:
                return ["cat: missing file operand"], False
            out: list[str] = []
            for arg in args:
                target_abs = self._resolve(arg)
                node, err = self._lookup(fs_root, target_abs)
                if err == "permission":
                    out.append(f"cat: {arg}: Permission denied")
                elif err or node is None:
                    out.append(f"cat: {arg}: No such file or directory")
                elif node.kind == "dir":
                    out.append(f"cat: {arg}: Is a directory")
                else:
                    out.extend(node.content_fn())
            return out, False

        return [f"bash: {cmd}: command not found"], False


def main() -> int:
    _setup_utf8()
    argv = sys.argv[1:]

    if len(argv) >= 2 and argv[0] == "-c":
        shell = IndexShell(interactive=False)
        script = " ".join(argv[1:])
        for chunk in script.split(";"):
            lines, should_exit = shell.run_line(chunk)
            for out_line in lines:
                print(out_line)
            if should_exit:
                break
        return 0

    if not sys.stdin.isatty():
        shell = IndexShell(interactive=False)
        for raw_line in sys.stdin:
            lines, should_exit = shell.run_line(raw_line)
            for out_line in lines:
                print(out_line)
            if should_exit:
                break
        return 0

    shell = IndexShell(interactive=True)
    motd = _read_repo_lines("etc/motd")
    for mline in motd:
        print(mline)
    print("index login: guest")
    while True:
        try:
            raw_line = input(shell.prompt())
        except (EOFError, KeyboardInterrupt):
            print()
            break
        lines, should_exit = shell.run_line(raw_line)
        for out_line in lines:
            print(out_line)
        if should_exit:
            break
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
