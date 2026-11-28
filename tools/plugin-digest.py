#!/usr/bin/env python3
"""计算 Blessing Skin 插件包的树摘要（与 App\\Services\\PluginPackage::inspect 一致）。

用法：
    python3 tools/plugin-digest.py blessing-yggdrasil

算法：
    tree = sha256("blessing-skin-plugin-tree-v1\\n" + Σ("<file sha256>  <relpath>\\n"))
    - 递归遍历目录内所有普通文件（跳过 . 与 ..）
    - relpath 以 '/' 分隔，按字节序（等价于 PHP 的 ksort(..., SORT_STRING)）排序
    - 每行是两个空格分隔的“文件 sha256”与相对路径
"""

from __future__ import annotations

import hashlib
import os
import sys

HEADER = b"blessing-skin-plugin-tree-v1\n"


def file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_digest(root: str) -> tuple[str, list[tuple[str, str]]]:
    relpaths: list[str] = []
    for current, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in (".", "..")]
        for name in filenames:
            if name in (".", ".."):
                continue
            full = os.path.join(current, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            relpaths.append(rel)

    relpaths.sort(key=lambda item: item.encode("utf-8"))

    digest = hashlib.sha256()
    digest.update(HEADER)
    entries: list[tuple[str, str]] = []
    for rel in relpaths:
        file_hash = file_sha256(os.path.join(root, *rel.split("/")))
        entries.append((rel, file_hash))
        digest.update(f"{file_hash}  {rel}\n".encode("utf-8"))

    return digest.hexdigest(), entries


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2

    root = argv[1]
    if not os.path.isdir(root):
        print(f"not a directory: {root}", file=sys.stderr)
        return 2

    digest, entries = tree_digest(root)
    for rel, file_hash in entries:
        print(f"{file_hash}  {rel}")
    print(f"\nfiles: {len(entries)}")
    print(f"tree:  {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))