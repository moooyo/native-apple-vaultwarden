#!/usr/bin/env python3
"""Compile Mozilla Public Suffix List (public_suffix_list.dat) into a compact binary trie.

Binary format ("OVPS" v1, little-endian):
  Header (24 bytes):
    magic:        4B  "OVPS"
    version:      2B  uint16 = 1
    flags:        2B  uint16 = 0
    nodeCount:    4B  uint32 (node 0 is root)
    poolLength:   4B  uint32 (deduplicated UTF-8 label string pool length)
    ruleCount:    4B  uint32 (total exact + wildcard + exception rules)
    reserved:     4B  uint32 = 0

  Nodes (nodeCount * 8 bytes):
    word0 (uint32):
      bits  0..19: labelOffset (max 1,048,575)
      bits 20..25: labelLength (0..63, DNS max label length)
      bits 26..27: flags (bit 0 = isRule, bit 1 = isException)
      bits 28..31: reserved (0)
    word1 (uint32):
      bits  0..17: firstChild (max 262,143)
      bits 18..31: childCount (max 16,383)

  String Pool (poolLength bytes):
    Deduplicated lowercase ASCII/Punycode UTF-8 labels.

Children of every node are sorted lexicographically by raw UTF-8 bytes so runtime
lookups perform O(log k) binary search per DNS label with zero heap allocations.
"""

import pathlib
import struct
import sys
from typing import Dict, List, Tuple


FLAG_IS_RULE = 0x01
FLAG_IS_EXCEPTION = 0x02


class TrieNode:
    __slots__ = ("label", "flags", "children")

    def __init__(self, label: bytes) -> None:
        self.label: bytes = label
        self.flags: int = 0
        self.children: Dict[bytes, "TrieNode"] = {}


def normalize_label(label: str) -> bytes:
    label = label.strip().lower()
    if label == "*":
        return b"*"
    return label.encode("idna")


def parse_psl(raw_text: str) -> Tuple[TrieNode, int]:
    root = TrieNode(b"")
    rule_count = 0

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        # Per PSL spec, stop at first whitespace.
        rule = line.split()[0]
        if not rule:
            continue

        is_exception = rule.startswith("!")
        if is_exception:
            rule = rule[1:]

        labels = rule.split(".")
        if not labels or any(not part for part in labels):
            continue

        encoded_labels: List[bytes] = []
        for part in reversed(labels):
            encoded = normalize_label(part)
            if len(encoded) > 63:
                raise ValueError(f"PSL label exceeds 63 bytes: {part!r} in {raw_line!r}")
            encoded_labels.append(encoded)

        node = root
        for lbl in encoded_labels:
            child = node.children.get(lbl)
            if child is None:
                child = TrieNode(lbl)
                node.children[lbl] = child
            node = child

        if is_exception:
            node.flags |= FLAG_IS_EXCEPTION
        else:
            node.flags |= FLAG_IS_RULE
        rule_count += 1

    return root, rule_count


def compile_trie(root: TrieNode, rule_count: int) -> bytes:
    # BFS layout so every node's children occupy a contiguous slice [firstChild, firstChild + childCount).
    nodes: List[TrieNode] = [root]
    first_child: List[int] = [0]
    child_count: List[int] = [0]

    idx = 0
    while idx < len(nodes):
        node = nodes[idx]
        sorted_children = [node.children[k] for k in sorted(node.children.keys())]
        if sorted_children:
            first_child[idx] = len(nodes)
            child_count[idx] = len(sorted_children)
            for child in sorted_children:
                nodes.append(child)
                first_child.append(0)
                child_count.append(0)
        idx += 1

    # Deduplicated label pool.
    pool = bytearray()
    label_offsets: Dict[bytes, int] = {}
    for node in nodes:
        if node.label and node.label not in label_offsets:
            label_offsets[node.label] = len(pool)
            pool.extend(node.label)

    if len(nodes) >= (1 << 18):
        raise ValueError(f"Node count {len(nodes)} exceeds 18-bit limit")
    if len(pool) >= (1 << 20):
        raise ValueError(f"String pool size {len(pool)} exceeds 20-bit limit")

    header = struct.pack(
        "<4sHHIIII",
        b"OVPS",
        1,
        0,
        len(nodes),
        len(pool),
        rule_count,
        0,
    )

    body = bytearray()
    for i, node in enumerate(nodes):
        lbl_len = len(node.label)
        lbl_off = label_offsets[node.label] if lbl_len else 0
        c_first = first_child[i]
        c_count = child_count[i]
        if c_count >= (1 << 14):
            raise ValueError(f"Child count {c_count} exceeds 14-bit limit")

        word0 = (lbl_off & 0xFFFFF) | ((lbl_len & 0x3F) << 20) | ((node.flags & 0x3) << 26)
        word1 = (c_first & 0x3FFFF) | ((c_count & 0x3FFF) << 18)
        body.extend(struct.pack("<II", word0, word1))

    return header + bytes(body) + bytes(pool)


def main() -> int:
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <public_suffix_list.dat> <output-psl.bin>", file=sys.stderr)
        return 2

    input_path = pathlib.Path(sys.argv[1])
    output_path = pathlib.Path(sys.argv[2])

    raw_text = input_path.read_text(encoding="utf-8")
    root, rule_count = parse_psl(raw_text)
    binary = compile_trie(root, rule_count)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(binary)
    print(
        f"Compiled {rule_count} PSL rules into {output_path} "
        f"({len(binary)} bytes, {struct.unpack_from('<I', binary, 8)[0]} nodes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
