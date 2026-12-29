#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fail when a document names what is not there: the file or the heading of a link,
a path of the repository or a `make` target in code."""
import os
import re
import subprocess
import sys

os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
FILES = subprocess.check_output(["git", "ls-files"], text=True).split("\n")[:-1]
DIRS = {"."} | {f[:i] for f in FILES for i, c in enumerate(f) if c == "/"}
TARGETS = set(re.findall(r"^([a-z][a-z0-9-]*):", open("Makefile").read(), re.M))
FENCE = re.compile(r"^```.*?^```$", re.M | re.S)
OURS = re.compile(r"(?<![\w/.-])(?<!velarx's )(?:src|relay|docs|tests|examples|fuzz|man)/[\w./-]*")


def anchors(name):
    heads = re.findall(r"^#+ +(.*?) *$", FENCE.sub("", open(name).read()), re.M)
    return {re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in heads}


def wrong(name):
    text = open(name).read()
    prose = FENCE.sub("", text)
    links = re.findall(r"\]\(\s*<?([^)\s>]+)>?(?:\s+[^)]*)?\)", prose)
    links += re.findall(r"^ {0,3}\[[^\]]+\]:\s*<?([^\s>]+)", prose, re.M)
    for link in links:
        path, _, anchor = link.partition("#")
        if re.match(r"[a-z]+:", link):
            continue
        file = os.path.normpath(os.path.join(os.path.dirname(name), path)) if path else name
        if file not in FILES and file not in DIRS:
            yield f"no file: {link}"
        elif anchor and anchor not in anchors(file):
            yield f"no heading: {link}"
    for code in FENCE.findall(text) + re.findall(r"`([^`\n]+)`", prose):
        for path in OURS.findall(code):
            if path.rstrip("/.") not in {*FILES, *DIRS}:
                yield f"no path: {path}"
        for words in re.findall(r"^make ([a-z][a-z0-9 -]*)", code, re.M):
            for target in sorted(set(words.split()) - TARGETS):
                yield f"no target: make {target}"


found = [f"{f}: {w}" for f in FILES if f.endswith(".md") for w in wrong(f)]
print("\n".join(found) or "the documents name what is there")
sys.exit(bool(found))
