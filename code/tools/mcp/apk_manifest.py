# SPDX-License-Identifier: GPL-2.0-only
"""Read the package and native library extraction flag from a base APK."""

import os
import re
import subprocess
from pathlib import Path


_ANDROID_NAMESPACE = "http://schemas.android.com/apk/res/android"
_PACKAGE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+")
_EXTRACT_ATTRIBUTE = re.compile(r"([^:\s]+):extractNativeLibs(?:\((0x[0-9a-fA-F]+)\))?")
_BOOLEAN = re.compile(r"\(type 0x12\)0x([0-9a-fA-F]{1,8})")


def _run_text(command: list[str], tool: str, *, cwd=None) -> str:
    try:
        result = subprocess.run(command, capture_output=True, encoding="utf-8",
                                errors="replace", timeout=30, check=False, cwd=cwd)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f"{tool} timed out while reading APK metadata") from error
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"{tool} failed while reading APK metadata"
                           + (f": {detail}" if detail else ""))
    return result.stdout


def _string_attribute(value: str, name: str) -> str:
    match = re.match(r'^"([^"]*)"(?=\s|$)', value)
    if match is None:
        raise ValueError(f"manifest {name} must be a literal string")
    return match[1]


def _parse_xmltree(output: str) -> tuple[str, bool]:
    package = None
    split_seen = False
    extract_native_libs = None
    saw_root = False
    saw_application = False
    elements: list[tuple[int, str]] = []
    namespaces: list[tuple[int, str, str]] = []

    for line in output.splitlines():
        text = line.lstrip(" ")
        depth = len(line) - len(text)
        # Aapt prints a namespace declaration one indentation level before
        # its element. A sibling at that indentation ends the scope.
        while namespaces and namespaces[-1][0] >= depth:
            namespaces.pop()
        if text.startswith("N: "):
            prefix, separator, uri = text[3:].partition("=")
            if separator:
                namespaces.append((depth, prefix, uri))
            continue
        if text.startswith("E: "):
            name = text[3:].split(" ", 1)[0]
            while elements and elements[-1][0] >= depth:
                elements.pop()
            if not elements:
                if saw_root or name != "manifest":
                    raise ValueError("expected one root <manifest> element")
                saw_root = True
            elif len(elements) == 1 and name == "application":
                if saw_application:
                    raise ValueError("manifest has multiple <application> elements")
                saw_application = True
            elements.append((depth, name))
            continue
        if not text.startswith("A: ") or not elements or depth <= elements[-1][0]:
            continue

        name, separator, value = text[3:].partition("=")
        if not separator:
            continue
        if len(elements) == 1:
            if name == "package":
                if package is not None:
                    raise ValueError("manifest has multiple package attributes")
                package = _string_attribute(value, "package")
            elif name == "split":
                if split_seen:
                    raise ValueError("manifest has multiple split attributes")
                split_seen = True
                if _string_attribute(value, "split"):
                    raise ValueError("a split APK cannot be installed as a base APK")
        elif len(elements) == 2 and elements[-1][1] == "application":
            attribute = _EXTRACT_ATTRIBUTE.fullmatch(name)
            if attribute is None:
                continue
            uri = next((uri for _, prefix, uri in reversed(namespaces) if prefix == attribute[1]), None)
            if uri != _ANDROID_NAMESPACE:
                continue
            boolean = _BOOLEAN.fullmatch(value)
            if attribute[2] is None or attribute[2].lower() != "0x010104ea" or boolean is None:
                raise ValueError("manifest android:extractNativeLibs must be a framework Boolean")
            if extract_native_libs is not None:
                raise ValueError("manifest has multiple android:extractNativeLibs attributes")
            extract_native_libs = int(boolean[1], 16) != 0

    if package is None or (package != "android" and (
            len(package) > 223 or _PACKAGE_NAME.fullmatch(package) is None)):
        raise ValueError("manifest has an invalid or missing package name")
    return package, True if extract_native_libs is None else extract_native_libs


def read_manifest(apk: Path, aapt: str) -> tuple[str, bool]:
    """Return the base package name and the effective extractNativeLibs flag."""
    apk_input = str(apk.resolve())
    cwd = None
    if os.name != "nt" and aapt.lower().endswith(".exe"):
        if apk.name == "base.apk":
            # Classic Windows aapt cannot open some Unicode UNC names. Keep
            # the staged filename ASCII and let WSL translate the working directory.
            if os.path.dirname(aapt):
                aapt = os.path.abspath(aapt)
            cwd, apk_input = apk.resolve().parent, apk.name
        else:
            apk_input = _run_text(["wslpath", "-w", apk_input], "wslpath").rstrip("\r\n")
    dump = _run_text([aapt, "dump", "xmltree", apk_input, "AndroidManifest.xml"], "aapt", cwd=cwd)
    return _parse_xmltree(dump)
