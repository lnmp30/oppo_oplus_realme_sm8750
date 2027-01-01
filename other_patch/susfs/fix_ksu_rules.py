#!/usr/bin/env python3
import re
import sys


def main():
    if len(sys.argv) != 2:
        print("usage: fix_ksu_rules.py <path/to/kernel/selinux/rules.c>", file=sys.stderr)
        return 2

    path = sys.argv[1]
    with open(path, "r", encoding="utf-8") as f:
        src = f.read()

    out = src.replace("reset_avc_cache(pol->latest_granting)", "reset_avc_cache()")

    # SUSFS keeps latest_granting unchanged to avoid exposing policy reloads,
    # and uses its own SELinux hide implementation instead of KernelSU's original-type tracking.
    blocks = [
        r"[ \t]*pol->latest_granting = old_pol->latest_granting \+ 1;\n"
        r"[ \t]*if \(!ksu_set_original_types\([^\n]*\)\)\n"
        r"[ \t]*pr_warn\([^\n]*\);\n\n?",
        r"[ \t]*pol->latest_granting = old_pol->latest_granting \+ 1;\n"
        r"[ \t]*if \(!ksu_advance_original_types\([^\n]*\)\)\n"
        r"[ \t]*pr_warn\([^\n]*\);\n\n?",
    ]
    for pattern in blocks:
        out = re.sub(pattern, "", out)

    if "susfs_set_batch_sid();" not in out:
        marker = "    reset_avc_cache();\n"
        idx = out.find(marker)
        if idx == -1:
            print("fix_ksu_rules: reset_avc_cache() call not found", file=sys.stderr)
            return 1
        insert_at = idx + len(marker)
        out = out[:insert_at] + "\n    susfs_set_batch_sid();\n" + out[insert_at:]

    if "pol->latest_granting = old_pol->latest_granting + 1;" in out:
        print("fix_ksu_rules: unexpected latest_granting assignment remains", file=sys.stderr)
        return 1
    if "reset_avc_cache(pol->latest_granting)" in out:
        print("fix_ksu_rules: unexpected reset_avc_cache argument remains", file=sys.stderr)
        return 1
    if "susfs_set_batch_sid();" not in out:
        print("fix_ksu_rules: susfs_set_batch_sid() is missing", file=sys.stderr)
        return 1

    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(out)
    print("fix_ksu_rules: applied compatibility fixes to", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
