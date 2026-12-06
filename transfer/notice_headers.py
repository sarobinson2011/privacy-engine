"""Prominent attribution for the five candidate text files with scoped predecessor portions."""
def header(source_path, precursor_path):
    return (
        "# Modification notice. This historical 4AA file contains changes relative to\n"
        "# the following earlier 4P source at commit fdd0c87a41040918283648d9f90d43746f1452d1:\n"
        f"# {precursor_path}\n"
        "# Original project-owned precursor portions: Copyright (c) 2026 sarobinson2011, Apache-2.0.\n"
        "# Additional content retains its separate scope. See notices/SCOPED-CONTRIBUTIONS.md.\n"
        f"# Historical reconstruction target: {source_path}.\n"
    ).encode("utf-8")
