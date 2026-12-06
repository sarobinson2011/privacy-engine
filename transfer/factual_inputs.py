"""Reconstruct the two historical records whose bytes follow from the frozen inventories."""
import json


def generate(recipe, source_manifest, ordinary):
    supplied = source_manifest["source_files"]
    prefix = "runtime/payload/"
    rows = {name.removeprefix(prefix): row for name, row in supplied.items() if name.startswith(prefix)}
    for path, row in source_manifest["withheld_project_programs"].items():
        rows[path.removeprefix("payload/")] = {**row, "mode": "0755"}
    descriptor = {
        "candidate_2": source_manifest["candidate2_commit"],
        "definition_root": recipe["public_git"]["definition"]["commit"],
        "files": rows,
        "format": "PRIVACY-ENGINE-NARROW-4AA-PRIVATE-1",
        "root": "payload",
    }
    wheels = {row["file"].split("-", 1)[0]: row for row in ordinary if row["file"].endswith(".whl")}
    lines = []
    for distribution in ("cryptography", "cffi", "pycparser"):
        spec = wheels[distribution]
        version = spec["file"].split("-")[1]
        lines.append(f"{distribution}=={version} --hash=sha256:{spec['sha256']}")
    return {
        "runtime/RUNTIME-MANIFEST.json": (json.dumps(descriptor, sort_keys=True, indent=2) + "\n").encode(),
        "runtime/review-wheels.txt": ("\n".join(lines) + "\n").encode(),
    }
