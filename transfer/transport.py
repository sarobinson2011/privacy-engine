"""Fetch the 40 frozen ordinary inputs from documented public HTTPS locations."""
import concurrent.futures
import json
from pathlib import Path
import time
from urllib.parse import urlsplit

from public_fetch import attempt


def dump(path, document):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    temp.replace(path)


def acquire(here, rows, mirrors, archives, logs):
    choices = json.loads((here/"transport-origins.json").read_bytes())
    pending = {row["file"]: row for row in rows}
    if len(rows) != 40 or set(choices) != set(pending):
        raise ValueError("unexpected ordinary archive inventory")
    for name, locators in choices.items():
        if not locators or len(locators) != len(set(locators)):
            raise ValueError("empty or duplicate origin list for " + name)
        for locator in locators:
            parts = urlsplit(locator)
            if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.fragment:
                raise ValueError("ordinary archives must have anonymous HTTPS origins")
    acquired, errors, rounds = {}, {}, []
    history = {name: [] for name in pending}

    def record():
        dump(logs/"public-transfer-attempts.json", {
            "acquired": acquired, "errors": errors, "rounds": rounds,
            "pending_attempts": {name: history[name] for name in pending},
        })

    def request(name, phase):
        row = pending[name]
        primary = choices[name]
        if phase == 0:
            batch = [(url, "GET") for url in primary[:4]]
        elif phase == 1:
            batch = [(url, "whole-range") for url in primary[:4]]
        elif phase == 2:
            batch = [(url, "GET") for url in primary[4:] + primary[:2]]
        else:
            batch = [(url, "whole-range") for url in primary[4:]] + [(url, "chunked-ranges") for url in primary[:3]]
        urls, methods = zip(*batch)
        previous = len(history[name])
        result = attempt(row, archives/name, urls, methods, history[name])
        for event in history[name][previous:]:
            event["round"] = phase + 1
        if result:
            result.update(round=phase + 1, attempts=history[name])
        return result

    with (logs/"public-downloads.log").open("x") as transcript:
        for phase, delay in enumerate((0, 3, 9, 20)):
            if not pending: break
            if delay: time.sleep(delay)
            names = list(pending)
            rounds.append({"round":phase + 1, "started_with":names})
            with concurrent.futures.ThreadPoolExecutor(max_workers=7) as pool:
                jobs = {pool.submit(request, name, phase): name for name in names}
                for job in concurrent.futures.as_completed(jobs):
                    name = jobs[job]
                    result = job.result()
                    if result:
                        acquired[name] = result
                        del pending[name]
                        transcript.write(f"verified download {name} from {result['url']}\n")
                        transcript.flush()
                    record()
            rounds[-1]["still_missing"] = list(pending)
            record()
    if pending:
        errors.update({name: "No documented endpoint returned the exact pinned bytes" for name in pending})
        record()
        raise RuntimeError(f"first missing ordinary input {next(iter(pending))}; {len(pending)} unavailable")
    return acquired
