"""Stream-only acquisition summary for retained synthetic guest captures."""
import collections
import json
from pathlib import Path
import sys


def summarize(path):
    counters = collections.Counter()
    for line in Path(path).open():
        event = json.loads(line)
        args = event.get("args") or {}
        for key, value in args.items():
            if key.endswith("status") and isinstance(value, str):
                counters[key + ":" + value] += 1
        for group, obj in [("args", args), ("entry", args.get("fs_at_entry", {})),
                           ("exit", args.get("fs_at_exit", {}))]:
            for key in {"base", "base1", "base2", "root_at_entry", "cwd", "root", "target"} & obj.keys():
                value = obj[key]
                if key == "target" and event.get("return_code", 0) < 0:
                    counters["target:operation_failed"] += 1
                elif value["status"] not in {"complete", "unsupported"}:
                    counters[group + "." + key + ":" + value["status"]] += 1
                for component, reason in value.get("missing_components", {}).items():
                    counters[group + "." + key + ".missing." + component + ":" + reason] += 1
    return dict(counters)


if __name__ == "__main__":
    print(json.dumps({Path(path).name: summarize(path) for path in sys.argv[1:]}, sort_keys=True, indent=2))
