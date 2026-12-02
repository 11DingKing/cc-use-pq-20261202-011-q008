"""把资源方的参数约束与申请缩小范围固定为可检验的租约输入。"""

from ..execution import models
from ..values import choice, integer, object_value, refuse, unique

KEYS = {
    "read-sensors": {"channels": "set", "max_samples": "maximum"},
    "compare-batch": {"metrics": "set", "trials": "set", "max_tolerance": "maximum"},
    "estimate-cycle": {"cells": "set", "max_units": "maximum", "max_repetitions": "maximum"},
    "check-capacity": {"cells": "set", "max_units": "maximum", "max_seconds": "maximum"},
}


def defaults(operation):
    if operation == "read-sensors":
        return {"channels": sorted(models.SENSORS), "max_samples": 8}
    if operation == "compare-batch":
        return {"metrics": ["weight", "width"], "trials": sorted(models.BATCHES), "max_tolerance": 50}
    if operation == "estimate-cycle":
        return {"cells": sorted(models.CELLS), "max_units": 120, "max_repetitions": 30}
    if operation == "check-capacity":
        return {"cells": sorted(models.CELLS), "max_units": 3600, "max_seconds": 86400}
    refuse("operation", "无法为未知联调操作确定参数范围")


def narrow(operation, ceiling, raw):
    raw = object_value(raw, optional=KEYS[operation])
    output = {}
    for key, kind in KEYS[operation].items():
        valid = ceiling[key]
        if key not in raw:
            output[key] = valid
        elif kind == "set":
            output[key] = unique(raw[key], lambda value: choice(value, valid, key))
        else:
            bottom = 0 if key == "max_tolerance" else 1
            output[key] = integer(raw[key], key, bottom, valid)
    if operation == "compare-batch" and len(output["trials"]) < 2:
        refuse("scope", "批次比较的许可须包含两个不同批次")
    return output


def create(raw, operations):
    object_value(raw, optional=operations)
    return {operation: narrow(operation, defaults(operation), raw.get(operation, {})) for operation in operations}


def for_request(operation, window, raw):
    if operation not in window:
        refuse("scope", "开放窗未登记该操作的参数范围")
    return narrow(operation, window[operation], raw)


def sample_scope(args, frozen):
    return set(args["channels"]) <= set(frozen["channels"]) and args["samples"] <= frozen["max_samples"]


def compare_scope(args, frozen):
    return (args["metric"] in frozen["metrics"] and args["trial"] in frozen["trials"]
            and args["baseline"] in frozen["trials"] and args["tolerance"] <= frozen["max_tolerance"])


def estimate_scope(args, frozen):
    return args["repetitions"] <= frozen["max_repetitions"] and all(
        step["cell"] in frozen["cells"] and step["units"] <= frozen["max_units"] for step in args["steps"]
    )


def capacity_scope(args, frozen):
    return (args["cell"] in frozen["cells"] and args["units"] <= frozen["max_units"]
            and args["seconds"] <= frozen["max_seconds"])


SCOPES = {"read-sensors": sample_scope, "compare-batch": compare_scope,
          "estimate-cycle": estimate_scope, "check-capacity": capacity_scope}


def authorize_args(operation, frozen, args):
    if not SCOPES[operation](args, frozen):
        refuse("parameters", "联调参数超出已复审的许可")
