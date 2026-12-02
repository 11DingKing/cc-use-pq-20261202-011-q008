"""仅运行内置合成样本及工序计划，没有设备或外部目标适配器。"""

from ..values import choice, digest, integer, object_value, refuse, unique

CAPABILITIES = {
    "sample-cell": frozenset({"read-sensors", "compare-batch"}),
    "cycle-model": frozenset({"estimate-cycle", "check-capacity"}),
}

SENSORS = {
    "temperature": (231, 235, 234, 238, 236, 229, 241, 233),
    "voltage": (1193, 1200, 1205, 1197, 1203, 1190, 1207, 1201),
    "humidity": (401, 408, 412, 409, 406, 399, 403, 407),
}

BATCHES = {
    "baseline": {"weight": (393, 398, 400, 401, 405, 398), "width": (97, 99, 99, 101, 100, 98)},
    "trial-alpha": {"weight": (400, 410, 394, 407, 418, 391), "width": (100, 101, 100, 103, 104, 99)},
    "trial-beta": {"weight": (400, 401, 402, 397, 400, 402), "width": (99, 100, 100, 99, 101, 98)},
}

CELLS = {
    "packing": (17, 4, 3),
    "inspection": (41, 6, 2),
    "calibration": (23, 3, 1),
}


def supported(adapter):
    return CAPABILITIES.get(adapter, frozenset())


def read_args(raw):
    object_value(raw, ("channels", "samples"))
    channels = unique(raw["channels"], lambda key: choice(key, SENSORS, "通道"))
    samples = integer(raw["samples"], "样本数", 1, len(next(iter(SENSORS.values()))))
    return {"channels": channels, "samples": samples}


def compare_args(raw):
    object_value(raw, ("baseline", "trial", "metric", "tolerance"))
    baseline = choice(raw["baseline"], BATCHES, "对照样本")
    trial = choice(raw["trial"], BATCHES, "试用样本")
    if baseline == trial:
        refuse("value", "对照样本和试用样本须不同")
    return {"baseline": baseline, "trial": trial, "metric": choice(raw["metric"], {"weight", "width"}, "指标"),
            "tolerance": integer(raw["tolerance"], "允许差值", 0, 50)}


def estimate_args(raw):
    object_value(raw, ("steps", "repetitions"))
    if type(raw["steps"]) is not list or not 1 <= len(raw["steps"]) <= 8:
        refuse("value", "计划须有一至八个工序")
    steps = []
    for one in raw["steps"]:
        object_value(one, ("cell", "units"))
        steps.append({"cell": choice(one["cell"], CELLS, "工序"), "units": integer(one["units"], "工作件数", 1, 120)})
    return {"steps": steps, "repetitions": integer(raw["repetitions"], "轮数", 1, 30)}


def capacity_args(raw):
    object_value(raw, ("cell", "units", "seconds"))
    return {"cell": choice(raw["cell"], CELLS, "工序"), "units": integer(raw["units"], "工作件数", 1, 3600),
            "seconds": integer(raw["seconds"], "窗口时长", 1, 86400)}


FORMATTERS = {"read-sensors": read_args, "compare-batch": compare_args,
              "estimate-cycle": estimate_args, "check-capacity": capacity_args}


def normalize(adapter, operation, raw):
    if operation not in supported(adapter):
        refuse("operation", "联调台不提供该操作")
    return FORMATTERS[operation](raw)


def read_sensors(args):
    records = []
    for channel in args["channels"]:
        samples = SENSORS[channel][:args["samples"]]
        records.append({"channel": channel, "samples": list(samples), "min": min(samples), "max": max(samples),
                        "sum": sum(samples)})
    return {"series": records, "dataset": digest({k: list(v) for k, v in SENSORS.items()})}


def compare_batch(args):
    metric = args["metric"]
    baseline, trial = BATCHES[args["baseline"]][metric], BATCHES[args["trial"]][metric]
    offsets = [observed - reference for observed, reference in zip(trial, baseline, strict=True)]
    outside = [i for i, change in enumerate(offsets, start=1) if abs(change) > args["tolerance"]]
    return {"metric": metric, "offsets": offsets, "outside": outside, "within": not outside,
            "baseline": args["baseline"], "trial": args["trial"]}


def cycle_step(cell, units):
    setup, per_item, batch_size = CELLS[cell]
    waves = (units + batch_size - 1) // batch_size
    return {"cell": cell, "units": units, "waves": waves, "seconds": setup + waves * per_item}


def estimate_cycle(args):
    steps = [cycle_step(step["cell"], step["units"]) for step in args["steps"]]
    total = sum(step["seconds"] for step in steps)
    return {"steps": steps, "one_cycle_seconds": total, "all_seconds": total * args["repetitions"]}


def check_capacity(args):
    setup, per_item, batch_size = CELLS[args["cell"]]
    available = max(0, (args["seconds"] - setup) // per_item) * batch_size
    return {"cell": args["cell"], "can_finish": available >= args["units"], "units_available": available,
            "deficit": max(0, args["units"] - available),
            "need_seconds": cycle_step(args["cell"], args["units"])["seconds"]}


RUNNERS = {"read-sensors": read_sensors, "compare-batch": compare_batch,
           "estimate-cycle": estimate_cycle, "check-capacity": check_capacity}


def evaluate(adapter, operation, raw):
    args = normalize(adapter, operation, raw)
    return {"simulation": adapter, "operation": operation, "input_hash": digest(args),
            "output": RUNNERS[operation](args)}
