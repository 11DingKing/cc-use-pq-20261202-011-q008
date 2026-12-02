"""正常工作器只执行已获接力的本地合成模型。"""

from . import models
from ..values import integer


def once(gateway, identity, bench=None):
    raw = {"worker": identity}
    if bench is not None:
        raw["bench"] = bench
    reservation = gateway.local("claim", raw)["claim"]
    if not reservation:
        return {"worked": False}
    data = models.evaluate(reservation["adapter"], reservation["operation"], reservation["args"])
    result = gateway.local(
        "complete", {key: reservation[key] for key in ("job", "generation", "worker", "fence")} | {"result": data},
    )
    return {"worked": True} | result


def drain(gateway, identity, limit, bench=None):
    bound = integer(limit, "最多处理项", 1, 100)
    handled = []
    for _ in range(bound):
        result = once(gateway, identity, bench)
        if not result["worked"]:
            break
        handled.append(result)
    return {"jobs": handled, "limit": bound}
