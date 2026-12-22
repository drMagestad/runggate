"""
Motor de enclavamientos: decide sobre una escritura pedida por un agente,
evaluando la política de proceso contra el estado en vivo. No hace I/O.
"""
import ast
import operator
import re
from dataclasses import dataclass, field

ALLOW, DENY, APPROVAL = "PERMITIDO", "BLOQUEADO", "REQUIERE_APROBACION"

_BIN = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv}
_CMP = {ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
        ast.Eq: operator.eq, ast.NotEq: operator.ne}


class ExprError(ValueError):
    pass


def safe_eval(expr, names):
    """Evalúa expresiones simples (comparaciones, and/or/not, aritmética). Nada más."""
    def ev(n):
        if isinstance(n, ast.Expression):
            return ev(n.body)
        if isinstance(n, ast.Constant) and isinstance(n.value, (int, float, bool)):
            return n.value
        if isinstance(n, ast.Name):
            if n.id in ("True", "False"):
                return n.id == "True"
            if n.id not in names:
                raise ExprError(f"nombre desconocido en la política: {n.id}")
            return names[n.id]
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            return not ev(n.operand)
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
            return -ev(n.operand)
        if isinstance(n, ast.BoolOp):
            vals = [ev(v) for v in n.values]
            return all(vals) if isinstance(n.op, ast.And) else any(vals)
        if isinstance(n, ast.BinOp) and type(n.op) in _BIN:
            return _BIN[type(n.op)](ev(n.left), ev(n.right))
        if isinstance(n, ast.Compare):
            left = ev(n.left)
            for op, comp in zip(n.ops, n.comparators):
                if type(op) not in _CMP:
                    raise ExprError("operador no permitido")
                right = ev(comp)
                if not _CMP[type(op)](left, right):
                    return False
                left = right
            return True
        raise ExprError(f"construcción no permitida: {type(n).__name__}")
    return ev(ast.parse(expr, mode="eval"))


@dataclass
class Decision:
    verdict: str
    tag: str
    value: object
    rules: list = field(default_factory=list)
    reasons: list = field(default_factory=list)

    def explain(self):
        if self.verdict == ALLOW:
            return f"{self.tag} = {self.value}: permitido."
        lines = [f"{self.tag} = {self.value}: {self.verdict}."]
        lines += [f"  [{r}] {why}" for r, why in zip(self.rules, self.reasons)]
        return "\n".join(lines)


class ProcessModel:
    """Modelo simple del proceso: lógica del PLC + derivadas, integrado con Euler."""
    _ASSIGN = re.compile(r"^\s*(\w+)\s*=(?!=)\s*(.+)$")

    def __init__(self, cfg):
        self.dt = float(cfg.get("dt", 0.5))
        self.logic = []
        for line in cfg.get("logic", []):
            m = self._ASSIGN.match(line)
            if not m:
                raise ExprError(f"línea de lógica inválida: {line}")
            self.logic.append((m.group(1), m.group(2)))
        self.derivatives = cfg.get("derivatives", {})
        self.limits = cfg.get("limits", {})

    def time_to_hazard(self, state, hazard, horizon_s):
        """Simula desde `state`; devuelve los segundos hasta que `hazard` sea verdadero, o None."""
        s = dict(state)
        t = 0.0
        while t <= horizon_s:
            for var, expr in self.logic:
                s[var] = safe_eval(expr, s)
            if safe_eval(hazard, s):
                return t
            d = {v: safe_eval(e, s) for v, e in self.derivatives.items()}
            for v, dv in d.items():
                lo, hi = self.limits.get(v, (float("-inf"), float("inf")))
                s[v] = max(lo, min(hi, s[v] + dv * self.dt))
            t += self.dt
        return None


class InterlockEngine:
    def __init__(self, tags, rules, model=None, predictive=True):
        self.tags = tags
        self.rules = rules
        self.model = model
        self.predictive = predictive and model is not None
        self.history = {}  # tag -> [(t, abs_change)] de escrituras permitidas

    def _check_rules(self):
        names = set(self.tags) | {"new", "old"}
        for r in self.rules:
            for key in ("deny_if", "when", "hazard"):
                if key in r:
                    tree = ast.parse(r[key], mode="eval")
                    for n in ast.walk(tree):
                        if isinstance(n, ast.Name) and n.id not in names | {"True", "False"}:
                            raise ExprError(f"regla {r['id']}: tag desconocido {n.id}")

    def decide(self, tag, value, state, now):
        meta = self.tags.get(tag)
        if meta is None:
            return Decision(DENY, tag, value, ["DEFAULT"], ["Tag desconocido: lo que no está declarado no se escribe."])
        if meta.get("writable", True) is False:
            return Decision(DENY, tag, value, ["DEFAULT"], ["Tag de solo lectura."])

        is_coil = meta.get("tipo", "bool" if meta.get("table") == "coil" else "num") == "bool"
        new = bool(value) if is_coil else float(value)
        old = state[tag]
        names = dict(state, new=new, old=old)
        deny, appr = [], []

        for r in self.rules:
            if tag not in r["tags"]:
                continue
            t = r["type"]
            if t == "forbid":
                if "on_value" in r and new != r["on_value"]:
                    continue
                deny.append(r)
            elif t == "range":
                if not (r["min"] <= new <= r["max"]):
                    deny.append(r)
            elif t == "rate":
                window = [c for (ts, c) in self.history.get(tag, []) if now - ts <= r["window_s"]]
                if sum(window) + abs(new - old) > r["max_change"]:
                    deny.append(r)
            elif t == "interlock":
                if "on_value" in r and new != r["on_value"]:
                    continue
                if safe_eval(r["deny_if"], names):
                    deny.append(r)
            elif t == "approval":
                if safe_eval(r["when"], names):
                    appr.append(r)
            elif t == "predict" and self.predictive:
                future = dict(state)
                future[tag] = new
                eta = self.model.time_to_hazard(future, r["hazard"], r["horizon_s"])
                if eta is not None:
                    r = dict(r, reason=f"{r['reason']} en ~{eta:.0f} s (predicción del modelo).")
                    deny.append(r)

        if deny:
            return Decision(DENY, tag, new, [r["id"] for r in deny], [r["reason"] for r in deny])
        if appr:
            return Decision(APPROVAL, tag, new, [r["id"] for r in appr], [r["reason"] for r in appr])
        return Decision(ALLOW, tag, new)

    def rate_window(self, tag):
        """La ventana más larga de las reglas de ritmo del tag, o None si no tiene ninguna."""
        windows = [r["window_s"] for r in self.rules if r.get("type") == "rate" and tag in r.get("tags", ())]
        return max(windows) if windows else None

    def record(self, tag, old, new, now):
        if isinstance(new, bool):
            return
        keep = self.rate_window(tag)
        if keep is None:
            self.history.pop(tag, None)  # sin regla de ritmo no hace falta recordar nada
            return
        h = self.history.setdefault(tag, [])
        h.append((now, abs(float(new) - float(old))))
        # Lo que quedó fuera de toda ventana ya no cuenta: se descarta para que no crezca sin límite.
        while h and now - h[0][0] > keep:
            h.pop(0)
