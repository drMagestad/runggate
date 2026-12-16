"""Registro de auditoría: secuencia, verificación al abrir, candado, anclas y recuperación."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from runggate import audit  # noqa: E402
from runggate.audit import AuditLog, ChainError, LogBusy  # noqa: E402


def filled(path, n=5, anchor=None, base=0):
    log = AuditLog(path, anchor=anchor)
    for i in range(n):
        log.append({"i": base + i})
    log.close()
    return path


def lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def test_secuencia_y_cadena(tmp_path):
    p = filled(tmp_path / "a.jsonl")
    es = [json.loads(x) for x in lines(p)]
    assert [e["seq"] for e in es] == [1, 2, 3, 4, 5]
    assert AuditLog.verify(p) == (True, None)


def test_reabrir_continua_la_secuencia(tmp_path):
    p = filled(tmp_path / "a.jsonl", 3)
    filled(p, 2)
    assert [json.loads(x)["seq"] for x in lines(p)] == [1, 2, 3, 4, 5]
    assert AuditLog.verify(p)[0]


def test_linea_modificada_en_el_medio_no_arranca(tmp_path):
    p = filled(tmp_path / "a.jsonl")
    ls = lines(p)
    e = json.loads(ls[2])
    e["i"] = 99
    ls[2] = json.dumps(e)
    p.write_text("\n".join(ls) + "\n")
    with pytest.raises(ChainError, match="línea 3"):
        AuditLog(p)


def test_reescritura_completa_con_hashes_recalculados_se_detecta_con_el_ancla(tmp_path):
    anclas = []
    p = filled(tmp_path / "a.jsonl", 5, anchor=anclas.append)
    real = anclas[-1]
    p.unlink()
    filled(p, 5, base=100)  # alguien reescribió todo con contenido propio: la cadena sola no lo ve
    assert AuditLog.verify(p)[0]
    ok, msg = audit.verificar(p, f"{real['seq']}:{real['hash']}")
    assert not ok and "reescrito" in msg


def test_borrar_el_final_se_detecta_con_el_ancla(tmp_path):
    anclas = []
    p = filled(tmp_path / "a.jsonl", 6, anchor=anclas.append)
    ancla = anclas[-1]
    p.write_text("\n".join(lines(p)[:-3]) + "\n")
    assert AuditLog.verify(p)[0]  # sin ancla no hay forma de verlo
    ok, msg = audit.verificar(p, f"{ancla['seq']}:{ancla['hash']}")
    assert not ok and "borraron el final" in msg


def test_ancla_correcta(tmp_path):
    anclas = []
    p = filled(tmp_path / "a.jsonl", 3, anchor=anclas.append)
    a = anclas[-1]
    assert audit.verificar(p, f"{a['seq']}:{a['hash']}")[0]
    assert [x["tipo"] for x in anclas] == ["apertura", "cierre"]


def test_anclas_periodicas(tmp_path, monkeypatch):
    monkeypatch.setattr(AuditLog, "ANCHOR_EVERY", 2)
    anclas = []
    filled(tmp_path / "a.jsonl", 5, anchor=anclas.append)
    assert [a["seq"] for a in anclas if a["tipo"] == "periodica"] == [2, 4]


def test_ancla_que_falla_no_frena_y_queda_contada(tmp_path):
    def roto(a):
        raise OSError("sin red")
    log = AuditLog(tmp_path / "a.jsonl", anchor=roto)
    log.append({"x": 1})
    assert log.anchor_errors == 1
    log.close()


def test_segundo_proceso_sobre_el_mismo_log_no_arranca(tmp_path):
    a = AuditLog(tmp_path / "a.jsonl")
    with pytest.raises(LogBusy):
        AuditLog(tmp_path / "a.jsonl")
    a.close()
    AuditLog(tmp_path / "a.jsonl").close()


def test_linea_cortada_no_arranca_y_cerrar_cadena_abre_otra(tmp_path):
    p = filled(tmp_path / "a.jsonl", 4)
    ls = lines(p)
    last = json.loads(ls[2])
    p.write_text("\n".join(ls[:3]) + "\n" + ls[3][:20])  # corte de luz a mitad de línea
    with pytest.raises(ChainError, match="línea 4"):
        AuditLog(p)
    archived = audit.cerrar_cadena(p, "corte de energía del 14/12")
    assert archived.exists() and archived.read_text().startswith(ls[0])
    [first] = [json.loads(x) for x in lines(p)]
    assert first["verdict"] == "CADENA_NUEVA" and first["seq"] == 1
    assert first["cadena_anterior"]["ultima_seq_valida"] == last["seq"] == 3
    assert first["cadena_anterior"]["ultimo_hash_valido"] == last["hash"]
    AuditLog(p).close()


def test_cerrar_cadena_pide_motivo_y_no_toca_una_cadena_sana(tmp_path):
    p = filled(tmp_path / "a.jsonl", 2)
    with pytest.raises(ValueError):
        audit.cerrar_cadena(p, "  ")
    with pytest.raises(ValueError, match="íntegra"):
        audit.cerrar_cadena(p, "por las dudas")


def test_log_de_version_anterior_sin_seq_sigue(tmp_path):
    import hashlib
    p = tmp_path / "a.jsonl"
    prev, out = "0" * 64, []
    for i in range(3):
        e = {"i": i, "prev": prev}
        e["hash"] = hashlib.sha256(json.dumps(e, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        prev = e["hash"]
        out.append(json.dumps(e))
    p.write_text("\n".join(out) + "\n")
    filled(p, 1)
    assert json.loads(lines(p)[-1])["seq"] == 4
    assert AuditLog.verify(p)[0]


def test_escritura_fallida_deja_el_registro_inutilizable(tmp_path, monkeypatch):
    log = AuditLog(tmp_path / "a.jsonl")
    real = audit.os.write
    monkeypatch.setattr(audit.os, "write", lambda fd, data: (_ for _ in ()).throw(OSError(28, "No space left")))
    with pytest.raises(OSError):
        log.append({"x": 1})
    monkeypatch.setattr(audit.os, "write", real)
    with pytest.raises(OSError, match="inutilizable"):
        log.append({"x": 2})
    log.close()


def test_cli(tmp_path, capsys):
    p = filled(tmp_path / "a.jsonl", 2)
    assert audit.main(["verificar", str(p)]) == 0
    p.write_text(lines(p)[1] + "\n")
    assert audit.main(["verificar", str(p)]) == 2
    assert audit.main(["cerrar-cadena", str(p), "--motivo", "prueba"]) == 0
    assert audit.main(["verificar", str(p)]) == 0
