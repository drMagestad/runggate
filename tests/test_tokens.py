"""Tokens de los agentes: solo se guarda el hash, la identidad sale del token."""
import json
import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from runggate import tokens  # noqa: E402
from runggate.tokens import TokenError, TokenStore, new_token, revoke  # noqa: E402


def test_token_nuevo_guarda_solo_el_hash(tmp_path):
    f = tmp_path / "tokens.json"
    tok = new_token(f, "agente-1")
    text = f.read_text()
    assert tok not in text and len(tok) >= 40
    assert stat.S_IMODE(os.stat(f).st_mode) == 0o600
    assert TokenStore(f).agent_for(tok) == "agente-1"


def test_token_invalido_o_vacio(tmp_path):
    f = tmp_path / "tokens.json"
    tok = new_token(f, "agente-1")
    store = TokenStore(f)
    for bad in ["", None, tok[:-1], tok + "x", "Bearer " + tok, 123]:
        assert store.agent_for(bad) is None


def test_dos_agentes_y_revocacion(tmp_path):
    f = tmp_path / "tokens.json"
    a, b = new_token(f, "a"), new_token(f, "b")
    assert TokenStore(f).agent_for(b) == "b"
    revoke(f, "b")
    store = TokenStore(f)
    assert store.agent_for(a) == "a" and store.agent_for(b) is None
    with pytest.raises(TokenError):
        revoke(f, "b")


@pytest.mark.parametrize("name", ["", "con espacio", "x" * 65, "ñandú", "a/b", None])
def test_nombre_de_agente_invalido(tmp_path, name):
    with pytest.raises(TokenError):
        new_token(tmp_path / "t.json", name)


def test_no_se_duplica_un_agente(tmp_path):
    f = tmp_path / "t.json"
    new_token(f, "a")
    with pytest.raises(TokenError, match="revocalo"):
        new_token(f, "a")


@pytest.mark.parametrize("content", [None, '{"formato": 1, "tokens": []}', '{"formato": 2, "tokens": []}',
                                     '{"formato": 1, "tokens": [{"agente": "a", "sha256": "corto"}]}'])
def test_sin_tokens_validos_no_arranca(tmp_path, content):
    f = tmp_path / "t.json"
    if content is not None:
        f.write_text(content)
    with pytest.raises(TokenError):
        TokenStore(f)
    with pytest.raises(TokenError):
        TokenStore(None)


def test_cli(tmp_path, capsys):
    f = str(tmp_path / "t.json")
    assert tokens.main(["nuevo", "--agente", "op-1", "--archivo", f]) == 0
    tok = capsys.readouterr().out.strip().splitlines()[-1]
    assert TokenStore(f).agent_for(tok) == "op-1"
    assert tokens.main(["listar", "--archivo", f]) == 0
    assert "op-1" in capsys.readouterr().out and tok not in json.dumps(json.load(open(f)))
    assert tokens.main(["revocar", "--agente", "op-1", "--archivo", f]) == 0
    assert tokens.main(["revocar", "--agente", "op-1", "--archivo", f]) == 2


# ---------- v0.10: revocación en el momento y vencimiento ----------
def _store(tmp_path, **kw):
    avisos = []
    s = TokenStore(tmp_path / "t.json", avisar=lambda v, d: avisos.append((v, d)), **kw)
    return s, avisos


def test_revocar_vale_desde_el_proximo_pedido(tmp_path):
    a = new_token(tmp_path / "t.json", "a")
    b = new_token(tmp_path / "t.json", "b")
    s, avisos = _store(tmp_path)
    assert s.agent_for(a) == "a" and s.agent_for(b) == "b"
    revoke(tmp_path / "t.json", "a")
    assert s.agent_for(a) is None and s.agent_for(b) == "b"
    assert any(v == "TOKENS_RECARGADOS" and "sin token: a" in d for v, d in avisos)


def test_un_token_nuevo_vale_sin_reiniciar(tmp_path):
    new_token(tmp_path / "t.json", "a")
    s, _ = _store(tmp_path)
    c = new_token(tmp_path / "t.json", "c")
    assert s.agent_for(c) == "c"


def test_archivo_ilegible_rechaza_a_todos_y_se_recupera(tmp_path):
    p = tmp_path / "t.json"
    a = new_token(p, "a")
    s, avisos = _store(tmp_path)
    bueno = p.read_text()
    p.write_text("{roto")
    assert s.agent_for(a) is None
    p.unlink()
    assert s.agent_for(a) is None
    assert [v for v, _ in avisos].count("TOKENS_ILEGIBLES") == 1
    p.write_text(bueno)
    assert s.agent_for(a) == "a"
    assert "TOKENS_RECUPERADOS" in [v for v, _ in avisos]


def test_el_token_vence(tmp_path):
    ahora = [1_000_000.0]
    a = new_token(tmp_path / "t.json", "a", dias=10, clock=lambda: ahora[0])
    s, avisos = _store(tmp_path, clock=lambda: ahora[0])
    assert s.agent_for(a) == "a" and avisos == []
    ahora[0] += 4 * 86400  # quedan 6 días: se avisa una vez
    assert s.agent_for(a) == "a" and s.agent_for(a) == "a"
    assert [v for v, _ in avisos] == ["TOKEN_POR_VENCER"]
    ahora[0] += 6 * 86400
    assert s.agent_for(a) is None and s.agent_for(a) is None
    assert [v for v, _ in avisos] == ["TOKEN_POR_VENCER", "TOKEN_VENCIDO"]


@pytest.mark.parametrize("dias", [0, -1, 3651, 1.5, True])
def test_vigencia_invalida(tmp_path, dias):
    with pytest.raises(TokenError):
        new_token(tmp_path / "t.json", "a", dias=dias)


def test_tokens_anteriores_sin_vencimiento_siguen_y_se_avisan(tmp_path):
    p = tmp_path / "t.json"
    a = new_token(p, "a")
    doc = json.loads(p.read_text())
    del doc["tokens"][0]["vence"]
    p.write_text(json.dumps(doc))
    s, avisos = _store(tmp_path)
    assert s.agent_for(a) == "a"
    assert [v for v, _ in avisos] == ["TOKEN_SIN_VENCIMIENTO"]


def test_cli_listar_muestra_el_vencimiento(tmp_path, capsys):
    from runggate.tokens import main
    assert main(["nuevo", "--agente", "a", "--vence-dias", "30", "--archivo", str(tmp_path / "t.json")]) == 0
    assert "vence en 30 días" in capsys.readouterr().out
    assert main(["listar", "--archivo", str(tmp_path / "t.json")]) == 0
    assert "vence 20" in capsys.readouterr().out
    assert main(["revocar", "--agente", "a", "--archivo", str(tmp_path / "t.json")]) == 0
    assert "próximo pedido" in capsys.readouterr().out
