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
