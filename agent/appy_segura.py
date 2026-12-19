import hashlib
import hmac
import os
import sqlite3
from contextlib import closing

BANCO_DADOS = "banco_de_dados.db"
ALGORITMO = "pbkdf2_sha256"
ITERACOES = 600_000


def hash_senha(senha: str) -> str:
    """Gera um hash PBKDF2-SHA256 com salt aleatório para armazenar."""
    sal = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", senha.encode("utf-8"), sal, ITERACOES)
    return f"{ALGORITMO}${ITERACOES}${sal.hex()}${digest.hex()}"


def verificar_senha(senha: str, armazenada: str) -> bool:
    """Compara a senha informada com o hash armazenado, em tempo constante."""
    try:
        algoritmo, iteracoes, sal_hex, digest_hex = armazenada.split("$")
        if algoritmo != ALGORITMO:
            return False
        sal = bytes.fromhex(sal_hex)
        digest = hashlib.pbkdf2_hmac(
            "sha256", senha.encode("utf-8"), sal, int(iteracoes)
        )
        return hmac.compare_digest(digest, bytes.fromhex(digest_hex))
    except (ValueError, TypeError):
        return False


def fazer_login(usuario: str, senha: str) -> str:
    with closing(sqlite3.connect(BANCO_DADOS)) as conexao:
        cursor = conexao.cursor()
        # Parâmetros ligados pela biblioteca: o valor nunca é interpretado
        # como parte do SQL, então não há como alterar a estrutura da query.
        cursor.execute(
            "SELECT password FROM usuarios WHERE username = ? LIMIT 1",
            (usuario,),
        )
        linha = cursor.fetchone()

    if linha is None:
        return "Acesso Negado."

    if verificar_senha(senha, linha[0]):
        return "Acesso Permitido!"
    return "Acesso Negado."