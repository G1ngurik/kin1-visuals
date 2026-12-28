# kin1 visuals — accounts & roles
# Роли: owner (полный доступ) / admin (полный доступ, кроме управления owner)
# Хранение: accounts.json рядом с exe/скриптом (PBKDF2-HMAC-SHA256, 200k итераций)

import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from pathlib import Path

PBKDF2_ITERS = 200_000
SESSION_TIMEOUT = 3600 * 12  # 12 часов

# Первичные аккаунты (создаются один раз, если accounts.json ещё нет)
BOOTSTRAP_ACCOUNTS = [
    ("kin1",  "Dody1234",   "owner"),
    ("FUOFT", "11hel8510",  "admin"),
]

ROLE_LEVEL = {"owner": 100, "admin": 80, "user": 40}


def _base_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _accounts_path() -> Path:
    return _base_dir() / "accounts.json"


def _hash_password(password: str, salt: bytes, iters: int = PBKDF2_ITERS) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
    return dk.hex()


def _make_record(password: str, role: str) -> dict:
    salt = secrets.token_bytes(16)
    return {
        "role": role,
        "salt": salt.hex(),
        "hash": _hash_password(password, salt),
        "iters": PBKDF2_ITERS,
        "created": int(time.time()),
        "last_login": 0,
    }


def _load() -> dict:
    p = _accounts_path()
    if not p.exists():
        return {}
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _save(data: dict) -> None:
    p = _accounts_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp, p)
    except Exception:
        pass


def ensure_bootstrap() -> dict:
    """Создаёт accounts.json с дефолтными аккаунтами, если файла нет."""
    p = _accounts_path()
    if p.exists():
        data = _load()
        if data:
            return data
    data = {}
    for name, pw, role in BOOTSTRAP_ACCOUNTS:
        data[name.lower()] = {
            "name": name,
            "role": role,
            **_make_record(pw, role),
        }
    _save(data)
    return data


def list_accounts() -> list:
    data = ensure_bootstrap()
    out = []
    for key, rec in data.items():
        out.append({
            "key": key,
            "name": rec.get("name", key),
            "role": rec.get("role", "user"),
            "created": rec.get("created", 0),
            "last_login": rec.get("last_login", 0),
        })
    out.sort(key=lambda r: (-ROLE_LEVEL.get(r["role"], 0), r["name"].lower()))
    return out


def verify(username: str, password: str) -> dict | None:
    """Проверяет логин/пароль. Возвращает запись аккаунта без секретов или None."""
    key = (username or "").strip().lower()
    if not key or not password:
        return None
    data = ensure_bootstrap()
    rec = data.get(key)
    if not rec:
        return None
    try:
        salt = bytes.fromhex(rec["salt"])
        iters = int(rec.get("iters", PBKDF2_ITERS))
        expect = rec["hash"]
        got = _hash_password(password, salt, iters)
    except Exception:
        return None
    if not hmac.compare_digest(expect, got):
        return None
    # обновим last_login
    try:
        rec["last_login"] = int(time.time())
        data[key] = rec
        _save(data)
    except Exception:
        pass
    return {
        "key": key,
        "name": rec.get("name", username),
        "role": rec.get("role", "user"),
    }


def add_account(username: str, password: str, role: str = "user") -> tuple[bool, str]:
    key = (username or "").strip().lower()
    if not key or len(key) < 2:
        return False, "Логин слишком короткий"
    if not password or len(password) < 6:
        return False, "Пароль должен быть минимум 6 символов"
    if role not in ROLE_LEVEL:
        return False, "Неизвестная роль"
    data = ensure_bootstrap()
    if key in data:
        return False, "Такой аккаунт уже существует"
    data[key] = {
        "name": username.strip(),
        "role": role,
        **_make_record(password, role),
    }
    _save(data)
    return True, "OK"


def change_password(username: str, new_password: str) -> tuple[bool, str]:
    key = (username or "").strip().lower()
    if len(new_password or "") < 6:
        return False, "Пароль должен быть минимум 6 символов"
    data = ensure_bootstrap()
    rec = data.get(key)
    if not rec:
        return False, "Аккаунт не найден"
    rec.update(_make_record(new_password, rec.get("role", "user")))
    rec["name"] = rec.get("name", username)
    data[key] = rec
    _save(data)
    return True, "OK"


def set_role(username: str, role: str) -> tuple[bool, str]:
    if role not in ROLE_LEVEL:
        return False, "Неизвестная роль"
    key = (username or "").strip().lower()
    data = ensure_bootstrap()
    rec = data.get(key)
    if not rec:
        return False, "Аккаунт не найден"
    rec["role"] = role
    data[key] = rec
    _save(data)
    return True, "OK"


def delete_account(username: str) -> tuple[bool, str]:
    key = (username or "").strip().lower()
    data = ensure_bootstrap()
    rec = data.get(key)
    if not rec:
        return False, "Аккаунт не найден"
    if rec.get("role") == "owner":
        return False, "Нельзя удалить owner-аккаунт"
    del data[key]
    _save(data)
    return True, "OK"


def has_permission(role: str, action: str) -> bool:
    """owner: всё. admin: всё, кроме управления owner'ом."""
    role = (role or "user").lower()
    if role == "owner":
        return True
    if role == "admin":
        return action not in ("manage_owner", "delete_owner", "change_owner_role")
    return action in ("view", "read")