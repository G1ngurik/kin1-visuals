# KIN1 Visuals — Uninstaller
# Run as .py:   python uninstaller.py
# Build exe:    build_uninstaller.bat  →  dist\KIN1 Visuals Uninstall.exe
# Silent mode:  uninstaller.exe --silent

import ctypes
import ctypes.wintypes as wt
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

APP_NAME = "KIN1 Visuals"
EXE_NAME = "kin1_visuals.exe"
INSTALL_DEFAULT = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / APP_NAME
REG_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\KIN1 Visuals"
START_MENU_DIR = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / APP_NAME
DESKTOP = Path(os.environ.get("USERPROFILE", "")) / "Desktop"

FILES_TO_REMOVE = [
    "kin1_visuals.exe",
    "kin1_config.json",
    "kin1_error.log",
    "kin1.ico",
    "uninstall.bat",
    "uninstaller.exe",
    "KIN1 Visuals Uninstall.exe",
    "unins000.exe",
    "unins000.dat",
]

user32 = ctypes.WinDLL("user32", use_last_error=True)
user32.MessageBoxW.argtypes = [wt.HWND, wt.LPCWSTR, wt.LPCWSTR, wt.UINT]
user32.MessageBoxW.restype = ctypes.c_int

MB_YESNO = 0x04
MB_ICONQUESTION = 0x20
MB_ICONINFORMATION = 0x40
MB_ICONERROR = 0x10
IDYES = 6


def msgbox(text, title=APP_NAME, flags=MB_ICONINFORMATION):
    try:
        return user32.MessageBoxW(0, text, title, flags)
    except Exception:
        return 0


def is_silent():
    return "--silent" in [a.lower() for a in sys.argv[1:]]


def find_install_dir():
    # 1) реестр
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_SUBKEY)
        try:
            loc, _ = winreg.QueryValueEx(key, "InstallLocation")
        finally:
            winreg.CloseKey(key)
        p = Path(loc) if loc else None
        if p and p.exists():
            return p
    except Exception:
        pass
    # 2) путь по умолчанию
    if INSTALL_DEFAULT.exists():
        return INSTALL_DEFAULT
    # 3) рядом с собой (если запущен из папки установки)
    try:
        here = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
        if (here / EXE_NAME).exists():
            return here
    except Exception:
        pass
    return INSTALL_DEFAULT


def process_running(image_name):
    try:
        out = subprocess.check_output(
            ["tasklist", "/FI", f"IMAGENAME eq {image_name}"],
            stderr=subprocess.DEVNULL, creationflags=0x08000000,
        )
        return image_name.lower().encode() in out.lower()
    except Exception:
        return False


def kill_process(image_name):
    try:
        subprocess.run(["taskkill", "/F", "/IM", image_name],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       creationflags=0x08000000, timeout=10)
    except Exception:
        pass


def remove_shortcuts():
    try:
        lnk = DESKTOP / f"{APP_NAME}.lnk"
        if lnk.exists():
            lnk.unlink()
    except Exception:
        pass
    try:
        if START_MENU_DIR.exists():
            shutil.rmtree(START_MENU_DIR, ignore_errors=True)
    except Exception:
        pass


def remove_registry():
    try:
        import winreg
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, REG_SUBKEY)
        except FileNotFoundError:
            pass
    except Exception:
        pass
    # fallback через reg.exe
    try:
        subprocess.run(["reg", "delete", f"HKCU\\{REG_SUBKEY}", "/f"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       creationflags=0x08000000, timeout=10)
    except Exception:
        pass


def remove_files(install_dir, keep_self=True):
    self_exe = None
    if getattr(sys, "frozen", False):
        self_exe = Path(sys.executable).resolve()
    else:
        self_exe = Path(__file__).resolve()

    for name in FILES_TO_REMOVE:
        p = install_dir / name
        try:
            if not p.exists():
                continue
            if keep_self and self_exe is not None and p.resolve() == self_exe:
                continue
            p.unlink()
        except Exception:
            pass

    # прочие файлы в папке (конфиги/логи/иконки)
    try:
        for p in list(install_dir.iterdir()):
            try:
                if self_exe is not None and keep_self and p.resolve() == self_exe:
                    continue
                if p.is_dir():
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    p.unlink()
            except Exception:
                pass
    except Exception:
        pass


def schedule_rmdir(install_dir):
    try:
        subprocess.Popen(
            f'cmd /c ping -n 3 127.0.0.1 >nul & rmdir /S /Q "{install_dir}"',
            shell=True, creationflags=0x08000000,
        )
    except Exception:
        pass


def self_delete_and_cleanup(install_dir):
    """Мы запущены из TEMP-копии. Удаляем оригинал, папку и себя."""
    remove_files(install_dir, keep_self=False)
    try:
        install_dir.rmdir()
    except Exception:
        schedule_rmdir(install_dir)

    # удалить себя из TEMP через bat
    try:
        me = Path(sys.executable).resolve()
        bat = me.with_suffix(".bat")
        bat.write_text(
            '@echo off\r\n'
            'ping -n 2 127.0.0.1 >nul\r\n'
            f'del /f /q "{me}"\r\n'
            'del /f /q "%~f0"\r\n',
            encoding="ascii", errors="ignore",
        )
        subprocess.Popen(f'cmd /c "{bat}"', shell=True,
                         creationflags=0x08000000)
    except Exception:
        pass


def run():
    silent = is_silent()

    # ---------- уже в TEMP-режиме ----------
    if "--from-temp" in sys.argv:
        try:
            idx = sys.argv.index("--from-temp")
            target = Path(sys.argv[idx + 1])
        except Exception:
            target = find_install_dir()
        self_delete_and_cleanup(target)
        return 0

    install_dir = find_install_dir()

    if not install_dir.exists():
        if not silent:
            msgbox(f"{APP_NAME} не найдено в:\n{install_dir}", APP_NAME, MB_ICONERROR)
        return 0

    # ---------- подтверждение ----------
    if not silent:
        r = msgbox(
            f"Удалить {APP_NAME}?\n\n"
            f"Папка: {install_dir}\n"
            f"Будут удалены файлы, ярлыки и запись в «Установка и удаление программ».",
            APP_NAME, MB_YESNO | MB_ICONQUESTION,
        )
        if r != IDYES:
            return 0

    # ---------- закрыть процесс ----------
    if process_running(EXE_NAME):
        kill_process(EXE_NAME)
        time.sleep(0.6)

    # ---------- если запущен из папки установки → копия в TEMP ----------
    if getattr(sys, "frozen", False):
        me = Path(sys.executable).resolve()
        try:
            in_install = me.parent.resolve() == install_dir.resolve()
        except Exception:
            in_install = False
        if in_install:
            try:
                tmp = Path(os.environ.get("TEMP", ".")) / "kin1_uninstaller_tmp.exe"
                shutil.copy2(me, tmp)
                subprocess.Popen(
                    [str(tmp), "--from-temp", str(install_dir)],
                    creationflags=0x08000000,
                )
                return 0
            except Exception:
                # fallback — удалим что сможем и попросим закрыть окно
                pass

    # ---------- файлы / ярлыки / реестр ----------
    remove_shortcuts()
    remove_registry()
    remove_files(install_dir, keep_self=True)

    # папка целиком (кроме нашего exe/.py)
    try:
        install_dir.rmdir()
    except Exception:
        schedule_rmdir(install_dir)

    if not silent:
        msgbox(f"{APP_NAME} удалён.", APP_NAME, MB_ICONINFORMATION)
    return 0


def main():
    try:
        rc = run()
    except Exception:
        import traceback
        try:
            tb = traceback.format_exc()
            if not is_silent():
                msgbox(f"Ошибка удаления:\n\n{tb[-900:]}", APP_NAME, MB_ICONERROR)
        except Exception:
            pass
        rc = 1
    sys.exit(rc)


if __name__ == "__main__":
    main()