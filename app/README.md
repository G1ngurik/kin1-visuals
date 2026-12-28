# Исходники KIN1 Visuals 0.8.4

Приложение собирается с вложенными `kin1_relay.exe` и `kin1_relay.json`.

1. Установите Python 3.10+, PyQt6 и PyInstaller.
2. Заполните `kin1_relay.json` только локально, если нужен Discord-бот. Не публикуйте токен.
3. Запустите `build_setup.bat` для portable exe и установщика или `build.bat` для portable exe.

В готовом приложении можно положить свой `kin1_relay.json` рядом с exe — он имеет приоритет над встроенным шаблоном. Данные приложения хранятся в `%LOCALAPPDATA%\KIN1 Visuals`.
