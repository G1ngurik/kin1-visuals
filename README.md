# KIN1 Visuals 0.8.1 — сайт и релиз

Официальная страница: **https://g1ngurik.github.io/kin1-visuals/**

## Что здесь

- `index.html`, `css/`, `js/`, `assets/` — статический сайт (зимнее издание 0.8.1):
  возможности, что нового в 0.8.1, галерея, загрузки, помощь и FAQ.
- `assets/fonts/` — самохостящиеся шрифты Manrope и Unbounded (кириллица + латиница).
- `assets/screens/` — скриншоты приложения в WebP.
- `.nojekyll`, `robots.txt`, `sitemap.xml`, `404.html` — служебные файлы GitHub Pages.

Сайт не требует сборки и зависимостей: обычные HTML/CSS/JS.

## Скачать

Все файлы — в разделе **Releases**, тег `v0.8.1`:
https://github.com/G1ngurik/kin1-visuals/releases/latest

- `KIN1_Visuals_Setup_0.8.1.exe` — установщик (рекомендуется)
- `kin1_visuals_0.8.1_portable.exe` — portable-версия
- `kin1_relay_bundle_0.8.1.zip` — набор для релея (exe, bat, конфиг, инструкция, иконка бота)
- `kin1_relay_0.8.1.exe` — релей отдельно
- `KIN1_Visuals_Uninstall.exe` — деинсталлятор
- `kin1_bot_icon.png` — иконка Discord-бота (512×512)
- `KIN1_RELAY_README.md` — инструкция по релею и Discord-боту
- `kin1_source_0.8.1.zip` — исходники приложения и релея

SHA-256 всех файлов опубликованы на сайте в блоке «Контрольные суммы SHA-256».

## Обновление сайта вручную

```
git add .
git commit -m "site: ..."
git push origin main
```

GitHub Pages публикует ветку `main` из корня репозитория автоматически.

## Важно

KIN1 Visuals — сторонний проект, не связанный с Valve и Discord.
Использование визуалов может нарушать правила игры.
