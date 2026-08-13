# Просмотр секретов Vault

Эти команды предназначены только для локального оператора Vault. Они используют
зашифрованный bootstrap-файл и обходят ограниченную AppRole backend. Не запускайте
их во время записи экрана и не сохраняйте открытый вывод в журналы.

## Список путей и полей без значений

```powershell
Set-Location C:\Users\X\Diplom; node.exe .\vault\show-all-secrets.mjs
```

Команда показывает все пути KV v2, версии и имена полей, но скрывает значения.

## Все секреты в расшифрованном виде

```powershell
Set-Location C:\Users\X\Diplom; node.exe .\vault\show-all-secrets.mjs --show-values
```

Vault расшифровывает значения внутри доверенного процесса после успешной
авторизации. Значения будут напечатаны в терминале открытым текстом.

## Зашифрованное представление в storage

Vault не предоставляет через API отдельный «зашифрованный пароль»: он шифрует
целые storage-записи barrier-ключом. Текущий проект использует file storage в
`C:\Users\X\Diplom\vault\data`. Для чтения ciphertext-файлов без их изменения:

```powershell
Set-Location C:\Users\X\Diplom; Get-ChildItem -LiteralPath .\vault\data\logical -Recurse -File | ForEach-Object { Write-Output "===== $($_.FullName) ====="; Get-Content -LiteralPath $_.FullName -Raw }
```

Полученные записи нельзя напрямую сопоставить с отдельными паролями и нельзя
использовать для входа. Не редактируйте и не удаляйте файлы `vault\data`: это
может повредить всё хранилище.
