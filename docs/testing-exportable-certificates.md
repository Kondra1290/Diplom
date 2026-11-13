# Экспортируемые сертификаты для API-тестирования

Для локальных Postman-тестов предусмотрен отдельный скрытый класс клиентских
сертификатов `testing`. Он не заменяет штатные программные сертификаты с
неэкспортируемым TPM-ключом и аппаратные токены.

Основные ограничения:

- допускается ровно один действующий testing-сертификат на пользователя;
- testing-сертификаты выпускаются отдельным `Password Manager Testing CA`;
- публичные сертификаты находятся только в `backend/certs/testing` и не входят
  в реестр, который возвращает административная консоль;
- PFX не импортируются в Windows Certificate Store, поэтому браузер не
  предлагает их при открытии `https://diplom.demo.test:5173/`;
- имена файлов, PFX friendly name и `OU` содержат слово `testing`;
- открытые PEM-ключи пользователей и закрытый ключ Testing CA удаляются после
  формирования PFX.

Локальные файлы:

- `backend/certs/testing/admin1-testing.pfx`;
- `backend/certs/testing/approver1-testing.pfx`;
- `backend/certs/testing/petrov-testing.pfx`.

Пароль всех трёх PFX для учебного стенда: `12345678`.

Повторный выпуск полного набора:

```powershell
Set-Location C:\Users\X\Diplom
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\operations\create-testing-client-certificates.ps1 -Renew
```

При перевыпуске создаётся новый одноразовый Testing CA, обновляется объединённый
trust bundle и заменяются все существующие testing-сертификаты. После этого
backend требуется перезапустить от имени владельца защищённых runtime-ключей.

В Postman для `diplom.demo.test:3000` в каждый момент настраивается один нужный PFX.
Postman не следует запускать с импортом этих PFX в системное хранилище Windows.
