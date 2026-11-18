# Блок-схемы процессов Lightweight PAM

Схемы оформлены как схемы работы системы по ГОСТ 19.701-90 с учётом
рекомендаций ГОСТ 19.002-80 и ГОСТ 19.003-80.

## Правила оформления

- основной поток направлен сверху вниз;
- альтернативная ветвь решения отводится вправо;
- операции показаны прямоугольниками, условия — ромбами, ввод и вывод —
  параллелограммами, отдельно описанные процессы — символами
  предопределённого процесса;
- одинаковые символы имеют одинаковое оформление;
- элементы и интервалы между ними уменьшены до размера, при котором текст
  остаётся читаемым;
- соединительные линии состоят из горизонтальных и вертикальных участков;
- поле подписи каждой стрелки пустое;
- обозначения `Да` и `Нет` выполнены отдельными текстовыми элементами рядом с
  выходами решений;
- каждая схема имеет одно начало и один общий конец.

## Актуальные схемы для НИР3

1. `1.drawio` — аутентификация пользователя через доверенное рабочее место и
   пользовательский сертификат.
2. `implemented-functionality/30-user-creation-and-resource-assignment.drawio`
   — создание пользователя и назначение ресурсов.
3. `implemented-functionality/31-protected-resource-registration.drawio` —
   регистрация защищённого ресурса.
4. `08-credential-rotation.drawio` — ротация управляемых учётных данных.
5. `09-hardware-token-enrollment.drawio` — регистрация аппаратного токена.
6. `implemented-functionality/38-audit-event-and-integrity.drawio` — запись
   события, хеш-цепочка и внешняя контрольная точка аудита.
7. `implemented-functionality/36-approver-decision.drawio` — решение отдельного
   согласующего.
8. `10.drawio` — регистрация доверенного рабочего места.
9. `implemented-functionality/37-fail-closed-access-creation.drawio` — создание
   доступа без согласования с безопасным отказом.
10. `5.drawio` — доступ с согласованием и жизненный цикл одноразового
    разрешения.

## Дополнительные актуализированные схемы

- `7.drawio` — повторная проверка и прекращение сессии;
- `11a-software-certificate-issuance.drawio` — выпуск неэкспортируемого
  TPM-защищённого программного сертификата;
- `implemented-functionality/33-software-certificate-state-change.drawio` —
  согласованное изменение состояния программного сертификата;
- `implemented-functionality/35-hardware-token-lifecycle.drawio` — жизненный
  цикл аппаратного токена;
- `13-protected-approval-policy-change.drawio` — изменение политики
  обязательного согласования;
- `implemented-functionality/39-system-startup-and-readiness.drawio` — запуск и
  проверка готовности комплекса.

## Устаревшие варианты

Короткие числовые и именованные копии старых редакций не являются источником
для НИР3, если процесс представлен в `implemented-functionality`. В частности,
не следует использовать `3.drawio`, `4.drawio`, `6.drawio`, `8.drawio`,
`9.drawio`, `10-enrollment-agent-installation.drawio`,
`11b-software-certificate-status.drawio`, `12-audit-event-recording.drawio`,
`14-token-setup-new-computer.drawio` и `15-hardware-token-lifecycle.drawio`.

Файлы в `plantuml` являются альтернативными версиями старого набора и должны
синхронизироваться только после утверждения логики актуальных `.drawio`-схем.

## Повторная генерация

Актуализированные компактные схемы можно повторно сформировать командой:

```powershell
python docs/схемы/update_compact_current_diagrams.py
```

Для создания PNG-предпросмотров следует указать каталог:

```powershell
python docs/схемы/update_compact_current_diagrams.py `
  --preview-dir outputs/scheme-preview-current
```
