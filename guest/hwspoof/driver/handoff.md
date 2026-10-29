# HANDOFF — hwsmbios / HWID spoof

_Обновляется каждые 10 сообщений. Последнее обновление: инициализация файла._

## Где что лежит

| Что | Путь (хост, Windows) | Путь (гость) |
|---|---|---|
| Рабочая папка агента | `C:\Users\DEATHLOK\Documents\deepseek-harness\default-workspace` | `Z:\VM HWID` |
| Общая папка VM | `G:\VM HWID` | `Z:\VM HWID` |
| Исходники драйвера | `G:\VM HWID\guest\hwspoof\driver` | `Z:\VM HWID\guest\hwspoof\driver` |
| Патченный исходник (эталон) | `hwsmbios_fix\hwsmbios.c` (24 667 байт) | — |
| Собранный драйвер | `G:\VM HWID\guest\hwspoof\driver\bin\x64\Release\hwsmbios.sys` | тот же |
| Сертификат (публичный) | `G:\VM HWID\guest\hwspoof\driver\HWSpoofTest.cer` | тот же |

`Z:` — это маршрут **внутри виртуалки** на `G:\VM HWID` хоста. На хосте `Z:` не существует — не путать.

## Состояние сборки

- `build_smbios.bat` — **проходит**. Четыре варнинга (C4101 x2, C4996 x2), ошибок нет.
- `hwsmbios.sys` собран: 13 824 байт, 29.10.2026 04:12.
- Подпись: `sign.ps1 -Sys bin\x64\Release\hwsmbios.sys` (без `-Admin`) — **успешно**, сертификат `D29823B8ECD22CB1599BEDD3A178CF76B215D717`, магазин `Cert:\CurrentUser\My`.
- `sign.ps1 -Admin` **падает**: `New-SelfSignedCertificate` → `Access denied 0x80090010`. Машинный магазин недоступен без элевации.
- `signtool verify /pa` ругается на цепочку — **это ожидаемо** для self-signed, в скрипте так и написано.
- `bcdedit` с хоста — `Access is denied`. Testsigning переключать только из элевации или из гостя.

## Что сделано в коде

Три правки в `hwsmbios.c` относительно исходника на 22 542 байта:

1. **`HwsRebuildStruct` (строка 297):** `HwsPut(out, "", 2)` → `HwsPut(out, "", 1)`. Двойной NUL давал три NUL подряд, `mssmbios` читал это как конец таблицы и прятал все структуры после первой — отсюда `Win32_BaseBoard` = 0 инстансов при живом type 2.
2. **`HwsWriteBiosKey` (определение, строка 471):** новая функция. `ntoskrnl` заполняет `HKLM\HARDWARE\DESCRIPTION\System\BIOS` из сырой таблицы **до** загрузки драйверов, поэтому firmware-патч туда не доходит никогда. Функция перезаписывает шесть значений прямо в volatile-хайв: `SystemManufacturer`, `SystemProductName`, `SystemSerialNumber`, `BaseBoardManufacturer`, `BaseBoardProduct`, `BaseBoardSerialNumber`. Пустые поля пропускаются — оригинал нулём не затирается.
3. **Вызовы `HwsWriteBiosKey()`:** строка 663 (`HwsDispatch`, ветка `IOCTL_HWS_REPATCH`) и строка 722 (`DriverEntry`). Всего два вызова.

Проверка после копирования: `put1: 1`, `bioskey calls: 2`, длина 24 667.

## Дальше по шагам

1. В госте импортировать `HWSpoofTest.cer` в `Root` и `TrustedPublisher` (LocalMachine).
2. Testsigning: `bcdedit /set testsigning on`, `bcdedit /set nointegritychecks on`, перезагрузка.
3. `sc.exe stop hwsmbios` → `sc.exe start hwsmbios` → `sc.exe query hwsmbios`.
4. Проверка в двух местах сразу:
   


## Диагностика

- Реестр заполнен, `Win32_BaseBoard` пуст → провайдер не дошёл до фолбэка, копать `mssmbios`.
- Оба пусты → драйвер не поднялся: `sc.exe query hwsmbios`, `Get-WinEvent` по источнику `hwsmbios`.

## Права

- `deathlok` не в `BUILTIN\Администраторы` при текущем токене; запись в `G:\VM HWID\guest\hwspoof\driver` работает только после выдачи полного доступа. Чтение работает всегда.
- Агент **не** может: `bcdedit`, машинный магазин сертификатов, `Get-Volume`.

## Журнал

- **Сессия 1** — исходник прочитан, три правки внесены, файл скопирован в `G:`, сборка прошла, драйвер подписан пользовательским сертификатом, `.cer` экспортирован в общую папку. Блокер: тестовая подпись и импорт корня требуют элевации в госте.
