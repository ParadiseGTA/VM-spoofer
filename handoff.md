# HANDOFF — hwsmbios / HWID spoof

_Обновляется каждые 10 сообщений. Последнее обновление: 29.10.2026 04:27 (сессия 2, сборка v2 + диагностика)._ 

## ГЛАВНОЕ СЕЙЧАС

- Рабочая папка агента ОДНА: `G:\VM HWID`. Писать только сюда. Не разносить по `C:\Users\Public` и прочему.
- Новый драйвер с диагностикой лежит: `G:\VM HWID\bench\hwsmbios.sys` — **15872 байт, 29.10.2026 4:24:19**.
- В госте этот же файл виден как `Z:\VM HWID\bench\hwsmbios.sys`.
- В госте сейчас в `C:\Windows\System32\drivers\hwsmbios.sys` **старый** бинарь: **12680 байт, 29.10.2026 4:23:47**.
- Отсюда пустые `BiosKeyOpen` / `BiosWrites`: новый драйвер ни разу не встал, `sc start` поднимал старое.

## КАК СТАВИТЬ (гость)







Контроль: `Length : 15872` = новый встал. `12680` = опять старый, копирование провалилось.

## ЧТЕНИЕ РЕЗУЛЬТАТА

- `BiosKeyOpen : 1` + `BiosWrites : 5` -> BIOS-ключ писался всегда, читали не туда. Закрыто.
- `BiosKeyOpen : 0` или `BiosWrites : 0` -> причина найдена, чинить доступ: `ZwCreateKey` вместо `ZwOpenKey`, либо `KEY_ALL_ACCESS | KEY_WOW64_64KEY`.

## ГРАБЛИ ЭТОЙ СЕССИИ

- `C:\Users\Public` на хосте и госте - РАЗНЫЕ папки. Через него не передать.
- `G:` в госте НЕ существует. Гость видит только `Z:`.
- `Copy-Item` падал дважды (`PathNotFound`, `DriveNotFound`), `sc start` каждый раз поднимал старый бинарь. Всегда проверять `Length` ПОСЛЕ копирования и ДО `sc start`.
- `Set-Content -Encoding UTF8` в PowerShell 5.1 добавляет BOM и один раз уже побил этот файл. Писать только `[IO.File]::WriteAllText($p,$t,(New-Object Text.UTF8Encoding($false)))` или инструментом write.
- Перед любой правкой этого файла — бэкап `Copy-Item handoff.md handoff.backup-yyyyMMdd-HHmmss.md`.
- Файл читать и писать по полному пути `G:\VM HWID\handoff.md`; относительные пути из воркспейса сюда не ведут.

## ЧТО В СБОРКЕ v2 (собрано с хоста, cl.exe + link.exe, WDK 10.0.28000.0 km + 10.0.26100.0 shared)

1. `g_BiosKeyOpen` / `g_BiosWrites` - статус `ZwOpenKey` и счётчик успешных `ZwSetValueKey` пишутся в `Parameters`.
2. `g_BoardProduct` + чтение `SmbiosBoardProduct` (бит 32 в `Flags`) - `BaseBoardProduct` больше не дублирует manufacturer; фолбэк на `SmbiosBoard` сохранён.
3. `if (g_Flags == 0) return 0;` вырезан из `HwsPatchFirmware` - сканирует всегда, пустые поля пропускает.

Сборка: 4 варнинга (C4101 x2, C4996 x2), ошибок нет. Линковка: `/SUBSYSTEM:NATIVE /DRIVER /ENTRY:DriverEntry /MACHINE:X64`.

## СТАРЫЕ ЗАМЕТКИ (сессия 1, оставлены для истории)

## Где что лежит

| Что | Путь (хост, Windows) | Путь (гость) |
|---|---|---|
| Рабочая папка агента | `G:\VM HWID` (единственная, писать только сюда) | `Z:\VM HWID` |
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
- **Сессия 2 (29.10, 04:00–04:37)** — пересобрана v2 с диагностикой (`cl`+`link` вручную, WDK 28000 km / 26100 shared), бинарь `G:\VM HWID\bench\hwsmbios.sys` = 15 872 байта, 04:24:19. Провал доставки в гостя дважды: сначала через `C:\Users\Public` (на хосте и госте это разные папки), потом через `G:` (в госте такой буквы нет). Итог: в госте остался старый 12 680-байтный драйвер, `sc start` поднимал его, поэтому `BiosKeyOpen`/`BiosWrites` пустые — это не баг кода, а несостоявшаяся подмена файла. Установлено правило: единственная рабочая папка агента `G:\VM HWID`, гость забирает через `Z:\VM HWID\bench`. Файл handoff.md один раз побит BOM-записью, восстановлен из бэкапа; теперь бэкап перед каждой правкой.

