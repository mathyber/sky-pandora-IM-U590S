# USB: второе ядро — EHCI host, сброс и запуск

Дата: 6 декабря 2026 года. Продолжение [статуса PORTSC](USB_PORTSC_STATUS_RU.md).
Цепочки вызовов сняты [живым окном](LIVE_VIEWER_RU.md) и его наблюдателем.

## Наблюдение: кто подключает второе ядро

Прогон остановился на байтовом чтении `0x80003100` (`HAL_hsusb_Read8`).
Цепочка: `hsu_os_core_hw_init → add_generic_controller → jdriver_attach
→ ehci_local_attach → ehci_init`. Второе ядро (база `0x80003000`) подключает
**EHCI host-драйвер**, а не DCD.

**Вывод:** CAPLENGTH `0x40` согласован с уже наблюдавшимися записями самой
прошивки. При нём `+0x140` и `+0x184` — USBCMD и PORTSC, как у первого ядра.
Тогда ранняя запись `0xC1000000` в PORTSC означает PTS = 3
(serial / Full-Speed трансивер) и PFSC (принудительный Full Speed).
**Не установлено,** что подключено к этому host-порту на IM-U590S.

## Последовательность, пройденная по коду

| шаг | функция | доступ |
|---|---|---|
| 1 | `ehci_init` | CAPLENGTH, HCIVERSION, HCSPARAMS (`+0x100/0x102/0x104`) |
| 2 | `ehci_init+0x23E` | чтение USBCMD: биты 3:2 (Frame List Size) |
| 3 | `ehci_reset` (`0x019238F4`) | USBCMD = 0, затем 2 (HCRESET), до 100 опросов бита 1, иначе ошибка `0xD` |
| 4 | `ehci_enable` (`0x0192397A`) | HCCPARAMS (`+0x108`), бит 0 → CTRLDSSEGMENT |
| 5 | | USBMODE (`+0x1A8`) = `0x13` (host + SDIS) |
| 6 | | PERIODICLISTBASE (`+0x154`), ASYNCLISTADDR (`+0x158`) = адрес QH с битами типа |
| 7 | | USBCMD = `(USBCMD & 0xC) \| … \| 0x31` → `0x20031`, затем ещё бит 27 → `0x08020031` |
| 8 | | CONFIGFLAG (`+0x180`) = 1 |
| 9 | | до 100 опросов USBSTS (`+0x144`) до сброса бита 12 (HCHalted), иначе ошибка `0xD` |
| 10 | | USBINTR (`+0x148`) = `0x3F` |

## Модель и гипотезы

Все опции выключены по умолчанию. Профиль `full-boot` в
`emulator/profiles.py` их включает.

- `--usb2-cap OFFSET=VALUE` (PowerShell `-Usb2Cap`) — capability-поля второго ядра,
  только через проверенные HAL Read8/16/32.
  **Предположение:** CAPLENGTH `0x40`, HCIVERSION `0x0100`, HCSPARAMS
  `0x00010011` — те же значения, что Кодекс выбрал для первого ядра
  ([CAPLENGTH](USB_CAPABILITY_HEADER_RU.md), [HCIVERSION](USB_HCIVERSION_RU.md),
  [HCSPARAMS](USB_HCSPARAMS_RU.md)). Это та же IP-семья в том же чипе,
  но независимо для второго ядра значения не проверены.
  **Предположение:** HCCPARAMS `0x6` (как в
  [NXP UM10362](https://www.nxp.com/docs/en/user-guide/UM10362.pdf)).
  Код использует только бит 0; `0` — 32-битная адресация, естественная для ARM926.
- `--usb2-controller-reset` — протокол `ehci_reset`: запись 0 останавливает,
  запись 2 подтверждается после одного опроса «занят», после чего слово равно 0.
  Это та же гипотеза времени, что и для [сброса первого ядра](USB_CONTROLLER_RESET_RU.md).
  Обычное HAL-чтение USBCMD разрешено только при включённом EHCI-пути.
- `--usb2-host-operational` — сохраняемые регистры host-режима:
  - USBCMD с битами RS, FLS, PSE, ASE, ASP/ASPE, ITC и бит 27 прошивки;
    IAA и reset отдельно не принимаются;
  - USBINTR `0x3F`, CONFIGFLAG, USBMODE;
  - базы списков: зарезервированные младшие биты не сохраняются, как в EHCI.

  **Вывод по семантике EHCI:** USBSTS отдаёт только HCHalted = `!RS`, сразу.
  Это внутренняя логика контроллера, а не внешнее событие. Выполнение расписаний,
  FRINDEX, движок порта, события и USB IRQ не моделируются.

## Полный прогон

**91 274 204 инструкции** — почти на 900 тысяч больше. Записи USBCMD
`[0, 2, 0x20031, 0x08020031]`, HCHalted прочитан один раз (0). Обе USB-подсистемы
пройдены. `guest_diagnostics` пуст, 2668 видеопакетов, экран прежний.

## Следующая остановка: аудио-вокодер

Запись `0x1001` в `0x80000A38` в `voc_state_disable_clocks`. Модель
[ARM-записей QDSP](QDSP_ARM_CONTROL_RU.md) эту запись не знает.
Цепочка:

```
voc_task → voc_state_control → voc_state_error_recovery
→ voc_state_shutdown_due_to_error → voc_state_shutdown → voc_state_disable_clocks
```

**Наблюдение:** задача вокодера ушла в восстановление после ошибки.
**Предположение:** причина — DSP-образ не исполняется (QDSP не эмулируется),
и вокодер не дождался ответа. Следующий шаг — найти, какую проверку
`voc_state_control` считает ошибкой.

Продолжение: [вокодер без DSP](VOCODER_NO_DSP_RU.md).
