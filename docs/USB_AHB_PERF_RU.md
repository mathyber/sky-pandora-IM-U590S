# USB: настройки шины AHB в enable_perf_boost

Дата: 6 декабря 2026 года. Продолжение [порта второго ядра](USB_SECOND_PORT_RU.md).

## Наблюдение

`hsu_conf_sel_stack_utils_setup_stack` вызывает
`hsu_conf_sel_stack_utils_enable_perf_boost` (`0x0182F9BC`). Тот делает шесть
HAL-вызовов для ядра 0. Реализации `*Impl2r8` выбираются по таблице ревизии ядра:

| вызов | аргумент | реализация | доступ |
|---|---|---|---|
| SetXtorBypass | 0 | ClearBits32 | `+0x98` бит 0 |
| SetPostedWrites | 1 | по таблице | в прогоне записи не было |
| SetGrantStolen | 0 | ClearBits32 | `+0x98` бит 1 |
| SetHprotMode | 2 | ClearAndSetBits32 | `+0x98` биты 3:2 |
| SetAhbBurstMode | 0 | ClearAndSetBits32 | `+0x90` биты 2:0 |
| SetTxBufCollisionMode | 1 | по таблице (`Impl2r10` пишет `+0x9C` бит 5) | в прогоне записи не было |

**Вывод по совпадению смещений:** в Linux-заголовке MSM `msm_hsusb_hw.h`
`+0x90` — `USB_AHBBURST`, а `+0x98` — `USB_AHBMODE`. Это vendor-настройки
AHB-шины ядра Qualcomm, а не поля EHCI. Названия полей взяты из имён
HAL-функций в самой прошивке.

## Модель

`--usb-ahb-config OFFSET=VALUE` (PowerShell `-UsbAhbConfig`), только для
`+0x90/+0x98/+0x9C`.

- Чтение разрешено только из трёх проверенных RMW-helper'ов: SetBits32,
  ClearBits32 и ClearAndSetBits32. Запись — только из них же.
- Запись может менять лишь биты известных полей. Изменение других битов
  останавливает прогон.
- Влияние на тайминги шины не моделируется.

**Предположение:** начальные значения всех трёх слов — `0`. С телефона они
не получены. Остальные биты сохраняются такими, какие есть.

## Полный прогон

**94 435 613 инструкций** — на 1,25 миллиона больше. `+0x98`: `0 → 0 → 0 → 8`
(HprotMode = 2), `+0x90`: `0 → 0`. `guest_diagnostics` пуст, 2668 видеопакетов.

## Следующая остановка

USB-задача `hsu_al_task_main` по таймеру `hsu_os_bus_lpm_entry_timer_cb_qed`
вызывает `hsu_os_bus_enter_lpm` (вход в режим пониженного потребления).
Она читает PORTSC первого ядра masked-reader'ом с маской **`0xC00`**:
биты 11:10, поле LS (линейное состояние D+/D−) в раскладке ChipIdea.
Модель [PORTSC](USB_PORTSC_STATUS_RU.md) пока отдаёт через этот reader
только управляющие поля.

Продолжение: [вход в LPM](USB_LPM_RU.md).
