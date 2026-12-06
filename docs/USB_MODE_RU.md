# USB: слово USBMODE по адресу 0x800021A8

Дата: 6 декабря 2026 года. Продолжение [OTG status/control](USB_OTGSC_RU.md).

## Наблюдение

Предыдущий полный профиль (`analysis/usb-otgsc-reset-reads.json`) остановился на
записи **`0x1A` в `0x800021A8`** через `HAL_hsusb_Write32`, PC `0x01B0870C`.
Пассивная копия стека в точке остановки дала цепочку вызовов (символы прошивки):

```
hsu_conf_sel_stack_utils_setup_stack → jstart_stack → os_hw_init
→ hsu_os_core_hw_init → add_generic_controller → jdriver_attach
→ jdriver_controller_attach → tdi_4x_otg_attach → register_ocd
→ ocd_set_mode → reset_controller (0x00F9A00E) → os_bus_space_write_4
```

Оригинальный `reset_controller`:

1. пишет `2` в `+0x140` и опрашивает бит 1 до сброса (уже смоделировано в
   [сбросе контроллера](USB_CONTROLLER_RESET_RU.md));
2. пишет в `+0x1A8` значение `mode | 0x18`; аргумент `mode` приходит из
   `ocd_set_mode`, в прогоне он равен 2;
3. если поле `[ctx+0x3C]` ненулевое, делает RMW `+0x184 |= 1 << 24`;
4. читает ULPI-регистр `0x31` и записывает его обратно с `| 0xC`.

**Вывод по совпадению интерфейса:** имя драйвера `tdi_4x_otg` указывает на
ядро TransDimension/ChipIdea. В этой раскладке `+0x1A8` — USBMODE:
CM[1:0] (0 idle, 2 device, 3 host), ES — бит 2, SLOM — 3, SDIS — 4, VBPS — 5.
`0x1A` = device + SLOM + SDIS, что совпадает с `mode | 0x18` в коде.
Раскладка та же, что использована для OTGSC (`+0x1A4`).

**Не установлено:** reset value USBMODE у MSM6290 и наличие других битов.

## Модель

`--usb-mode-register` (PowerShell `-UsbModeRegister`) требует `--usb-controller`.

- Начального значения нет: чтение до первой записи гостем — `UnsupportedRegister`.
- Принимаются только записи в пределах битов `0x3F` с CM = idle/device/host;
  остальное отклоняется без изменения состояния.
- Записанное слово читается обратно; переключение режима, device/host-движок
  и USB-трафик не моделируются.

`usb_controller.mode_register` содержит слово, режим и журнал записей.

## Полный прогон

`analysis/usb-mode-device.json` (профиль Кодекса плюс `usb_mode_register=True`):
**89 154 984 инструкции**, USBMODE записан один раз (`0x1A`, device), чтений нет.
`guest_diagnostics` пуст, 2668 видеопакетов, экран прежний.

Новая остановка: **чтение `0x80002184`** (PORTSC) через маскированный
`HAL_hsusb_Read32`, PC `0x01B0871E`, маска `r2 = 0x00800000` (бит 23, в общей
раскладке PHCD — PHY low-power clock disable), `r7 = 0x31`. Это проверка
состояния PHY перед ULPI-чтением регистра `0x31` из шага 4. Следующий шаг —
разобрать этот путь и решить, моделировать ли PORTSC целиком или только
проверенные биты.
