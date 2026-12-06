# USB: ID-регистр HWDEVICE и число endpoints device-контроллера

Дата: 6 декабря 2026 года. Продолжение [пустого слота SDCC](SDCC_NO_CARD_RU.md).

## Наблюдение

После опроса SD-слота прогон остановился на чтении **`0x8000200C`**
(виртуально `0xFAD0200C`) обычным `HAL_hsusb_Read32`, PC `0x01B086D6`.

Пассивная копия стека дала цепочку:

```
hsu_conf_sel_stack_utils_setup_stack → jstart_stack → os_hw_init
→ hsu_os_core_hw_init → add_generic_controller → tdi_4x_otg_attach
→ add_generic_controller_ex → jdriver_attach → jdriver_controller_attach
→ tdi_4x_attach (0x015B4ED8) → os_bus_space_read_4
```

`tdi_4x_attach` — attach device-контроллера (DCD) стека Jungo. Обёртка
`os_bus_space_read_4` прибавляет к смещению базу ресурса; здесь база 0,
смещение `0x0C`. Оригинальный код `0x015B50CA–0x015B50D8`:

```
v = read(+0x0C); endpoints = ((v >> 1) & 0x1F) * 2; ctx[9] = endpoints
```

Число затем печатается строкой
`DCD: Controller attached, available endpoints %d`. Его использует
`init_endpoints` (`0x015B4CDE`): там выделяется `endpoints × 64` байт
под очереди. Верхнего предела и проверки бита 0 в этом пути нет.

**Вывод по совпадению раскладки:** в ID-регистрах ядра ChipIdea, которое
используется в MSM, `+0x00C` — HWDEVICE: бит 0 DC (device capable), биты 5:1 —
DEVEP (число пар endpoints). Это же смещение и поле — `USB_HWDEVICE` в
Linux-заголовке MSM `msm_hsusb_hw.h`. Извлечение битов 5:1 в прошивке
совпадает с этим полем.

## Явная гипотеза

`--usb-hwdevice-word WORD` (PowerShell `-UsbHwdeviceWord`) требует
`--usb-controller`. Принимаются значения `0..0x3F`.

**Предположение:** выбрано `0x21`, то есть DC = 1 и DEVEP = 16
(драйвер насчитает 32 endpoint). Это типичная конфигурация родственных
ядер MSM. С этого телефона значение **не получено**: другое число DEVEP
изменит только размер структур и число endpoints, доступных стеку.

Модель возвращает слово только при 32-битном чтении `+0x00C` через
проверенный HAL. Запись и другие ID-регистры не поддержаны.
`usb_controller.hwdevice` хранит слово, число чтений и разобранные поля.

## Полный прогон

`analysis/usb-hwdevice.json` (скрипт `analysis/probe-usb-hwdevice.py`):
**90 236 683 инструкции**. HWDEVICE прочитан один раз, `init_endpoints`
пройден. Затем прошивка снова пишет в OTGSC (снимает флаги `0x7F0000`
и ставит разрешения IRQ до `0x3F001120`) и в USBINTR (`0x4`).

## Следующая остановка

Обычный `HAL_hsusb_Read32` читает **`0x80002184`** (PORTSC) целиком.
Сейчас модель отдаёт только управляющие поля и только через masked reader
(см. [USBMODE/PORTSC](USB_MODE_RU.md)). Здесь же нужны статусные биты порта:
подключение, скорость, suspend.

Следующий шаг — установить, какие биты использует caller, и задать явное
состояние «кабель не подключён», согласованное с OTGSC `0x1120`
(B-session-end = 1, VBUS отсутствует).

`guest_diagnostics` пуст, 2668 видеопакетов, экран прежний.

Продолжение: [статус PORTSC](USB_PORTSC_STATUS_RU.md).
