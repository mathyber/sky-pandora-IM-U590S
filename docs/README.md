# Новые результаты исследования IM-U590S

- [Ограничение зарубежных SIM: воспроизведение отказа, экспериментальный патч и сервисные пути](SIMLOCK_RESEARCH_RU.md).

- [Быстрый путь к первому экрану интерфейса](UI_FASTPATH_RU.md).
- [Снимки прогона и живой журнал событий](SNAPSHOTS_AND_EVENT_LOG_RU.md).
- [WCDMA L1: тактирование и регистры событий STMR](WCDMA_L1_STMR_RU.md).
- [Yamaha MA: откуда ASSERT yamaha.c 347](YAMAHA_MA_INIT_RU.md).
- [NV из дампа реального телефона](NV_DUMP_OVERRIDE_RU.md).
- [mDSP: загрузка образа, старт и почтовый ящик команд](MDSP_START_RU.md).
- [Живое окно эмулятора: экран, ход прогона, причина остановки](LIVE_VIEWER_RU.md).
- [GSM L1: аппаратная инициализация до загрузки mDSP](GSM_L1_HW_INIT_RU.md).
- [RTR6285 по SBI и тактирование GSM L1](RTR6285_GSM_CLOCKS_RU.md).
- [RF: датчик тестового разъёма и PDM для AGC](RF_INIT_PDM_RU.md).
- [Сенсорный экран TSC2007 по I2C: «перо не касается»](TOUCH_TSC2007_RU.md).
- [UIM: SIM-слот пуст, ATR не приходит](UIM_NO_CARD_RU.md).
- [UIM: пробная карта и первые команды прошивки (Rust)](UIM_CARD_PROBE_RU.md).
- [USB: вход в режим пониженного потребления (LPM)](USB_LPM_RU.md).
- [USB: настройки шины AHB в enable_perf_boost](USB_AHB_PERF_RU.md).
- [USB: порт второго ядра — питание включено, ничего не подключено](USB_SECOND_PORT_RU.md).
- [Вокодер без исполняемого DSP: штатное выключение](VOCODER_NO_DSP_RU.md).
- [USB: второе ядро — EHCI host, сброс и запуск](USB_SECOND_CORE_RU.md).
- [USB: статус порта PORTSC и «кабель не подключён»](USB_PORTSC_STATUS_RU.md).
- [USB: HWDEVICE и число endpoints device-контроллера](USB_HWDEVICE_RU.md).
- [SDCC: пустой слот, команды завершаются timeout](SDCC_NO_CARD_RU.md).
- [USB: HCSPARAMS и структурные параметры портов](USB_HCSPARAMS_RU.md).
- [USB: половина слова HCIVERSION и версия ядра](USB_HCIVERSION_RU.md).
- [USB: байт CAPLENGTH и capability-заголовок](USB_CAPABILITY_HEADER_RU.md).
- [USB: сохраняемая маска прерываний USBINTR](USB_INTERRUPT_MASK_RU.md).
- [USB: слово USBMODE и режим device](USB_MODE_RU.md).
- [USB: OTG status/control и профиль без подключённого host](USB_OTGSC_RU.md).
- [Второй USB-контроллер: слово 0x80003140](USB_SECONDARY_COMMAND_RU.md).
- [USB: подтверждение сброса контроллера](USB_CONTROLLER_RESET_RU.md).
- [ULPI Function Control: чтение и запись через адреса 4/5/6](ULPI_FUNCTION_CONTROL_RU.md).
- [USB: сохраняемые биты слова 0x80000A68](USB_PHY_A68_RU.md).
- [USB: код чипа и исправление гипотезы ревизии](USB_CHIP_DISPATCH_RU.md).
- [ARMv5: permission abort и гостевой обработчик](MMU_PERMISSION_ABORT_RU.md).
- [ARM-записи после запуска DSP](QDSP_ARM_CONTROL_RU.md).
- [QDSP: подтверждение запуска образа](QDSP_BOOT_HANDSHAKE_RU.md).

- [Инициализация контроллера SDCC](SDCC_INIT_RU.md).

- [Живой таймер AMSS, отложенные прерывания и ловушка UDF](TIMER_IRQ_UDF_RU.md).

- [Аппаратный I²C, тачскрин, акселерометр, «NV Rebuilding», QDSP, модель PMIC и USB](I2C_TOUCH_ACCEL_NV_RU.md).

- [Ресурсы PDL в NAND и причина сбоя MDL_Init](PDL_PAYLOADS_AND_MDL_RU.md).

- [Цветная область под экраном и захват её I²C](LOWER_COLOR_AREA_RU.md).

- [Геометрия панели и продолжение загрузки](PANEL_GEOMETRY_AND_BOOT_RU.md).

- [Первое изображение из пакетов MDDI](MDDI_VIDEO_CAPTURE_RU.md).

- [Запись и стирание NAND](NAND_PROGRAM_ERASE_RU.md).

- [Восстановление MIBIB из PDL и адресуемая NAND](MIBIB_RECONSTRUCTION_RU.md).

Дата: 4 декабря 2026 года.

- [Статический анализ прошивки](FIRMWARE_ANALYSIS_RU.md).
- [Предполагаемая платформа MSM6290 и её характеристики](PLATFORM_RU.md).
- [Перспективы эмуляции и сравнение с Explay B220](EMULATION_FEASIBILITY_RU.md).
- [Первый запуск: MMU и аппаратная остановка](EMULATION_PROGRESS_RU.md).
- [Карта bootinfo и запуск ig_naming, quartz_servers, AMSS](BOOTINFO_MEMORY_RU.md).
- [Watchdog и диагностика отсутствующего boot config](AMSS_BOOT_CONFIG_RU.md).
- [Восстановление boot config из CONFIG/QCSBL и следующая проверка](BOOTSTRAP_CONFIG_RESTORE_RU.md).
- [Восстановление Progressive Boot Block и следующая остановка AMSS](PROGRESSIVE_BOOT_RESTORE_RU.md).
- [Shared segment ID 14 и данные перезапуска](RESET_SHARED_SEGMENT_RU.md).
- [Первые порты конфигурации GPIO/TLMM](GPIO_SETUP_RU.md).
- [GPIO drive strength и переход к clk_regime](GPIO_DRIVE_STRENGTH_RU.md).
- [Начальный регистр clk_regime и первая прямая запись](MISC_CLOCK_CONTROL_RU.md).
- [Начальные слова clk_regime и отброшенные чтения](CLOCK_BOOTSTRAP_RU.md).
- [Управляющие слова PLL и запросы clk_pause_hw](PLL_MODE_REGISTERS_RU.md).
- [Переключение MCLK и ориентиры до первого кадра](MCLK_AND_DISPLAY_MILESTONES_RU.md).
- [Делитель MCLK и следующие параметры clk_regime_init](MCLK_DIVIDER_AND_AUX_CLOCK_RU.md).
- [Поля 0x90005090/94 и пакет записей clk_regime_init](AUX_CLOCK94_AND_INIT_PARAMS_RU.md).
- [Управляющие слова инверсии тактовых сигналов](CLOCK_INVERSION_RU.md).
- [Очистка clock-слова и вход в clk_regime_config_cgc](CLOCK_CGC_INIT_RU.md).
- [Сохраняемые слова CGC и полные записи](CGC_PRESERVED_WORDS_RU.md).
- [Управляющее слово 0x90005004](AUX_CLOCK04_RU.md).
- [Завершение clk_regime_init: 0x80000260, 0x80000A00, 0x9000581C](CLK_REGIME_INIT_TAIL_RU.md).
- [HAL_pic_PlatformInitEarly и слово 0x8000046C](PIC_PLATFORM_INIT_RU.md).
- [Настройка PIC Level 2 trigger по таблицам прошивки](PIC_LEVEL2_TRIGGER_RU.md).
- [Маски групп PIC и инициализация приоритетов](PIC_GROUP_INIT_RU.md).
- [Инициализация GPIO-прерываний и записи mao_init](GPIO_INTERRUPT_AND_MAO_RU.md).
- [Таблица и инициализация MAO-прерываний](MAO_INTERRUPT_INIT_RU.md).
- [Управляющий импульс 0x9000500C](CLOCK_CONTROL_PULSE_RU.md).
- [Два управляющих слова dmov_mdm_init](DMOV_CONTROL_INIT_RU.md).
- [Упаковка и запись пяти CI-слов DMOV](DMOV_CI_PROGRAMMING_RU.md).
- [Фиксированные отброшенные чтения dmov_chan_config](DMOV_CHANNEL_FIXED_READS_RU.md).
- [Бит DBG_0 и программирование CONF канала DMOV](DMOV_DEBUG_AND_CHANNEL_CONFIG_RU.md).
- [Пять используемых битов STATUS в dmov_chan_start](DMOV_CHANNEL_START_STATUS_RU.md).
- [Таймерная запись и экспериментальный post-write status](TIMER_COMPARE_PROTOCOL_RU.md).
- [hw_misc_ctl_init и следующие константные записи](HW_MISC_CTL_INIT_RU.md).
- [SSBI-подобные каналы: инициализация и опрос занятости](SSBI_CHANNELS_RU.md).
- [Передачи SBI и явные регистры PMIC](SBI_PMIC_TRANSFERS_RU.md).
- [adie_init: слова 0x80000A04 и 0x80000A34](ADIE_INIT_RU.md).
- [Вторая раскладка SBI и регистр BBRX](AUX_SBI_BBRX_RU.md).
- [Скрытые режимы загрузки по комбинациям клавиш](HIDDEN_BOOT_MODES_RU.md).
- [Ранее составленное досье](../Pantech_IM-U590S_research.md).

**Наблюдение** означает непосредственно прочитанные данные. **Вывод** — их интерпретацию с указанным основанием. **Предположение** — гипотезу, которую ещё нужно проверить. **Не установлено** — отсутствие достаточных данных. Характеристики чипсета не равнозначны характеристикам конкретного телефона.

- [Слово 0x80000008 и парные записи бита 15](CLOCK_RESET_CONTROL_RU.md).
- [Начальная настройка I²C: тактовое слово и два управляющих полуслова](I2C_INITIALIZATION_RU.md).
- [Начальные записи SIM/UIM и следующая задержка ядра](UIM_INITIALIZATION_RU.md).
- [Вход CPU в IRQ и экспериментальный запрос из idle](IRQ_ENTRY_PROBE_RU.md).
- [PIC: граница банков 25/26 и один pending-источник](PIC_PENDING_SOURCE_RU.md).
- [Время ядра, ожидания REX и отдельный таймер AMSS](KERNEL_TIME_AND_AMSS_TIMER_RU.md).
- [Внешние Co-порты и первые отслеживаемые вызовы MDDI](EXTERNAL_CO_PORTS_RU.md).
- [Слово ревизии чипа 0x80000A40, MDDI host и выход в простой](HW_REVISION_MDDI_RU.md).
- [Прерывание MDDI host и завершение списка пакетов](MDDI_IRQ_RU.md).
- [Чтение регистра панели по обратному каналу MDDI](MDDI_REVERSE_RU.md).
- [Входы GPIO и программный I²C матрицы светодиодов](GPIO_I2C_LED_MATRIX_RU.md).
- [Окно MDP и версия по отладочной шине](MDP_INIT_RU.md).
- [Файловая система и NAND](FLASH_NAND_RU.md).
- [Языки интерфейса и кириллица в шрифте](LANGUAGES_RU.md).
- [Фото разобранного телефона](HARDWARE_PHOTOS_RU.md).
- [Запуск стороннего: движки, флешки, индексы контента; своя флешка запущена в эмуляторе](THIRD_PARTY_RU.md).
- [Нативные приложения SKY: модули DXF/BXF/BLX в RSC, формат, вызовы API](NATIVE_APPS_RU.md).
