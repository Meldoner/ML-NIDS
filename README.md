# ML-NIDS — обнаружение аномалий в сетевом трафике

В `main` разрабатывается дипломная версия. [Агент на Go](cmd/agent/main.go) читает Ethernet с интерфейса Linux или из PCAP и PCAPNG. [Анализатор на Go](cmd/analyzer/main.go) принимает сводки по HTTP v2 и распознаёт повторную доставку. В [журнале угроз](docs/experiments/dashboard.md) аналитик видит срабатывания [девяти правил](docs/experiments/go-rules.md), историю, основания тревог и статистику по источнику, цели и сервису. Подготовлена [выборка для ML](docs/experiments/training.md). Для обучения подготовлен пакет под Windows 11 x64. [Сервис ML на Python](docs/experiments/inference.md) принимает порции по gRPC. [Анализатор дополняет карточки правил](docs/experiments/signals.md) оценками обеих моделей и отдельно показывает сигналы без правил.

**Курсовая работа на Python** сохранена в ветке [`coursework-python`](https://github.com/Meldoner/ML-NIDS/tree/coursework-python) на коммите `924fe51`. В ней находятся агент Scapy, анализатор FastAPI, девять правил, Docker Compose с InfluxDB и Grafana и [инструкция запуска](https://github.com/Meldoner/ML-NIDS/blob/coursework-python/USAGE.md). [Как повторить сравнение](docs/experiments/README.md).

## Сборка и тесты

В корне репозитория выполните `make check`. Нужны Make и Docker с BuildKit. Команда генерирует код Protobuf для Go и Python, запускает тесты, собирает обе программы для Linux и веб-страницу, проверяет документацию. Для сборки не нужны доступ к интерфейсу захвата, база данных и записи сетевого трафика.

## Запуск всей системы

[Первый запуск и восстановление](docs/deployment.md) · [Проверка с отказом PostgreSQL](docs/experiments/deployment.md) · [Манифесты Kubernetes](deploy/kubernetes/kustomization.yaml)

Для стенда на Linux нужны Docker Compose, Make, Python 3, OpenSSL и локальный архив `build/models-calibrated.zip` из [этапа 12](docs/experiments/thresholds.md#воспроизведение). Для демонстрации подготовьте `data/baseline/training-fri-scan.pcapng` из [этапа 11](docs/experiments/training.md). Образы собираются без весов и записей трафика.

```bash
make images
python3 -m scripts.compose_secrets
docker compose -f deploy/compose/compose.yaml --profile monitor up -d --wait
```

Секреты генерируются только перед первым запуском. [Создайте администратора](docs/deployment.md#первый-запуск), войдите в [панель](https://localhost:8443/) и добавьте аналитика. Для подачи записи выполните `docker compose -f deploy/compose/compose.yaml --profile demo run --rm --no-deps replay`. Для сегмента предусмотрена служба Linux. Остановка через `docker compose -f deploy/compose/compose.yaml --profile '*' down` сохраняет тома.

Сквозной тест `make check-compose` использует временный проект. Для него нужны Chrome и зависимости из `tools/dashboard-requirements.txt`. Команда `make check-kubernetes` собирает конфигурацию и проверяет схемы без доступа к кластеру.

## Рабочая панель

[Обзор сегмента, разбор событий и управление пользователями](docs/experiments/workspace.md). После входа открывается последний час. Можно переключиться на 15 минут или сутки. Журнал «Угрозы» показывает срабатывания правил. На вкладку «Аномалии ML» попадают сигналы без правил. В [проверке этапа 14](docs/experiments/signals.md) используются обученные модели. Снимки этапа 9 сделаны с тестовыми оценками.

![Обзор сегмента за последний час на тестовых данных](docs/experiments/overview.png)

[Локальный запуск с PostgreSQL и пример карточки](docs/experiments/dashboard.md). Панель и API обслуживает один Go-анализатор. Для входа нужен персональный аккаунт. [Создание первого администратора, добавление аналитика и проверка прав](docs/experiments/access.md). Наблюдатель читает журнал, аналитик принимает решения, администратор управляет доступом. Роли совмещаются. Без `DATABASE_URL` анализатор выводит события в NDJSON, панель выключена.

В режиме с БД [очередь результатов](docs/experiments/storage.md) сохраняет тревоги при отказе PostgreSQL. Отведите для `SPOOL_DIR` отдельный каталог на постоянном томе. Панель показывает состояние сенсора и пропуски в статистике. Сроки хранения сводок, карточек и аудита составляют 7, 90 и 180 суток.

Для автоматической проверки в установленном Google Chrome активируйте окружение Python 3.12 и выполните команды ниже. Сценарии используют временные БД в Docker. Для проверки панели, доступа и отказов можно выполнить `make check-workspace check-access check-storage` без загрузки PCAP.

```bash
python -m pip install -r tools/dashboard-requirements.txt
python -m scripts.captures --fetch
make check-dashboard check-storage check-access check-workspace
```

## Мониторинг и живой захват

[Служба Linux и запуск Grafana](docs/experiments/monitoring.md). Инженер видит состояние сенсоров, потери, нагрузку, время обработки порций и ошибки записи. Отдельный профиль Compose запускает Prometheus и Grafana на локальном узле. Для доступа к метрикам задайте анализатору отдельный `METRICS_TOKEN`.

Для проверки на Linux с Compose, systemd-analyze, Chrome и зависимостями Python из раздела выше выполните `make check-monitoring`. Сценарий использует изолированный loopback и временные сервисы. [Снимок при отказе записи](docs/experiments/monitoring.png) и [результаты проверки](docs/experiments/monitoring.json).

## Проверка на записи трафика

После сборки выполните команды в виртуальном окружении Python 3.12. Флаг `--fetch` загружает недостающие фрагменты выборки разработки CIC-IDS2017. Последующие проверки используют локальный кэш.

```bash
python -m pip install scapy==2.7.0 requests==2.34.1
python -m scripts.captures --fetch
build/ml-nids-agent -sensor-id dev -pcap data/baseline/fri-scan.pcapng -speed 10 > build/fri-scan.ndjson
python -m scripts.verify_analyzer
```

Последняя команда запускает анализатор с временным ключом на `127.0.0.1` и дважды передаёт одинаковые сводки. Ожидаются шесть тревог и 53 распознанных повтора. Из них одна тревога о сканировании портов, одна о дисбалансе SYN и ACK и четыре о SYN-флуде. [Методика сравнения с Python](docs/experiments/go-rules.md).

## Сервис ML

После `make check` в окружении Python 3.13.1 с локальным `build/models-calibrated.zip` выполните следующие команды.

```bash
python -m pip install -r tools/model-requirements.txt grpcio==1.86.1
PYTHONPATH=build/python python -m ml.service
```

Метод `Detector.PredictBatch` на `127.0.0.1:50051` принимает до 500 интервалов версии 2. [Подготовка весов, сверка с обучением и замер задержки](docs/experiments/inference.md).

Чтобы включить оценки в панели, в другом терминале задайте переменные из [инструкции запуска с PostgreSQL](docs/experiments/dashboard.md) и запустите анализатор.

```bash
ML_GRPC_ADDR=127.0.0.1:50051 ML_TIMEOUT_MS=1500 build/ml-nids-analyzer
```

Без адреса ML анализатор использует только правила. [Проверка с Chrome и записью трафика](docs/experiments/signals.md) запускает отдельные временные сервисы. Для обычных тестов в Docker архив с весами не требуется.

## Обучающая выборка

**На Windows 11 x64** нужен Python 3.13.1 x64. Распакуйте архив на диск со свободными 110 ГБ. В PowerShell команда `.\train.cmd --plan` покажет объём загрузки, `.\train.cmd` запустит [обучение на пяти источниках](docs/experiments/windows-training.md) и сохранит `build\models-86gb-mqtt.zip`. На машине разработчика с Docker, Make и Python 3 команда `make windows-training` собирает `build/ml-nids-training-win-x64-py313-86gb-mqtt.zip`. Датасеты скачиваются на Windows. Для выбора числа параллельных эпизодов используйте, например, `.\train.cmd --workers 4`.

[Разбор ошибок MQTT](docs/experiments/mqtt.md) сравнивает две версии LightGBM. Для повторного обучения можно использовать сохранённые на Windows файлы из `build\expanded`. [Пороги и проверка переноса](docs/experiments/thresholds.md) описывают локальный опыт этапа 12. За 115,67 часа фоновых записей модели добавили 103 ложные карточки. На двух профилях трафика интенсивность выше лимита. Пороги записаны в локальный `build/models-calibrated.zip`. [Подробные отчёты](docs/experiments/thresholds.md#архив-отчётов) хранятся отдельно от Git. [После подключения моделей](docs/experiments/signals.md) сканирования объединяются по паре узлов. Частоту ложных карточек предстоит измерить повторно.

[Подготовка примеров CIC-IDS2017](docs/experiments/training.md) запускает Go-агент и режим `-export-training` того же анализатора. Для одной строки используются 22 признака потока и четыре показателя за пять секунд. Метки хранятся отдельно. После `make check` выполните в виртуальном окружении Python 3.12 следующие команды.

```bash
python -m pip install -r tools/training-requirements.txt
PYTHONPATH=build/python python -m ml.training.prepare --fetch
make check-training
```

Первая загрузка занимает около 271 МБ. Результат в `build/training/` содержит 10 359 примеров из пяти эпизодов разработки. [Отчёт](docs/experiments/training.json) фиксирует типы и порядок всех 26 полей, распределение классов и контрольные суммы CSV.

## Где искать код

- [Агент](cmd/agent/main.go) и [анализатор](cmd/analyzer/main.go) собираются как две программы из одного Go-модуля.
- Пакет `internal/traffic` [проверяет сводки](internal/traffic/validation.go) и [рассчитывает признаки](internal/traffic/interval.go). [Контракты](docs/contracts.md) описывают обмен данными между компонентами.
- [Веб-панель](web/src/main.tsx) читает историю и получает обновления через [Server-Sent Events](cmd/analyzer/dashboard.go). Новые миграции добавляют [аккаунты](migrations/004_accounts.sql) и [историю решений](migrations/005_reviews.sql).
- [Сервис ML](ml/service/detector.py) проверяет вход и возвращает оценки. [Контрольный прогон](scripts/verify_ml.py) сравнивает их с повторным обучением.
- [Модульные тесты Python](tests/unit/test_captures.py) проверяют подготовку данных. Команда `make check` также запускает тесты Go и [интеграционные тесты](tests/integration/test_contract.py).

## Документация

- [План дипломного проекта](docs/plan.md) и [этапы реализации](docs/implementation-steps.md)
- [Архитектура по arc42](docs/architecture-arc42.md), [журнал решений](docs/architecture-plan.md) и [сравнение с курсовой](docs/coursework-comparison.md)
- [Схемы HTTP v2](contracts/openapi.yaml), [словарь признаков и обмен Go с Python](docs/contracts.md)
- [Проверка Go-агента на пяти фрагментах](docs/experiments/go-agent.md) и [первое правило анализатора](docs/experiments/go-scan.md)
- [Девять правил и контрольные случаи](docs/experiments/go-rules.md) и [пример карточки с контекстом](docs/experiments/dashboard-rules.png)

## Лицензия

[MIT](LICENSE)
