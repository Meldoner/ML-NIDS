# ML-NIDS — обнаружение аномалий в сетевом трафике

**[Соответствие требованиям диплома](docs/experiments/acceptance-summary.md)** · [Пилотный комплект 0.16.7](docs/pilot.md) · [Запуск и восстановление](docs/deployment.md) · [Результаты приёмки](docs/experiments/final.md) · [Архитектура](docs/architecture-arc42.md)

В `main` разрабатывается дипломная версия для одного сетевого сегмента. [Агент Go](cmd/agent/main.go) читает Ethernet с интерфейса Linux либо из PCAP и PCAPNG. [Анализатор Go](cmd/analyzer/main.go) принимает сводки v2, распознаёт повторы и сразу показывает срабатывания [девяти исходных правил](docs/experiments/go-rules.md) и [двух правил по цели](docs/experiments/targets.md). [Сервис Python](ml/service/detector.py) независимо оценивает интервалы с помощью Isolation Forest и LightGBM. Поздний результат дополняет карточку. Для сигналов без правил есть журнал «Аномалии ML».

**Курсовая работа на Python** сохранена в ветке [`coursework-python`](https://github.com/Meldoner/ML-NIDS/tree/coursework-python) на коммите `924fe51`. В ней находятся агент Scapy, анализатор FastAPI, девять правил, Docker Compose с InfluxDB и Grafana и [инструкция запуска](https://github.com/Meldoner/ML-NIDS/blob/coursework-python/USAGE.md). [Как повторить сравнение](docs/experiments/README.md).

## Сборка и тесты

В корне репозитория выполните `make check`. Нужны Make и Docker с BuildKit. Команда генерирует код Protobuf для Go и Python, запускает тесты, собирает обе программы для Linux и веб-страницу, проверяет документацию. Для сборки не нужны доступ к интерфейсу захвата, база данных и записи сетевого трафика.

## Запуск всей системы

[Первый запуск и восстановление](docs/deployment.md) · [Проверка с отказом PostgreSQL](docs/experiments/deployment.md) · [Манифесты Kubernetes](deploy/kubernetes/kustomization.yaml)

Для [запуска из готовых образов](docs/pilot.md#запуск-с-готовыми-образами) пропустите сборку и используйте отдельную инструкцию.

Тег образов по умолчанию — `0.16.7`. Для стенда на Linux нужны Docker Compose, Make, Python 3, OpenSSL и локальный архив `build/models-early.zip` из [этапа 16](docs/experiments/early.md#воспроизведение). Для демонстрации нужна запись `data/baseline/training-fri-scan.pcapng` из [этапа 11](docs/experiments/training.md). Оба файла уже есть в [пилотном комплекте](docs/pilot.md). В сами образы они не встраиваются. Для сборки нужны доступ к источникам зависимостей либо заполненный кеш и место под образы сверх резерва 14 ГиБ.

```bash
export COMPOSE_FILE=deploy/compose/compose.yaml
make images
python3 -m scripts.compose_secrets
docker compose --profile monitor up -d --wait
```

Секреты генерируются только перед первым запуском. [Создайте администратора](docs/deployment.md#первый-запуск), войдите в [панель](https://localhost:8443/) и добавьте аналитика. Для подачи записи выполните `docker compose --profile demo run --rm --no-deps replay`. Для сегмента предусмотрена служба Linux. Остановка через `docker compose --profile '*' down` сохраняет тома.

Сквозной тест `make check-compose` использует временный проект. Для него нужны оба входных файла, OpenSSL, Chrome и зависимости из `tools/dashboard-requirements.txt`. [Сценарий](scripts/verify_compose.py) сам создаёт временные секреты, имитирует сбой и удаляет только собственные тестовые тома. Команда `make check-kubernetes` собирает конфигурацию и проверяет схемы без доступа к кластеру.

## Рабочая панель

[Обзор сегмента, разбор событий и управление пользователями](docs/experiments/workspace.md). После входа открывается последний час. Можно переключиться на 15 минут или сутки, посмотреть значения графика в таблице и открыть угрозы по IP-адресу. Журнал «Угрозы» показывает срабатывания правил. На вкладку «Аномалии ML» попадают сигналы без правил. На снимке ниже показана [обновлённая панель](docs/experiments/workspace.md#обновление-панели) с тестовыми данными. В [проверке этапа 14](docs/experiments/signals.md) используются обученные модели.

![Обзор сегмента за последний час на тестовых данных](docs/experiments/overview-main.png)

[Локальный запуск с PostgreSQL и пример карточки](docs/experiments/dashboard.md). При прямом запуске панель и API обслуживает один Go-анализатор. В Compose клиентскую часть отдаёт Nginx, который передаёт запросы панели анализатору. Для входа нужен персональный аккаунт. [Создание первого администратора, добавление аналитика и проверка прав](docs/experiments/access.md). Наблюдатель читает журнал, аналитик принимает решения, администратор управляет доступом. Роли совмещаются. Без `DATABASE_URL` анализатор выводит события в NDJSON, панель выключена.

В режиме с БД [очередь результатов](docs/experiments/storage.md) сохраняет тревоги при отказе PostgreSQL. Отведите для `SPOOL_DIR` отдельный каталог на постоянном томе. Панель показывает состояние сенсора и пропуски в статистике. Сроки хранения сводок, карточек и аудита составляют 7, 90 и 180 суток.

По умолчанию очередь занимает до 64 МиБ плюс до 16 МиБ для уже рассчитанных оценок ML при заполнении основной очереди. Размер дополнительного резерва задаёт `ML_RECOVERY_MAX_BYTES` в байтах. Ноль отключает новые записи в резерв. При перезапуске используйте тот же том. [Восстановление после аварийной остановки](docs/experiments/storage.md#оценки-ml-после-аварийной-остановки).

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

После `make check` в окружении Python 3.13.1 с локальным `build/models-early.zip` выполните следующие команды.

```bash
python -m pip install -r tools/model-requirements.txt grpcio==1.86.1
PYTHONPATH=build/python python -m ml.service
```

Метод `Detector.PredictBatch` на `127.0.0.1:50051` принимает до 500 интервалов версии 2. [Подготовка весов и сверка с обучением](docs/experiments/early.md#воспроизведение).

Чтобы включить оценки в панели, в другом терминале задайте переменные из [инструкции запуска с PostgreSQL](docs/experiments/dashboard.md) и запустите анализатор.

```bash
ML_GRPC_ADDR=127.0.0.1:50051 ML_TIMEOUT_MS=1500 build/ml-nids-analyzer
```

Без адреса ML анализатор использует только правила. [Проверка с Chrome и записью трафика](docs/experiments/signals.md) запускает отдельные временные сервисы. Для обычных тестов в Docker архив с весами не требуется.

## Обучающая выборка

**[Сравнение моделей 0.16.6 на Windows 11 x64](docs/experiments/windows-compare.md).** Распакуйте `build/ml-nids-compare-0.16.6-win-x64-py313.zip` в отдельный каталог. Для установки зависимостей потребуются CPython 3.13 x64, интернет и 16 ГиБ свободного места с учётом резерва 14 ГиБ. В PowerShell запустите `.\compare.cmd --verify` для проверки или `.\compare.cmd` для полного прогона. Результат для переноса — `build/compare/<дата-время>/results.zip`. Архив включает матрицы обучения, 34 записи в виде числовых массивов и группировщик Go. [Сборка, методика и результаты](docs/experiments/comparison.md). Веса работающего сервиса остаются прежними.

**Повторное обучение на Windows 11 x64.** Команда `make windows-early` упаковывает две проверенные матрицы в [компактный пакет](docs/experiments/windows-early.md). Выборка LightGBM содержит 1 190 141 окно, для Isolation Forest сохранён фон исходной матрицы. Распакуйте пакет отдельно и запустите `.\train.cmd`. Скачивать заново исходные 86 ГБ не нужно. [Подготовка матриц и воспроизведение](docs/experiments/early.md#воспроизведение) используют сохранённые контрольные точки первого обучения. Для прежних версий остаются команды `make windows-slow` и `make windows-transfer`.

**Для первого обучения на Windows 11 x64** нужен Python 3.13.1 x64. Распакуйте архив на диск со свободными 110 ГБ. В PowerShell команда `.\train.cmd --plan` покажет объём загрузки, `.\train.cmd` запустит [обучение на пяти источниках](docs/experiments/windows-training.md) и сохранит `build\models-86gb-mqtt.zip`. На машине разработчика с Docker, Make и Python 3 команда `make windows-training` собирает `build/ml-nids-training-win-x64-py313-86gb-mqtt.zip`. Датасеты скачиваются на Windows. Для выбора числа параллельных эпизодов используйте, например, `.\train.cmd --workers 4`.

[Разбор ошибок MQTT](docs/experiments/mqtt.md) сравнивает две версии LightGBM. Для повторного обучения можно использовать сохранённые на Windows файлы из `build\expanded`. [Пороги и проверка переноса](docs/experiments/thresholds.md) описывают локальный опыт этапа 12. Пороги записаны в локальный `build/models-calibrated.zip`. [Подробные отчёты](docs/experiments/thresholds.md#архив-отчётов) хранятся отдельно от Git. [После подключения моделей](docs/experiments/signals.md) сканирования объединяются по паре узлов.

[Подготовка примеров CIC-IDS2017](docs/experiments/training.md) запускает Go-агент и режим `-export-training` того же анализатора. Для одной строки используются 22 признака потока и четыре показателя за пять секунд. Метки хранятся отдельно. После `make check` выполните в виртуальном окружении Python 3.12 следующие команды.

```bash
python -m pip install -r tools/training-requirements.txt
PYTHONPATH=build/python python -m ml.training.prepare --fetch
make check-training
```

Первая загрузка занимает около 271 МБ. Результат в `build/training/` содержит 10 359 примеров из пяти эпизодов разработки. [Отчёт](docs/experiments/training.json) фиксирует типы и порядок всех 26 полей, распределение классов и контрольные суммы CSV.

## Приёмочные испытания

**[Итоги 0.16.7](docs/experiments/final.md).** Сравнение на Windows 11 и Linux подтвердило выбор LightGBM. Оставлены независимый Isolation Forest, 26 признаков v2 и доверенный архив `build/models-early.zip`. На 23 контрольных файлах правила нашли 7 из 10 атак, гибрид нашёл 9. Верный класс указан в 8 случаях. За 12 335 секунд активного фона модели не добавили ложных карточек. На этих записях осталась одна ложная тревога правила.

Для сверки двух архивов отчётов в окружении обучения выполните `PYTHONPATH=build/python python -m scripts.compare_platforms путь/к/windows/results.zip путь/к/linux/results.zip`. Проверка читает JSON без распаковки весов. [Повтор измерений и аудит выборки](docs/experiments/final.md#воспроизведение) требуют локальных данных.

**[Проверка ложных тревог DoS на датчиках](docs/experiments/sensor.md).** В 0.16.5 учёт предыдущих ответов сервиса устранил обе ложные карточки на Sound Sensor. На 73 прежних записях сохранились все 31 обнаружение гибрида. На двух других датчиках и шести сеансах Zoiper с VPN и без него модели добавили ноль ложных карточек за 98 090 секунд. Веса `build/models-early.zip` и пороги сохранены. После `make check` с локальным Python можно повторить сравнение с 0.16.4. Вариант `early` отключает новое условие, `sensor` включает его.

```bash
export PYTHONPATH=build/python OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
for series in slow sensors voice; do
    python -m ml.training.cross_network --set "$series" --variant early --reserve-gib 14 --fetch
    python -m ml.training.cross_network --set "$series" --variant sensor --reserve-gib 14 --fetch
done
```

**[Раннее обнаружение Slowloris и проверка ML](docs/experiments/early.md).** В 0.16.4 на известной записи правило сработало через 22,90 с от первого кадра вместо 1 947,18 с. На 18 контрольных файлах LightGBM правильно определил класс 7 из 8 атак, гибрид нашёл все 8. За 4 275 секунд активного фона модели не добавили ложных карточек. На отдельных профилях старых записей остались ошибки. Для повтора с резервом 14 ГиБ после `make check` нужны локальные Go и Python, для контроля 0.16.3 нужен также `build/models-slow.zip`. Отчёты сохраняются в `build/targets/`.

```bash
export PYTHONPATH=build/python OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
python -m ml.training.cross_network --set holdout --variant previous --fetch
python -m ml.training.cross_network --set holdout --variant early --fetch
```

**[Slowloris и распределённый UDP-флуд](docs/experiments/targets.md).** В 0.16.3 агент учитывает кадры с полными заголовками при ограниченной длине захвата. Два новых правила закрыли прежние пропуски на известных записях. На 23 новых файлах правила нашли 5 из 7 эпизодов, гибрид 7. ML добавил 0,278 ложной карточки в час. Все три ошибки ML пришлись на один файл VPN FTPS. Веса и пороги сохранены. Для повтора после `make check` нужны локальный Go, Python и `build/models-slow.zip`. Записи двух новых серий скачиваются во временный каталог по одной, если их нет в локальном кеше. Перед каждым файлом проверяется свободное место с резервом 14 ГиБ.

```bash
export PYTHONPATH=build/python OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
python -m ml.training.cross_network --set targets --variant previous --reserve-gib 14 --fetch
python -m ml.training.cross_network --set targets --variant current --reserve-gib 14 --fetch
python -m ml.training.cross_network --set snapshots --variant current --reserve-gib 14 --fetch
```

**[Проверка медленных атак и флуда](docs/experiments/slow.md).** На 16 записях 0.16.2 обнаружила 6 из 8 атак против 4 у 0.16.1. LightGBM добавил две медленные MQTT-атаки и 0,465 ложной карточки в час. Правила после доработки проверены повторно на тех же файлах. Для двух прогонов нужны оба архива моделей. Загрузка отсутствующих записей занимает до 1,2 ГБ.

**[Проверка переноса между сетями](docs/experiments/transfer.md).** В последней серии модели добавили 0 ложных карточек вместо 161 за 6,39 часа. Обе атаки нашлись по правилам. На двух последних сериях прежний гибрид нашёл 9 из 11 эпизодов, новый 7. При пороге 0,65 Isolation Forest добавил два обнаружения и превысил лимит ложных тревог. Для выпуска сохранён порог 0,69. [Сравнение 22 и 26 признаков](docs/experiments/refinement.md) относится к предыдущим весам.

После `make check` на Linux можно [сравнить движки и измерить задержку до Chrome](docs/experiments/refinement.md#длительная-нагрузка-после-доработки). Первая команда использует пять файлов JSON из экспорта курсовой и историю Git. Для двух прогонов в браузере нужны записи разработки, локальные веса, Google Chrome и временный PostgreSQL в Docker. Последние две команды загружают отдельные записи для сравнения семи режимов. Условия и зависимости приведены в отчётах.

```bash
python -m scripts.benchmark_rules
PYTHONPATH=build/python python -m scripts.acceptance --speeds 1
PYTHONPATH=build/python python -m scripts.acceptance --samples training-fri-scan --cycles 40 --speeds 1 7 8
PYTHONPATH=build/python python -m ml.training.cross_network --set slow --variant previous --fetch
PYTHONPATH=build/python python -m ml.training.cross_network --set slow --variant current --fetch
```

Результаты по нагрузке сохраняются в `build/acceptance/`, по качеству в `build/slow/`. Промежуточные сигналы для этой серии хранятся только до группировки очередной записи. Оба архива описаны в [методике](docs/experiments/slow.md#воспроизведение). При воспроизведении из файла с `-post` флаг агента `-trace-replay` выводит в stdout метки прихода кадров, их размеры и время закрытия окон. Обычный запуск остаётся без трассировки.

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
