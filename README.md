# ML-NIDS — обнаружение аномалий в сетевом трафике

ML-NIDS помогает аналитику следить за одним сетевым сегментом. Агент на Go читает трафик с интерфейса Linux или из PCAP/PCAPNG. Анализатор сразу показывает срабатывания правил в «Угрозах». Isolation Forest и LightGBM независимо оценивают те же интервалы. Поздняя оценка дополняет карточку, а сигналы без правила попадают в «Аномалии ML».

[Повторить эксперименты](docs/experiments/README.md) · [Результаты 0.16.7](docs/experiments/final.md) · [Соответствие требованиям диплома](docs/experiments/acceptance-summary.md)

## Сборка и тесты

В корне репозитория выполните `make check`. Нужны Make и Docker с BuildKit. Команда генерирует код Protobuf, собирает программы для Linux и веб-панель, запускает тесты Go и Python и проверяет документацию. Результаты остаются в `build/`. Записи трафика, обученные модели и запущенная БД не требуются.

Для [первого прогона на CIC-IDS2017](docs/experiments/README.md#первый-прогон) подготовьте окружение Python и выполните `make check-replay FETCH=1`. Проверка включает сборку, сверку пяти записей и повторную доставку сводок.

## Запуск панели

- **Из репозитория** следуйте [инструкции Docker Compose](docs/deployment.md). Для демонстрации нужны `build/models-early.zip` и `data/baseline/training-fri-scan.pcapng`.
- **Пилотный комплект** уже содержит оба файла. [Проверьте архив](docs/pilot.md#перед-запуском). При наличии [готовых образов](docs/pilot.md#запуск-с-готовыми-образами) сборку можно пропустить.
- **После первого входа** [воспроизведите запись и проверьте решение аналитика](docs/pilot.md#демонстрация). Для живого захвата настройте [службу Linux и мониторинг](docs/experiments/monitoring.md).

[Панель в `main`](docs/experiments/workspace.md) на тестовых данных. В пилотном комплекте 0.16.7 сохранена предыдущая версия интерфейса.

![Обзор сегмента за последний час](docs/experiments/overview-main.png)

## Материалы проекта

- [Требования](docs/plan.md), [этапы и карта репозитория](docs/implementation-steps.md#структура-репозитория)
- [Архитектура](docs/architecture-arc42.md), [решения](docs/architecture-plan.md), [контракты и признаки ML](docs/contracts.md)
- [Сравнение с курсовой](docs/coursework-comparison.md) и [проверка трёх режимов на 23 записях](docs/experiments/coursework-23.md). Исходная версия на Python сохранена в [`coursework-python`](https://github.com/Meldoner/ML-NIDS/tree/coursework-python) на коммите `924fe51` с [инструкцией запуска](https://github.com/Meldoner/ML-NIDS/blob/coursework-python/USAGE.md).
- [Лицензия MIT](LICENSE)
