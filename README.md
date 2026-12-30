# ML-NIDS — обнаружение аномалий в сетевом трафике

В репозитории две реализации. Курсовая версия на Python использует девять правил и InfluxDB. Дипломная версия на Go уже читает PCAP и PCAPNG и обнаруживает возможное сканирование портов. Модели ML пока не подключены.

## Возможности курсовой версии

- Захват трафика и flow-агрегация на агенте.
- RuleEngine с набором правил: SynFlood, SynAckImbalance, PortScan,
	HorizontalScan, MultiTargetScan, UdpFlood, IcmpFlood, LargeIcmp, TcpFlagAnomaly.
- Наблюдаемость: InfluxDB + Grafana.
- Опциональная аутентификация по API ключу.

## Документация

- [План дипломного проекта](docs/plan.md) и [этапы реализации](docs/implementation-steps.md)
- [Архитектурные решения](docs/architecture-plan.md) и [сравнение с курсовой](docs/coursework-comparison.md)
- [Этап 1. Воспроизведение результатов Python на CIC-IDS2017](docs/experiments/README.md)
- [Этап 2. Словарь 22 признаков, совместимость Go и Python и пример карточки](docs/contracts.md)
- [Этап 3. Go-агент и проверка на пяти фрагментах трафика](docs/experiments/go-agent.md)
- [Этап 4. Первый сигнал Go-анализатора и защита от дублей](docs/experiments/go-scan.md)
- Подробная инструкция запуска и тестирования: [USAGE.md](USAGE.md)
- Архитектура по arc42: [docs/architecture-arc42.md](docs/architecture-arc42.md)
- Диаграмма: [docs/diagram.puml](docs/diagram.puml)

## Компоненты

- `agent/`: Scapy sniffer, агрегирует пакеты в короткие flow-записи и отправляет батчи.
- `agent-go/` читает Ethernet из PCAP, PCAPNG или с интерфейса Linux и выдаёт интервалы v2 в формате NDJSON.
- `analyzer-go/` принимает порции v2 на локальном HTTP API и выдаёт эпизоды `port_scan` в формате NDJSON.
- `analyzer/`: FastAPI приложение с RuleEngine и записью в InfluxDB.
- `docker-compose.yml`: InfluxDB и Grafana для хранения и визуализации.

## Требования

- Linux для агента (нужны права на захват пакетов).
- Docker и Docker Compose для анализатора, InfluxDB и Grafana.
- Python 3.10+ для агента.

## Проверка дипломной версии

В корне проекта выполните `make check`. Нужны Make и Docker с BuildKit. Команда генерирует код по Protobuf, проверяет совместимость с Python MVP, запускает тесты Go и Python, собирает веб-страницу и проверяет документацию. Доступ к интерфейсу захвата и база данных не нужны.

После сборки выполните `python3 -m http.server 8001 --bind 127.0.0.1 --directory build/web` и откройте [пример карточки](http://127.0.0.1:8001/). Страница читает результат контрольного прогона из файла. Живые обновления появятся на этапе 5.

Для локальной обработки [записи первого этапа](docs/experiments/README.md) выполните следующую команду. Файл остаётся на компьютере, в сеть пакеты не отправляются.

```bash
build/ml-nids-agent -sensor-id dev -pcap data/baseline/fri-scan.pcapng -speed 10 > build/fri-scan.ndjson
```

Для проверки связки двух Go-процессов в том же окружении Python выполните `python -m scripts.verify_analyzer`. Скрипт запускает анализатор на локальном порту и дважды передаёт одинаковые сводки. Ожидается одна тревога и 53 распознанных повтора. [Методика и ограничения](docs/experiments/go-scan.md).

## Запуск курсовой версии

Конфигурация задается в [docker-compose.yml](docker-compose.yml) через `INFLUXDB_*` и `API_KEY`.
Запуск инфраструктуры выполняется командой:

```bash
docker compose up --build
```

Проверка доступности API:

```bash
curl http://localhost:8000/health
```

## Переменные окружения

Analyzer (обычно задаются в [docker-compose.yml](docker-compose.yml)):

| Переменная | Значение по умолчанию | Назначение | Обязательная |
| --- | --- | --- | --- |
| `INFLUXDB_URL` | `http://localhost:8086` | URL InfluxDB | Да |
| `INFLUXDB_TOKEN` | — | Токен доступа InfluxDB | Да |
| `INFLUXDB_ORG` | — | Организация InfluxDB | Да |
| `INFLUXDB_BUCKET` | — | Bucket для записи | Да |
| `INFLUX_WRITE_TRAFFIC` | `1` | Запись метрик трафика (`1`/`0`) | Нет |
| `API_KEY` | — | API ключ для входящих запросов | Нет |

Agent (задаются при запуске или в systemd):

| Переменная | Значение по умолчанию | Назначение | Обязательная |
| --- | --- | --- | --- |
| `BACKEND_URL` | `http://127.0.0.1:8000/api/v1/traffic` | URL анализатора | Да |
| `BACKEND_API_KEY` | — | API ключ для запросов к анализатору | Нет |
| `API_KEY_HEADER` | `X-API-Key` | Заголовок API ключа | Нет |
| `SNIFF_INTERFACE` | — | Интерфейс захвата (например, `eth0`) | Да |
| `BPF_FILTER` | `ip` | BPF фильтр трафика | Нет |
| `BATCH_INTERVAL` | `1.5` | Интервал отправки батча (сек) | Нет |
| `BATCH_MAX_SIZE` | `500` | Максимальный размер батча | Нет |
| `MAX_BUFFER_SIZE` | `5000` | Максимальный размер буфера | Нет |
| `CONNECT_TIMEOUT` | `3` | Таймаут подключения (сек) | Нет |
| `READ_TIMEOUT` | `5` | Таймаут чтения (сек) | Нет |

## Агент (Linux)

Агент запускается от root из-за требований Scapy к захвату пакетов. Пример запуска:

```bash
sudo BACKEND_URL=http://127.0.0.1:8000/api/v1/traffic \
	BACKEND_API_KEY=change_me_api_key \
	python agent/sniffer.py
```

Альтернативно используется systemd-шаблон: [agent/ids-agent.service](agent/ids-agent.service).

## API

POST `/api/v1/traffic` принимает батч flow-записей:

```json
{
	"packets": [
		{
			"timestamp": 1710000000.123,
			"first_seen": 1710000000.001,
			"last_seen": 1710000000.123,
			"src_ip": "10.0.0.10",
			"dst_ip": "10.0.0.20",
			"src_port": 44444,
			"dst_port": 80,
			"protocol": "TCP",
			"tcp_flags": "S",
			"payload_size": 0,
			"packet_count": 12,
			"payload_bytes": 0,
			"syn_count": 12,
			"ack_count": 0
		}
	]
}
```

Если задан `API_KEY` на анализаторе, клиент передает `X-API-Key` с тем же значением.

## Тесты

Из корня проекта в виртуальном окружении можно запустить тесты правил и контрольных примеров без загрузки PCAP.

```bash
python -m pip install -r agent/requirements.txt -r analyzer/requirements-dev.txt
python -m pytest -q
```

Для контрольного прогона на открытых записях выполните `python -m scripts.baseline --fetch --export`. Повторный запуск `python -m scripts.baseline` использует локальный кэш. [Методика, версии и ограничения](docs/experiments/README.md).

## Лицензия

Проект распространяется на условиях MIT: [LICENSE](LICENSE)
