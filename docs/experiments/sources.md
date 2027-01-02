# Происхождение записей и границы разметки

Проверено 29 декабря 2026 года. [Результаты эксперимента](./baseline.md) · [Манифест](./cic2017.json)

## CIC-IDS2017

Описание и расписание получены у [Canadian Institute for Cybersecurity, University of New Brunswick](https://www.unb.ca/cic/datasets/ids-2017.html). Для библиографии использовать статью I. Sharafaldin, A. H. Lashkari и A. A. Ghorbani «Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization», ICISSP, 2018. Для сопоставления по адресам и времени использован [разбор исправленной разметки DistriNet](https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html).

Получены диапазоны из [публичного зеркала bvsam/cic-ids-2017](https://huggingface.co/datasets/bvsam/cic-ids-2017/tree/70bac6246d99cf046186a02e1cce6883e2ffe7ea/pcap), ревизия `70bac6246d99cf046186a02e1cce6883e2ffe7ea`. Имена и регистр взяты из каталога. SHA-256 полных файлов в таблице предоставлены [метаданными зеркала](https://huggingface.co/api/datasets/bvsam/cic-ids-2017/tree/70bac6246d99cf046186a02e1cce6883e2ffe7ea/pcap). Полные файлы заново не скачивались. Локально вычислены и проверены SHA-256 всех десяти фрагментов.

| Файл | Байт | SHA-256 полного объекта по каталогу |
| --- | ---: | --- |
| `Thursday-WorkingHours.pcap` | 8302500180 | `38f8b1bb276849bf1721f7c4de22bebfa7f59a74e52286d4c0a37edbb118fe01` |
| `Friday-WorkingHours.pcap` | 8839309056 | `beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0` |
| `Monday-WorkingHours.pcap` | 10822507416 | `f6eac599358f216b074338813a1cf7be3cc4e91d116e13efc0dc71f2cca11972` |
| `Tuesday-WorkingHours.pcap` | 11048283608 | `080c2250154c5a174c03660ed0f75a3858d41a27511ba716e780d7bcb1ec4c57` |
| `Wednesday-workingHours.pcap` | 13420789612 | `cd2674db7559a53f24bc03be3239b315700174ccaef72d10f5edc4c1a08f6186` |

**Восстановление файла.** Несмотря на расширение `.pcap`, эти пять записей имеют формат PCAPNG. В каждом файле первые 92 байта содержат блоки секции и интерфейса Ethernet. К ним присоединяется диапазон полных блоков пакетов от `offset` включительно до `offset + length` исключительно. Поле `sha256` относится к получившемуся PCAPNG с заголовком. Для предварительного поиска диапазонов использовались метки времени блоков. Результат проверен по каждому кадру.

**Часовой пояс и сопоставление.** Расписание UNB за июль соответствует местному времени Нью-Брансуика (UTC−03:00). Например, начало сканирования в 14:51 соответствует 17:51 UTC. Для отбора использованы уточнённые границы UTC из DistriNet и время из PCAP. К меткам из файла дополнительный сдвиг не применяется. В таблице потоков выборочно проверена минута 17:52. Эта сверка не устанавливает часовой пояс всех производных наборов.

| Эпизод | Интервал родительского события по DistriNet, UTC, с точностью до секунды | Критерий для проверки наличия участников |
| --- | --- | --- |
| tue-ftp | 04.07 12:17:52–13:20:16 | TCP от 172.16.0.1 к 192.168.10.50, порт 21 |
| tue-ssh | 04.07 17:09:01–19:04:19 | Та же пара, TCP, порт 22 |
| wed-hulk | 05.07 13:45:00–14:07:21 | Та же пара, TCP, порт 80 |
| wed-goldeneye | 05.07 14:10:03–14:20:08 | Та же пара, TCP, порт 80 |
| thu-scan | 06.07 17:33:30–17:34:04 | TCP от 192.168.10.8 к 192.168.10.5 |
| fri-scan | 07.07 17:51:45–18:24:01 | TCP от 172.16.0.1 к 192.168.10.50, разные порты |
| fri-ddos | 07.07 18:56:31–19:16:12 | Для этого фрагмента проверено присутствие TCP от 172.16.0.1 к 192.168.10.50 на порт 80 |

При разделении сохранять все подынтервалы одной кампании вместе, включая другие волны пятничного сканирования и внутрисетевого сканирования четверга. Для фоновых окон указан исходный день. Понедельник обозначен авторами как обычная активность. Отсутствие известной атаки в расписании вторника и четверга само по себе не подтверждает безвредность каждого пакета. Внешние источники за NAT могут быть представлены одним адресом. Наблюдаемый адрес в `fri-ddos` не доказывает наличие нескольких разных отправителей.

## Сверка PortScan

Для контрольной минуты получена [таблица размеченных потоков](https://huggingface.co/datasets/bvsam/cic-ids-2017/blob/70bac6246d99cf046186a02e1cce6883e2ffe7ea/traffic_labels/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv.parquet). После фильтрации по направлению и TCP сравнивались уникальные пары портов в сводках и разметке. Из 3 988 пар для 3 959 нашлось прямое соответствие с `PortScan`. Ещё 25 встречаются только при обратном сопоставлении с меткой `BENIGN`. Для четырёх пар соответствия по этим критериям не найдено. Все 29 исключить из однозначных меток по этой сверке. Совпадение пяти полей в одной минуте не гарантирует идентичность конкретных соединений.

Оба примера на этой странице выполняются в [каталоге эксперимента этапа 1](./baseline.md) на коммите `aa77726` после запуска с `--export`. DuckDB 2.0.1 использован только для чтения Parquet. В зависимости агента и анализатора он не входит.

```bash
python -m pip install duckdb==2.0.1
curl -fLsS --max-filesize 18632427 'https://huggingface.co/datasets/bvsam/cic-ids-2017/resolve/70bac6246d99cf046186a02e1cce6883e2ffe7ea/traffic_labels/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv.parquet' -o data/baseline/scan.parquet
python - <<'PY'
import json
from hashlib import sha256
from pathlib import Path
import duckdb

path = Path("data/baseline/scan.parquet")
assert sha256(path.read_bytes()).hexdigest() == "4d78cee297c27f1a9947b9384793e587a46c7a3ea89db199553dabddc9835d4a"
flows = json.loads(Path("data/baseline/fri-scan.json").read_text())["packets"]
pairs = {(f["src_port"], f["dst_port"]) for f in flows
         if f["src_ip"] == "172.16.0.1" and f["dst_ip"] == "192.168.10.50" and f["protocol"] == "TCP"}
rows = duckdb.execute("""
    SELECT "Source IP", "Destination IP", "Source Port", "Destination Port", "Label"
    FROM read_parquet(?)
    WHERE "Timestamp" = '2017-07-07 17:52:00' AND "Protocol" = 6
""", [str(path)]).fetchall()
direct = {(i, j) for s, d, i, j, label in rows
          if s == "172.16.0.1" and d == "192.168.10.50" and label == "PortScan"}
reverse = {(j, i) for s, d, i, j, label in rows
           if s == "192.168.10.50" and d == "172.16.0.1" and label == "BENIGN"}
print(len(pairs), len(pairs & direct), len((pairs - direct) & reverse), len(pairs - direct - reverse))
PY
```

## Совместимость с CSE-CIC-IDS2018

Для проверки использованы [описание набора UNB](https://www.unb.ca/cic/datasets/ids-2018.html), [открытый каталог AWS](https://registry.opendata.aws/cse-cic-ids2018/) и [уточнённая разметка DistriNet](https://intrusion-detection.distrinet-research.be/CNS2022/CSECICIDS2018.html). Базовый префикс — `s3://cse-cic-ids2018/Original Network Traffic and Log data/`. ETag приведён как идентификатор версии объекта в каталоге. У multipart-объекта он не равен SHA-256 всего архива.

| Кандидат в итоговую выборку | Объект относительно префикса | UTC по разметке | Байт и ETag |
| --- | --- | --- | --- |
| Возможный перебор SSH | `Wednesday-14-02-2018/pcap.zip` | 14.02 18:01:50–19:32:30 | 39 913 353 098 · `845cbc33e555f5906ea5c9bc520113ab-2380` |
| DoS Hulk | `Friday-16-02-2018/pcap.zip` | 16.02 17:45:27–17:58:23 | 38 535 667 707 · `7ef6f23385e8cafe3427e5c612e41eeb-2297` |
| DDoS LOIC HTTP | `Tuesday-20-02-2018/pcap.rar` | 20.02 14:13:54–15:16:49 | 44 391 980 380 · `8aa242e62fde4eaa43d1ad66d545a213-2646` |

В первом архиве проверен сжатый фрагмент записи `pcap/UCAP172.31.69.25`. По центральному каталогу ZIP смещение локальной записи равно 39 485 808 718 байт. Для этой версии заголовок и имя занимают 51 байт. Считан 1 МиБ, SHA-256 зафиксирован в команде. Внутренний файл — классический PCAP с Ethernet. Из первых 1 000 кадров 802 преобразованы агентом в записи IPv4. Время первой и последней из них — 12:30:38.595182 и 13:05:18.741238 UTC 14 февраля.

Проверен формат входа. Прочитанный диапазон предшествует SSH-сценарию и не входит в итоговый тест. Два других архива проверены по каталогу. Для проверки качества необходимо получить полные независимые эпизоды и отдельно сопоставить метки, включая различие между попытками и подтверждённым обменом.

```bash
python - <<'PY'
from io import BytesIO
from hashlib import sha256
from datetime import datetime, timezone
from zlib import decompressobj

from agent import sniffer
from scapy.utils import PcapReader
from scripts.baseline import byte_range

url = "https://cse-cic-ids2018.s3.amazonaws.com/Original%20Network%20Traffic%20and%20Log%20data/Wednesday-14-02-2018/pcap.zip"
raw = byte_range(url, 39485808718, 1048576)
assert sha256(raw).hexdigest() == "437b674f41edf29041add56e6bc41a27c53e60640670901de6993fafd5aefab7"
assert raw[30:51] == b"pcap/UCAP172.31.69.25"
prefix = decompressobj(-15).decompress(raw[51:], 4 * 1024**2)
with PcapReader(BytesIO(prefix)) as reader:
    packets = [sniffer._packet_to_dict(reader.read_packet()) for _ in range(1000)]
ipv4 = [p for p in packets if p is not None]
print(len(ipv4))
for p in (ipv4[0], ipv4[-1]):
    print(datetime.fromtimestamp(p["timestamp"], timezone.utc).isoformat())
PY
```
