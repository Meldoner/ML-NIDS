import type { Episode } from "./episodes";
import { Icon } from "./Icon";

const states = {
  data: "Получены сводки",
  live: "Идёт захват", idle: "На связи, трафика нет", replay: "Воспроизведение PCAP",
  finished: "Запись обработана", stopped: "Наблюдение остановлено",
  failed: "Ошибка агента", lost: "Нет связи с сенсором",
};

export type MonitorStatus = {
  ml_status?: "ready" | "partial" | "unavailable"; ml_dropped_intervals?: number;
  sensors: {sensor_id: string; state: keyof typeof states; packets: number; drops: number; unconfirmed_intervals: number;
    queue_depth: number; queue_limit: number; queue_dropped_intervals: number; retries: number}[];
  queue: {records: number; bytes: number; limit: number; ml_reserve_bytes?: number; ml_reserve_limit?: number;
    warning: boolean; blocked: boolean; alerts: Episode[]};
  history_failed: boolean; cleanup_failed: boolean; flow_failed: boolean;
  flow_unconfirmed: number; unconfirmed_alerts: number; rejected_batches: number;
};

export function Monitor({status: s, offline}: {status: MonitorStatus | null; offline: boolean}) {
  if (!s) return <p className="notice">Нет данных о состоянии анализатора</p>;
  const q = s.queue;
  return <section className="monitor" aria-label="Состояние наблюдения">
    {!s.sensors.length && <p>Ожидание сигнала от агента</p>}
    {s.sensors.map(sensor => <p key={sensor.sensor_id} className={
      ["lost","stopped","failed"].includes(sensor.state) || sensor.drops || sensor.unconfirmed_intervals ? "notice" : ""}>
      <span aria-live="polite" aria-atomic="true"><Icon name="sensor"/><strong>{sensor.sensor_id}</strong> · {states[sensor.state]}</span>
      {sensor.state !== "data" && <> · пакетов {sensor.packets}</>}
      {sensor.drops > 0 && <> · пропущено при захвате {sensor.drops}</>}
      {sensor.queue_depth > 0 && <> · очередь агента {sensor.queue_depth}/{sensor.queue_limit}</>}
      {sensor.retries > 0 && <> · повторов отправки {sensor.retries}</>}
      {sensor.unconfirmed_intervals > 0 && <> · сводок без подтверждения {sensor.unconfirmed_intervals}</>}
      {sensor.queue_dropped_intervals > 0 && <> · из них из-за переполнения очереди агента {sensor.queue_dropped_intervals}</>}
    </p>)}
    <div aria-live="polite">
      {s.ml_status==="unavailable" && <p className="notice">В последней порции есть сводки без оценок ML. Правила продолжают работать.</p>}
      {s.ml_status==="partial" && <p className="notice">Для части последних сводок доступна только одна модель.</p>}
      {!!s.ml_dropped_intervals && <p className="notice">Пропущено при переполнении очереди ML · {s.ml_dropped_intervals}</p>}
      {(offline || s.history_failed) && <p className="notice">История недоступна. Показываем доступные карточки и последние тревоги с диска.</p>}
      {q.records > 0 && <p aria-live="off" className={q.warning ? "notice" : ""}>Отложенная запись · в очереди {q.records} · занято {Math.ceil(100*q.bytes/q.limit)}%</p>}
      {q.ml_reserve_bytes ? <p className="notice">Оценки ML сохранены в резерве на диске. Приём новых порций приостановлен.</p>
        : q.warning && <p className="notice">Мало места в очереди результатов</p>}
      {(q.blocked || s.unconfirmed_alerts > 0) && <p className="notice">Запись очереди заблокирована · неподтверждённых тревог {s.unconfirmed_alerts}</p>}
      {s.rejected_batches > 0 && <p className="notice">Отклонено порций за время работы анализатора · {s.rejected_batches}</p>}
      {(s.flow_failed || s.flow_unconfirmed > 0) && <p className="notice">В статистике возможны пропуски · сводок без подтверждения БД {s.flow_unconfirmed}</p>}
      {s.cleanup_failed && <p className="notice">Не удалось проверить сроки хранения. Анализатор повторит попытку.</p>}
    </div>
  </section>;
}
