import { date, detector, featureName, modelNames, models, time, title, titles, type Episode } from "./episodes";
import { Icon } from "./Icon";
import { Review, reviews } from "./Review";

export const severity = {low: "Низкая", medium: "Средняя", high: "Высокая"};
function Evidence({event: e}: {event: Episode}) {
  const p = e.evidence;
  const seconds = (p.window_ms ?? 0) / 1000;
  if (!e.rule) return <p>Правила не сработали. Сигнал поступил от модели.
    {e.features && Object.keys(e.features).length > 0 && " Ниже показаны измерения интервала."}</p>;
  switch (e.rule) {
    case "port_scan": {
      const ports = p.ports ?? [];
      return <>
        <p>Число разных портов за {seconds} с достигло <b>{e.port_count}</b>.
          Правило срабатывает, когда их больше {p.threshold}.</p>
        <div className="ports">{ports.map(port =>
          <code className={port === e.dst_port ? "trigger" : ""} key={port}>{port}</code>)}</div>
        <div className="legend">Порт срабатывания · {e.dst_port}</div>
        {ports.length < (e.port_count ?? 0) && <p>Показаны первые {ports.length} номеров по возрастанию.</p>}
        <p className="muted">Учитываются попытки подключения ко всем узлам назначения. Счётчик в контексте источника включает и ответный трафик.</p>
      </>;
    }
    case "horizontal_scan":
    case "multi_target_scan":
      return <p>Число разных узлов назначения за {seconds} с достигло <b>{p.value}</b>.
        Порог — больше {p.threshold} узлов {e.rule === "horizontal_scan" ? "на порту " + e.dst_port : "на любых портах"}.</p>;
    case "syn_ack_imbalance":
      return <p>За {seconds} с зафиксировано <b>{p.value} SYN</b> и <b>{p.ack_count} ACK</b>.
        Правило требует не менее {p.threshold} SYN и отношение ACK к SYN не выше {(p.max_ack_ratio ?? 0)*100}%.</p>;
    case "tcp_flag_anomaly":
      return <p>Пакеты с подозрительными флагами в одном интервале.
        Без флагов — <b>{p.null_flag_count ?? 0}</b>, только FIN — <b>{p.fin_only_count ?? 0}</b>,
        XMAS — <b>{p.xmas_flag_count ?? 0}</b>.</p>;
    case "large_icmp":
      return <p>Максимальная полезная нагрузка пакета ICMP — <b>{p.value} байт</b>. Порог — {p.threshold} байт.</p>;
    case "distributed_udp_flood":
      return <p>За {seconds} с на один узел поступили пакеты с <b>{p.source_count} адресов</b>.
        С учётом ответов и ограничения {p.source_cap} пакетов на адрес осталось <b>{p.value}</b> при пороге {p.threshold}.
        В карточке указан источник пакета, вызвавшего тревогу.</p>;
    case "slow_tcp":
      if (p.delayed_resets) return <p>Возможен Slowloris. За {seconds} с сервис сбросил <b>{p.value} соединений</b> без
        ответных данных спустя минимум {(p.min_gap_ms ?? 0)/1000} с после открытия. Порог — больше {p.threshold}.
        В начальной сводке до {p.max_payload_bytes} байт данных. Карточку вызвало новое похожее подключение.</p>;
      return <p>Возможен Slowloris. На одном сервисе выявлено <b>{p.value}</b> соединений при пороге {p.threshold}.
        Порции до {p.max_payload_bytes} байт повторялись с паузой от {(p.min_gap_ms ?? 0)/1000} до {seconds} с.
        Встречных данных между ними не наблюдалось.</p>;
    case "syn_flood":
    case "udp_flood":
    case "icmp_flood":
      return <p>За {seconds} с правило учло <b>{p.value}</b> пакетов {e.rule === "syn_flood" ? "SYN без ACK" : p.protocol} от источника{e.rule === "udp_flood" && " на указанный узел"}.
        Правило срабатывает, когда их больше {p.threshold}.</p>;
    default:
      return <p>Правило {e.rule}</p>;
  }
}

export function Card({event: e, canDecide, back, pin, outside}: {
  event: Episode; canDecide: boolean; back: () => void; pin: () => void; outside: boolean;
}) {
  const proof = e.evidence;
  const observations = new Map(models.flatMap(key => {
    const result = e.assessments?.[key];
    return (result?.deviations ?? []).map(d =>
      [result?.interval_id + "/" + d.feature, {...d, interval:result?.interval_id}] as const);
  }));
  return <article className="panel card" data-episode-id={e.episode_id} data-revision={e.revision}>
    <div className="card-tools">
      <button onClick={back} title="К списку (Esc)" aria-keyshortcuts="Escape"><Icon name="back"/>К списку</button>
      <span>{e.sensor_id} · {detector(e)}</span>
    </div>
    {outside && <p className="notice">После обновления карточка больше не подходит под фильтры.</p>}
    <div className="heading">
      <span className={e.rule ? "target" : "target ml"}><Icon name={!e.rule ? "ml" : e.rule.includes("scan") ? "scan" : "pulse"}/></span>
      <div><h2>{title(e)}</h2><span className="muted">Обнаружено {date(e.detected_at_us)} · {time(e.detected_at_us)} UTC</span></div>
      <span className={"tag " + e.review_status}>{reviews[e.review_status]}</span>
    </div>
    <div className="route">
      <div><span><Icon name="host"/>Источник</span><strong>{e.src_ip}</strong></div>
      <div className="direction">{proof.protocol}<Icon name="arrow"/></div>
      <div><span><Icon name="server"/>Назначение</span><strong>{e.dst_ip}{e.dst_port != null && <em>:{e.dst_port}</em>}</strong></div>
    </div>
    <h3>Признаки события</h3>
    <Evidence event={e}/>
    {e.features && <dl className="details">{Object.entries(e.features).map(([key,value]) =>
      <div key={key} className="pair"><dt>{featureName(key)}</dt><dd>{value.toLocaleString("ru-RU")}</dd></div>)}</dl>}
    {e.context && <details className="context"><summary>Активность за {e.context.window_ms / 1000} с</summary>
      <dl className="details">
        <dt>Источник</dt><dd>{e.context.source_packets} пак. · портов {e.context.source_ports} · целей TCP/UDP {e.context.source_hosts}</dd>
        <dt>Назначение</dt><dd>{e.context.target_packets} пак. · источников {e.context.target_sources}</dd>
        <dt>Сервис</dt><dd>{e.context.service_packets} пак. · источников {e.context.service_sources}</dd>
      </dl>
    </details>}
    <section className="models">
      <h3>Оценки моделей</h3>
      <div className="predictions">{models.map(key => {
        const result = e.assessments?.[key];
        return <div key={key}>
          <div className="model-name">{modelNames[key]}</div>
          {result ? <>
            <strong className={result.triggered ? "positive" : ""}>{result.triggered ? "Сигнал" : "Без сигнала"} · {result.score.toLocaleString("ru-RU", {maximumFractionDigits: 5})}</strong>
            {result.triggered && result.predicted_class && <div>{titles[result.predicted_class] ?? result.predicted_class}</div>}
            {result.confirmed_by_repeat && <div>Подтверждён в другом окне</div>}
            <div className="muted" title={result.version}>Версия {result.version.slice(0,12)}
              {result.interval_id && " · интервал " + result.interval_id}</div>
          </> : <span className="muted">{proof.partial || e.ml_status==="incomplete" ? "Неполное окно" : e.ml_status==="pending" ? "Ожидаем ответ" : "Недоступна"}</span>}
        </div>;
      })}</div>
      {observations.size > 0 && <details className="context">
        <summary>Выше 99-го процентиля обычного трафика · {observations.size}</summary>
        <p className="muted">Сравнение с обучающей выборкой. Само превышение не объясняет решение модели.</p>
        <dl className="details">{[...observations].map(([key,d]) =>
          <div className="pair" key={key}><dt>{featureName(d.feature)} · {d.interval}</dt>
            <dd>{d.value.toLocaleString("ru-RU")} при p99 {d.benign_p99.toLocaleString("ru-RU")}</dd></div>)}</dl>
      </details>}
    </section>
    <h3>Решение аналитика</h3>
    <Review episode={e} canDecide={canDecide} pin={pin}/>
    <details><summary>Данные эпизода</summary>
      <dl className="details">
        {e.severity && <><dt>Важность</dt><dd>{severity[e.severity]}</dd></>}
        <dt>Правило</dt><dd>{e.rule || "Нет срабатывания"}</dd>
        <dt>ID эпизода</dt><dd>{e.episode_id}</dd><dt>Версия</dt><dd>{e.revision}</dd>
        <dt>Прогон</dt><dd>{e.run_id}</dd><dt>Порция</dt><dd>{e.batch_id}</dd>
        <dt>Интервалы</dt><dd>{e.interval_ids.join(", ")}</dd>
        <dt>Наблюдение</dt><dd>{date(e.first_seen_us)} {time(e.first_seen_us)}.{String(e.first_seen_us % 1000000).padStart(6,"0")} UTC</dd>
        <dt>Обработка</dt><dd>{date(e.detected_at_us)} {time(e.detected_at_us)} UTC</dd>
      </dl>
    </details>
  </article>;
}
