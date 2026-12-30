import { createRoot } from "react-dom/client";
import episode from "../../contracts/examples/episode.json";
import "./style.css";

const time = new Date(episode.first_seen_us / 1000).toISOString();
const fields = [
  ["Источник", episode.src_ip],
  ["Назначение", episode.dst_ip],
  ["Правило", episode.rule],
  ["Портов назначения", episode.port_count],
];

function Example() {
  return (
    <>
      <header><b>ML-NIDS</b> <span>Контрольная запись · CIC-IDS2017</span></header>
      <article>
        <time dateTime={time}>{time.slice(0, 10)} · {time.slice(11, 23)} UTC</time>
        <h1>Возможное сканирование портов</h1>
        <dl>{fields.map(([name, value]) => (
          <div key={name}><dt>{name}</dt><dd>{value}</dd></div>
        ))}</dl>
        {episode.ml_status === "unavailable_legacy" &&
          <p>Оценка ML недоступна. В сводке v1 недостаточно признаков.</p>}
        <details>
          <summary>Данные эпизода</summary>
          <pre>{JSON.stringify(episode, null, 2)}</pre>
        </details>
      </article>
    </>
  );
}

createRoot(document.getElementById("root")!).render(<Example />);
