import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, date, merge, time, title, type Change, type Episode, type Page } from "./episodes";
import { Monitor, type MonitorStatus } from "./Monitor";
import { Review, reviews } from "./Review";
import "./style.css";

const roles = {viewer: "Наблюдатель", analyst: "Аналитик", admin: "Администратор"};
type Account = {username: string; roles: (keyof typeof roles)[]};

const paths = {
  pulse: "M2 12h5l3-9 4 18 3-9h5",
  scan: "M3 9V4h5m8 0h5v5M3 15v5h5m8 0h5v-5M2 12h20M12 9v6",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6",
  exit: "M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5",
  host: "M3 4h18v13H3zM8 21h8m-4-4v4",
  server: "M3 3h18v7H3zM3 14h18v7H3zM7 6.5h1M7 17.5h1",
  arrow: "M2 12h19m-6-6 6 6-6 6",
  eye: "M1.5 12q10.5-16 21 0-10.5 16-21 0ZM15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
  user: "M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0ZM4 21a8 7 0 0 1 16 0",
};

function Icon({name}: {name: keyof typeof paths}) {
  return <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"
    strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[name]}/></svg>;
}

function Brand() {
  return <div className="brand"><span><Icon name="pulse"/></span>ML-NIDS</div>;
}

function Login({onLogin}: {onLogin: () => void}) {
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [show, setShow] = useState(false);
  return <main className="entrance">
    <form onSubmit={async event => {
      event.preventDefault();
      const fields = new FormData(event.currentTarget);
      setBusy(true);
      try {
        const response = await fetch(api + "session", {method:"POST",
          headers: {"Content-Type":"application/json"}, body: JSON.stringify(Object.fromEntries(fields))});
        if (response.ok) return onLogin();
        setMessage(response.status === 401 ? "Неверный логин или пароль" : response.status === 429 ? "Сервер занят. Повторите вход." : "Вход недоступен. Повторите попытку.");
      } catch { setMessage("Нет связи с анализатором"); }
      finally { setBusy(false); }
    }}>
      <Brand/>
      <h1>Вход в панель</h1>
      <p>Мониторинг сетевых угроз</p>
      <label htmlFor="username">Логин</label>
      <input id="username" name="username" autoComplete="username" required autoFocus/>
      <label htmlFor="password">Пароль</label>
      <div className="password"><input id="password" name="password" type={show ? "text":"password"}
        autoComplete="current-password" required/>
        <button type="button" aria-pressed={show} aria-label={show ? "Скрыть пароль":"Показать пароль"}
          onClick={() => setShow(!show)}><Icon name="eye"/></button></div>
      {message && <p role="alert">{message}</p>}
      <button className="primary" disabled={busy}>{busy ? "Проверка…" : "Войти"}<Icon name="arrow"/></button>
    </form>
  </main>;
}

const severity = {low: "Низкая", medium: "Средняя", high: "Высокая"};
function Evidence({event: e}: {event: Episode}) {
  const p = e.evidence;
  const seconds = (p.window_ms ?? 0) / 1000;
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
        <p className="muted">Учитываются порты всех узлов назначения. Сверху показан узел, на котором сработало правило.</p>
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
    case "syn_flood":
    case "udp_flood":
    case "icmp_flood":
      return <p>За {seconds} с от источника поступило <b>{p.value}</b> пакетов {e.rule === "syn_flood" ? "SYN без ACK" : p.protocol}.
        Правило срабатывает, когда их больше {p.threshold}.</p>;
    default:
      return <p>Правило {e.rule}</p>;
  }
}

function Card({event: e, canDecide}: {event: Episode; canDecide: boolean}) {
  const proof = e.evidence;
  return <article className="panel card" data-episode-id={e.episode_id} data-revision={e.revision}>
    <div className="heading">
      <span className="target"><Icon name="scan"/></span>
      <div><h2>{title(e)}</h2><span className="muted">{date(e.first_seen_us)} · {time(e.first_seen_us)} UTC</span></div>
      <span className="tag">{reviews[e.review_status]}</span>
    </div>
    <div className="route">
      <div><span><Icon name="host"/>Источник</span><strong>{e.src_ip}</strong></div>
      <div className="direction">{proof.protocol}<Icon name="arrow"/></div>
      <div><span><Icon name="server"/>Назначение</span><strong>{e.dst_ip}{e.dst_port != null && <em>:{e.dst_port}</em>}</strong></div>
    </div>
    <h3>Основание тревоги</h3>
    <Evidence event={e}/>
    {e.context && <details className="context"><summary>Активность за {e.context.window_ms / 1000} с</summary>
      <dl className="details">
        <dt>Источник</dt><dd>{e.context.source_packets} пак. · портов {e.context.source_ports} · целей TCP/UDP {e.context.source_hosts}</dd>
        <dt>Назначение</dt><dd>{e.context.target_packets} пак. · источников {e.context.target_sources}</dd>
        <dt>Сервис</dt><dd>{e.context.service_packets} пак. · источников {e.context.service_sources}</dd>
      </dl>
    </details>}
    <dl className="facts">
      <div><dt>Правило</dt><dd><code>{e.rule}</code></dd></div>
      <div><dt>Сенсор</dt><dd>{e.sensor_id}</dd></div>
      <div><dt>Оценка ML</dt><dd>{proof.partial ? "Неполное окно" : e.ml_status === "unavailable" ? "Недоступна" : e.ml_status}</dd></div>
    </dl>
    <Review key={e.revision} episode={e} canDecide={canDecide}/>
    <details><summary>Данные эпизода</summary>
      <dl className="details">
        {e.severity && <><dt>Важность</dt><dd>{severity[e.severity]}</dd></>}
        <dt>ID эпизода</dt><dd>{e.episode_id}</dd><dt>Версия</dt><dd>{e.revision}</dd>
        <dt>Прогон</dt><dd>{e.run_id}</dd><dt>Порция</dt><dd>{e.batch_id}</dd>
        <dt>Интервалы</dt><dd>{e.interval_ids.join(", ")}</dd>
        <dt>Наблюдение</dt><dd>{date(e.first_seen_us)} {time(e.first_seen_us)}.{String(e.first_seen_us % 1000000).padStart(6,"0")} UTC</dd>
        <dt>Обработка</dt><dd>{date(e.detected_at_us)} {time(e.detected_at_us)} UTC</dd>
      </dl>
    </details>
  </article>;
}

function App() {
  const [session, setSession] = useState<"loading" | "login" | "active" | "error">("loading");
  const [user, setUser] = useState<Account | null>(null);
  const [items, setItems] = useState<Change[]>([]);
  const [selected, select] = useState("");
  const [query, setQuery] = useState("");
  const [before, setBefore] = useState("");
  const [paging, setPaging] = useState(false);
  const [status, setStatus] = useState<MonitorStatus | null>(null);
  const [offline, setOffline] = useState(false);
  const [live, setLive] = useState(false);
  const [error, setError] = useState("");
  const [generation, reload] = useState(0);

  useEffect(() => {
    if (session !== "active") return;
    const controller = new AbortController();
    const signal = controller.signal;
    let timer: number;
    async function poll() {
      try {
        const response = await fetch(api + "status", {signal});
        if (response.status === 401) return reload(n => n+1);
        if (!response.ok) throw Error();
        setStatus(await response.json());
      } catch {
        if (!signal.aborted) setStatus(null);
      }
      if (!signal.aborted) timer = window.setTimeout(poll, 1000);
    }
    poll();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [session]);

  useEffect(() => {
    const controller = new AbortController();
    const signal = controller.signal;
    let stream: EventSource | undefined;
    function signOut() {
      stream?.close();
      setItems([]); select(""); setQuery(""); setBefore(""); setError(""); setLive(false);
      setStatus(null); setOffline(false); setUser(null); setSession("login");
    }
    async function start() {
      const me = await fetch(api + "session", {signal});
      if (me.status === 401) return signOut();
      if (!me.ok) throw Error();
      const account: Account = await me.json();
      if (signal.aborted) return;
      setUser(account);
      const response = await fetch(api + "episodes", {signal});
      if (response.status === 401) return signOut();
      if (response.status === 503 && !signal.aborted) {
        setOffline(true);
        setSession("active");
        window.setTimeout(() => { if (!signal.aborted) reload(n => n+1); }, 1000);
        return;
      }
      if (!response.ok) throw Error();
      const page: Page = await response.json();
      if (signal.aborted) return;
      setOffline(false);
      setItems(page.items);
      setBefore(page.has_more ? page.items.at(-1)!.cursor : "");
      setSession("active");
      const cursor = page.items[0]?.cursor ?? "0";
      stream = new EventSource(api + "episodes/stream?after=" + cursor);
      stream.onopen = () => { setLive(true); setOffline(false); };
      stream.onmessage = event => {
        const episode: Episode = JSON.parse(event.data);
        setItems(old => merge(old, [{cursor: event.lastEventId, episode}]));
      };
      stream.onerror = () => {
        setLive(false);
        setOffline(true);
        // Network errors reconnect automatically with Last-Event-ID. A closed
        // stream (e.g. expired cookie) needs a fresh authenticated snapshot.
        if (stream?.readyState === EventSource.CLOSED && !signal.aborted) {
          window.setTimeout(() => { if (!signal.aborted) reload(n => n+1); }, 1000);
        }
      };
    }
    start().catch(() => { if (!signal.aborted) setSession("error"); });
    return () => { controller.abort(); stream?.close(); };
  }, [generation]);

  async function older() {
    setPaging(true); setError("");
    try {
      const response = await fetch(api + "episodes?before=" + before);
      if (response.status === 401) return reload(n => n+1);
      if (!response.ok) throw Error();
      const page: Page = await response.json();
      setItems(old => merge(old, page.items));
      setBefore(page.has_more ? page.items.at(-1)!.cursor : "");
    } catch { setError("Не удалось загрузить историю. Попробуйте ещё раз."); }
    finally { setPaging(false); }
  }

  async function logout() {
    try {
      const response = await fetch(api + "session", {method:"DELETE"});
      if (!response.ok) throw Error();
      window.location.reload();
    } catch { setError("Не удалось завершить сеанс. Повторите попытку."); }
  }

  if (session === "login") return <Login onLogin={() => reload(n => n+1)}/>;
  if (session !== "active" || !user) return <main className="entrance">
    {session === "loading" ? "Загрузка…" : <div role="alert">Журнал недоступен. <button onClick={() => reload(n=>n+1)}>Повторить</button></div>}
  </main>;

  // Keep the durable cursor separate from the disk preview. The stored revision wins.
  const stored = new Set(items.map(i => i.episode.episode_id));
  const pending = new Map((status?.queue.alerts ?? []).filter(e => !stored.has(e.episode_id)).map(e => [e.episode_id, e]));
  const list = [...pending.values(), ...items.map(i => i.episode)].filter(e =>
    [e.src_ip, e.dst_ip, e.sensor_id, e.rule, title(e), e.run_id].join(" ").toLowerCase().includes(query.trim().toLowerCase()));
  const active = list.find(e => e.episode_id === selected) ?? list[0];
  return <>
    <header><div className="bar"><Brand/><span className="section">Мониторинг сети</span>
      <span className="account"><Icon name="user"/><div><strong>{user.username}</strong><small>{user.roles.map(role => roles[role]).join(" · ")}</small></div></span>
      <button className="exit" onClick={logout} aria-label="Выйти"><Icon name="exit"/></button>
    </div></header>
    <main className="workspace">
      <div className="title"><h1>Журнал угроз</h1>
        <span role="status" className={live ? "live" : "offline"}>{live ? "Подключено" : "Подключение…"}</span>
      </div>
      <Monitor status={status} offline={offline}/>
      {error && <p role="alert">{error}</p>}
      <div className="columns">
        <section className="panel feed">
          <div className="filters"><h2>События <span>{list.length}</span></h2>
            <label><Icon name="search"/><input type="search" aria-label="Поиск по загруженным событиям"
              placeholder="Поиск по IP, сенсору, правилу" value={query} onChange={event => setQuery(event.target.value)}/></label>
          </div>
          <div className="rows">
            {list.map(e => <button key={e.episode_id} className="row" aria-pressed={active === e}
              onClick={() => select(e.episode_id)}>
              <b>{title(e)}</b><time>{time(e.first_seen_us)}</time>
              <code>{e.src_ip} → {e.dst_ip}</code>
              <span>{e.sensor_id} · {date(e.first_seen_us)} UTC{pending.has(e.episode_id) && " · На диске"}</span>
            </button>)}
            {!list.length && <p className="empty">{items.length ? "Нет совпадений среди загруженных событий" : "Событий пока нет"}</p>}
            {before && <button className="more" onClick={older} disabled={paging}>{paging ? "Загрузка…" : "Загрузить ещё"}</button>}
          </div>
        </section>
        {active ? <Card key={active.episode_id} event={active} canDecide={user.roles.includes("analyst")}/> :
          <section className="panel empty"><Icon name="scan"/><h2>{items.length ? "Измените запрос" : "Ожидание событий"}</h2>
            <p>{items.length ? "Поиск работает по загруженным карточкам." : "Новая тревога появится здесь автоматически."}</p></section>}
      </div>
    </main>
  </>;
}

createRoot(document.getElementById("root")!).render(<App/>);
