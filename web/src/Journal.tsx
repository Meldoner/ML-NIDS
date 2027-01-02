import { useEffect, useMemo, useRef, useState } from "react";
import { api, date, detector, merge, time, title, type Change, type Episode, type Page } from "./episodes";
import { empty, matches, params, rangeError, Toolbar, type Filters, type Journal } from "./Filters";
import { Card, severity } from "./Card";
import { reviews } from "./Review";
import { Icon } from "./Icon";

export type JournalConnection = "connecting" | "live" | "retrying" | "invalid" | "failed";
type Props = {
  kind:Journal; filters:Filters; change:(f:Filters)=>void; canDecide:boolean; alerts:Episode[]; offline:boolean;
  setConnection:(value:JournalConnection)=>void; signOut:()=>void;
};

export function JournalView({kind, filters, change, canDecide, alerts, offline, setConnection, signOut}:Props) {
  const [items,setItems] = useState<Change[]>([]);
  const [selected,select] = useState<Episode | null>(null);
  const [before,setBefore] = useState("");
  const [paging,setPaging] = useState(false);
  const [error,setError] = useState("");
  const [loading,setLoading] = useState(true);
  const [generation,reload] = useState(0);
  const [now,tick] = useState(Date.now);
  const [listOnly,showList] = useState(false);
  const feed = useRef<HTMLElement>(null);
  const detail = useRef<HTMLDivElement>(null);
  const olderRequest = useRef<AbortController | null>(null);
  const query = params(kind, filters, now);
  const invalid = Boolean(rangeError(filters));
  // Age rows locally without restarting SSE or losing pages loaded by the analyst.
  const key = useMemo(() => params(kind,filters,Date.now()).toString(), [kind,filters]);

  useEffect(() => {
    if (!filters.period || filters.period==="custom") return;
    const id = setInterval(() => tick(Date.now()), 30000);
    return () => clearInterval(id);
  },[filters.period]);

  useEffect(() => {
    setConnection(invalid ? "invalid" : "connecting");
    setError("");
    if (invalid) return;
    const controller = new AbortController();
    const signal = controller.signal;
    let stream: EventSource | undefined;
    let retry: number;
    setLoading(true);
    setBefore("");
    setPaging(false);
    async function load() {
      try {
        const response = await fetch(api+"episodes?"+key, {signal});
        if (signal.aborted) return;
        if (response.status===401) return signOut();
        if (response.status===503) {
          setConnection("retrying"); setLoading(false);
          retry=window.setTimeout(load,1000);
          return;
        }
        if (!response.ok) throw Error();
        const page:Page = await response.json();
        if (signal.aborted) return;
        setConnection("connecting"); setLoading(false); setItems(page.items);
        setBefore(page.has_more ? page.items.at(-1)!.cursor : "");
        stream = new EventSource(api+"episodes/stream?after="+page.head);
        stream.onopen = () => setConnection("live");
        stream.onmessage = event => {
          const episode:Episode = JSON.parse(event.data);
          const update = {cursor:event.lastEventId,episode};
          // Revisions can enter or leave a filter. Keep only the newest version of each ID.
          const included = matches(episode, params(kind, filters, Date.now()));
          setItems(old => {
            if (included) return merge(old, [update]);
            if (episode.revision === 1) return old;
            return old.filter(item => item.episode.episode_id !== episode.episode_id ||
              item.episode.revision >= episode.revision);
          });
          select(old => old?.episode_id === episode.episode_id && old.revision < episode.revision ? episode : old);
        };
        stream.onerror = () => {
          setConnection("retrying");
          if (stream?.readyState===EventSource.CLOSED && !signal.aborted) retry=window.setTimeout(load,1000);
        };
      } catch {
        if (!signal.aborted) {
          setLoading(false); setConnection("failed");
          setError("Не удалось загрузить журнал. Проверьте подключение.");
        }
      }
    }
    const timer=window.setTimeout(load,filters.q ? 140 : 0);
    return () => {
      controller.abort(); stream?.close(); clearTimeout(timer); clearTimeout(retry);
      olderRequest.current?.abort();
    };
  },[key,invalid,generation]);

  async function older() {
    const request = new AbortController();
    olderRequest.current = request;
    setPaging(true); setError("");
    try {
      const response=await fetch(api+"episodes?"+key+"&before="+before,{signal:request.signal});
      if (response.status===401) return signOut();
      if (!response.ok) throw Error();
      const page:Page=await response.json();
      if (request.signal.aborted) return;
      setItems(old=>merge(old,page.items));
      setBefore(page.has_more ? page.items.at(-1)!.cursor : "");
    } catch { if (!request.signal.aborted) setError("Не удалось загрузить историю."); }
    finally { if (!request.signal.aborted) setPaging(false); }
  }

  function update(f:Filters) {
    const now = Date.now();
    tick(now);
    change(f);
    showList(false);
    select(old => old && matches(old, params(kind, f, now)) ? old : null);
  }
  function open(e:Episode) {
    select(e); showList(false);
    requestAnimationFrame(() => {
      detail.current?.focus({preventScroll:true});
      if (detail.current && (window.matchMedia("(max-width: 800px)").matches || detail.current.getBoundingClientRect().top<0)) {
        detail.current.scrollIntoView({block:"start"});
      }
    });
  }
  function back() {
    const row=feed.current?.querySelector<HTMLButtonElement>('.row[aria-pressed="true"]');
    select(null); showList(true);
    requestAnimationFrame(() => {
      const target=row?.isConnected ? row : feed.current;
      target?.focus({preventScroll:true});
      target?.scrollIntoView({block:"nearest"});
    });
  }

  const saved = new Set(items.map(item=>item.episode.episode_id));
  const pending = new Map(alerts.filter(e=>!saved.has(e.episode_id)).map(e=>[e.episode_id,e]));
  const list = [...pending.values(), ...items.map(item=>item.episode)].filter(e=>matches(e,query));
  const latest = selected && list.find(e=>e.episode_id===selected.episode_id);
  const active = listOnly || invalid ? null : latest || selected || list[0];
  const filtered = Object.values(filters).some(Boolean);
  const unavailable = !loading && (offline || Boolean(error));
  return <>
    <Toolbar kind={kind} filters={filters} change={update}/>
    {error && <p role="alert">{error} <button onClick={()=>reload(v=>v+1)}>Повторить</button></p>}
    {!invalid && <div className={"columns"+(listOnly ? " list-only" : "")}>
      <section ref={feed} tabIndex={-1} className="panel feed" aria-label="Список событий">
        <div className="feed-head"><h2>События {(!unavailable || list.length>0) && <span>{list.length}{before && "+"}</span>}</h2>
          <span>{loading ? "Обновление…" : unavailable ? "Неполные данные" : "По обновлению"}</span></div>
        <div className="rows">
          {list.map(e=><button key={e.episode_id} className="row" data-row-id={e.episode_id}
            aria-pressed={e.episode_id===active?.episode_id} onClick={()=>open(e)}>
            <b><i className={"level "+e.severity} aria-hidden="true"/>{title(e)}</b>
            <time title="Время обнаружения, UTC">{time(e.detected_at_us)}</time>
            <code>{e.src_ip} → {e.dst_ip}{e.dst_port!=null && ":"+e.dst_port}</code>
            <span className="row-meta">{detector(e)} · {date(e.detected_at_us)} UTC{pending.has(e.episode_id) && " · На диске"}</span>
            <span className={"state "+e.review_status}>{reviews[e.review_status]}
              {e.severity && <span className="severity"> · {severity[e.severity]} важность</span>}
            </span>
          </button>)}
          {!list.length && <div className="empty" aria-live="polite">{loading ? "Загрузка журнала…" :
            unavailable ? "Не удалось получить события." : filtered ?
            <>Нет событий по этим условиям. <button onClick={()=>update(empty)}>Сбросить фильтры</button></> :
            kind==="ml" ? "Пока нет аномалий, найденных только моделями." : "Новых тревог пока нет."}</div>}
          {before && <button className="more" onClick={older} disabled={paging}>{paging ? "Загрузка…" : "Загрузить ещё"}</button>}
        </div>
      </section>
      {!listOnly && (active || (!loading && !unavailable)) && <div ref={detail} className="detail" tabIndex={-1} role="region" aria-label="Карточка события"
        onKeyDown={event=>{if(active && event.key==="Escape") back();}}>{active ?
        <Card key={active.episode_id} event={active} canDecide={canDecide} pin={()=>select(active)} back={back} outside={!matches(active,query)}/> :
        <section className="panel empty"><Icon name={kind==="ml"?"ml":"scan"}/>
          <h2>{filtered ? "Измените условия поиска" : kind==="ml" ? "Оценки моделей" : "Ожидание событий"}</h2>
          <p>{kind==="ml" ? "Здесь появятся сигналы Isolation Forest и LightGBM без срабатывания правил." :
            "Выберите событие в журнале, чтобы увидеть его признаки и историю решений."}</p></section>}
      </div>}
    </div>}
  </>;
}
