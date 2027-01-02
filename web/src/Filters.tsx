import { useState } from "react";
import { eventType, modelNames, models, signaled, titles, type Episode } from "./episodes";
import { Icon } from "./Icon";
import { reviews } from "./Review";

export type Journal = "threats" | "ml";
export const periods = {"15m": "15 минут", "1h": "1 час", "24h": "24 часа"};
export type Period = keyof typeof periods;
const lengths = {"15m": 900, "1h": 3600, "24h": 86400};
export const empty = {q: "", type: "", detector: "", status: "", period: "", start: "", end: ""};
export type Filters = typeof empty;

const fromUTC = (value: string) => Date.parse(value + "Z") * 1000;

export function rangeError(f: Filters) {
  if (f.period !== "custom") return "";
  for (const value of [f.start, f.end]) {
    if (value && (!Number.isSafeInteger(fromUTC(value)) || fromUTC(value) < 0))
      return "Укажите дату в пределах допустимого диапазона с 1970 года.";
  }
  if (f.end && fromUTC(f.end) <= (f.start ? fromUTC(f.start) : 0))
    return "Конец периода должен быть позже начала.";
  return "";
}

export function params(kind: Journal, f: Filters, now: number) {
  const values = new URLSearchParams({kind});
  for (const key of ["q", "type", "detector", "status"] as const) {
    if (f[key].trim()) values.set(key, f[key].trim());
  }
  if (f.period === "custom") {
    if (f.start) values.set("from_us", String(fromUTC(f.start)));
    if (f.end) values.set("until_us", String(fromUTC(f.end)));
  } else if (f.period) {
    const seconds = lengths[f.period as Period];
    values.set("from_us", String((now - seconds * 1000) * 1000));
  }
  return values;
}

// Apply the same predicates to queued alerts and new SSE revisions.
export function matches(e: Episode, p: URLSearchParams) {
  const type = eventType(e);
  const model = signaled(e);
  if (p.get("kind") === "ml" ? e.rule || !model : !e.rule) return false;
  if (p.has("status") && e.review_status !== p.get("status")) return false;
  if (p.has("type") && type !== p.get("type")) return false;
  if (p.has("from_us") && e.detected_at_us < Number(p.get("from_us"))) return false;
  if (p.has("until_us") && e.detected_at_us >= Number(p.get("until_us"))) return false;
  const detector = p.get("detector");
  if (detector === "rule" && (!e.rule || model)) return false;
  if (detector === "both" && (!e.rule || !model)) return false;
  if (detector === "lightgbm" || detector === "isolation_forest") {
    if (!e.assessments?.[detector]?.triggered) return false;
  }
  const q = p.get("q") ?? "";
  if (/^[0-9]{1,3}(\.[0-9]{1,3}){3}$/.test(q)) return e.src_ip === q || e.dst_ip === q;
  return [e.src_ip, e.dst_ip, e.sensor_id, e.run_id, e.episode_id, type]
    .join(" ").toLowerCase().includes(q.toLowerCase());
}

export function Toolbar({kind, filters: f, change}: {kind: Journal; filters: Filters; change:(f: Filters)=>void}) {
  const [expanded,setExpanded] = useState(false);
  const error = rangeError(f);
  const detectors:Record<string,string> = {rule:"Только правила", both:"Правило + ML", ...modelNames};
  const range = f.period==="custom" ? "Свой период" : periods[f.period as Period];
  const active = [range, titles[f.type], detectors[f.detector], reviews[f.status as keyof typeof reviews]].filter(Boolean);
  return <section className="toolbar" aria-label="Фильтры журнала">
    <label className="lookup">Поиск<Icon name="search"/><input type="search" maxLength={128}
      placeholder="IP, сенсор или ID" aria-label="Поиск по IP, сенсору или ID"
      value={f.q} onChange={event => change({...f,q:event.target.value})}/></label>
    <button className="toggle-filters" aria-controls="journal-filters" aria-expanded={expanded}
      onClick={()=>setExpanded(!expanded)}><Icon name="filters"/>Фильтры{active.length>0 && " · "+active.length}</button>
    {!expanded && active.length>0 && <span className="filter-summary">{active.join(" · ")}</span>}
    <div id="journal-filters">
      <label>Период<select aria-label="Период обнаружения" value={f.period} onChange={e => change({...f,period:e.target.value})}>
        <option value="">Всё время</option>
        {Object.entries(periods).map(([key,label]) => <option key={key} value={key}>{label}</option>)}
        <option value="custom">Свой период</option>
      </select></label>
      <label className="category">Тип события<select value={f.type} onChange={e => change({...f,type:e.target.value})}>
        <option value="">Все типы</option>
        {Object.entries(titles).filter(([key]) => kind==="ml" || !["anomaly","brute_force","dos","ddos"].includes(key))
          .map(([key,label]) => <option key={key} value={key}>{label}</option>)}
      </select></label>
      <label>Детектор<select value={f.detector} onChange={e => change({...f,detector:e.target.value})}>
        <option value="">Все детекторы</option>
        {kind==="threats" && <><option value="rule">{detectors.rule}</option><option value="both">{detectors.both}</option></>}
        {models.map(key => <option key={key} value={key}>{modelNames[key]}</option>)}
      </select></label>
      <label>Статус проверки<select value={f.status} onChange={e => change({...f,status:e.target.value})}>
        <option value="">Все статусы</option>
        {Object.entries(reviews).map(([key,label]) => <option key={key} value={key}>{label}</option>)}
      </select></label>
      <button className="reset" disabled={!Object.values(f).some(Boolean)} onClick={() => change(empty)}><Icon name="reset"/>Сбросить</button>
      {f.period==="custom" && <div className="dates">
        <label>Обнаружено с (UTC)<input type="datetime-local" min="1970-01-01T00:00" value={f.start}
          aria-invalid={Boolean(error)} aria-describedby={error ? "range-error" : undefined} onChange={e => change({...f,start:e.target.value})}/></label>
        <label>До (UTC), не включая<input type="datetime-local" min="1970-01-01T00:00" value={f.end}
          aria-invalid={Boolean(error)} aria-describedby={error ? "range-error" : undefined} onChange={e => change({...f,end:e.target.value})}/></label>
      </div>}
    </div>
    {error && <span role="alert" id="range-error">{error}</span>}
  </section>;
}
