import { useEffect, useState } from "react";
import { api, time, title, type Episode } from "./episodes";
import { periods, type Period, type Journal, type Filters } from "./Filters";
import { Icon } from "./Icon";
import "./overview.css";

type Sample = {bucket:number; packets:number; bytes:number};
type Unit = "packets" | "bytes";
type Flows = {
  packets:number; bytes:number; intervals:number; series:Sample[];
  sources:{ip:string; packets:number}[]; protocols:{protocol:string; packets:number}[];
};
type Summary = {
  from_us:number; until_us:number; flows:Flows | null;
  alerts:{head:string; threats:number; ml:number; unreviewed:number; unreviewed_ml:number; confirmed:number; false_positive:number} | null;
};
type Inspect = (kind:Journal, conditions:Partial<Filters>)=>void;
const format=(value:number)=>value.toLocaleString("ru-RU");
const percent=(value:number,total:number)=> (total ? 100*value/total : 0)
  .toLocaleString("ru-RU",{maximumFractionDigits:1})+"%";
const bytes=(value:number)=>{
  const unit=Math.min(4,Math.floor(Math.log(Math.max(1,value))/Math.log(1024)));
  return (value/1024**unit).toLocaleString("ru-RU",{maximumFractionDigits:1})+" "+["Б","КиБ","МиБ","ГиБ","ТиБ"][unit];
};

function Traffic({flows, start, end, unit, setUnit}: {
  flows:Flows; start:number; end:number; unit:Unit; setUnit:(unit:Unit)=>void;
}) {
  const [cursor,point]=useState<number | null>(null);
  const [table,setTable]=useState(false);
  const values=Array<number>(30).fill(0);
  for (const sample of flows.series) values[sample.bucket]=sample[unit];
  const peak=Math.max(...values);
  const scale=10**Math.floor(Math.log10(Math.max(1,peak)));
  const limit=Math.ceil(peak/scale*2)*scale/2;
  const top=Math.max(4,Math.ceil(limit/4)*4); // Four equal steps, including small packet counts.
  const value=unit==="bytes" ? bytes : format;
  const stamp=(index:number)=>time(start+(end-start)*index/30);
  const interval=(index:number)=>stamp(index)+" – "+stamp(index+1);
  const step=(end-start)/30_000_000;
  const duration=step<60 ? step+" с" : step/60+" мин";
  // One point at the centre of each fixed time bucket. Keep the end buckets
  // visible even when the only traffic arrived at the edge of the period.
  const points=values.map((v,i)=>(i*20+10)+","+(180-180*v/top)).join(" ");
  const line="M0,"+(180-180*values[0]/top)+" L"+points+" H600";
  const peakIndex=values.indexOf(peak);
  const active=cursor ?? peakIndex;
  const position=(active+.5)*100/30;
  return <>
    <div className="panel-title"><h2>Сетевой трафик</h2>
      <div className="switch" role="group" aria-label="Единицы трафика">
        <button aria-pressed={unit==="packets"} onClick={()=>setUnit("packets")}>Пакеты</button>
        <button aria-pressed={unit==="bytes"} onClick={()=>setUnit("bytes")}>Байты</button>
      </div>
    </div>
    <div className="totals" data-unit={unit}>
      <strong>{value(flows[unit])}</strong>
      <span>{unit==="bytes"?"полезной нагрузки":"пакетов"}</span>
      <span>Сводок · {format(flows.intervals)}</span>
      {peak>0 && <span className="peak">Пик за {duration} · <b>{value(peak)}</b></span>}
    </div>
    {!flows.intervals ? <p className="empty">Сводок за этот период пока нет. Проверьте состояние сенсора или выберите другой период.</p> :
    table ? <div className="samples" tabIndex={0} role="region" aria-label="Значения графика">
      <table>
        <thead><tr><th>Интервал UTC</th><th>{unit==="bytes"?"Байты":"Пакеты"}</th></tr></thead>
        <tbody>{values.map((v,i)=><tr key={i}><td>{interval(i)}</td><td>{format(v)}</td></tr>)}</tbody>
      </table>
    </div> : <div className="plot">
      {[0,1,2,3,4].map(tick=><div key={tick} className="gridline" style={{bottom:tick*25+"%"}}>
        <span>{value(top*tick/4)}</span></div>)}
      <svg viewBox="0 0 600 180" preserveAspectRatio="none" role="img"
        aria-label={"Трафик за 30 интервалов. Максимум "+value(peak)+" за "+interval(peakIndex)+" UTC"}>
        <defs>
          <linearGradient id="traffic-fill" x1="0" x2="0" y1="0" y2="1">
            <stop stopColor="currentColor" stopOpacity=".36"/>
            <stop offset="1" stopColor="currentColor" stopOpacity=".02"/>
          </linearGradient>
        </defs>
        <path d={line+" V180 H0Z"} fill="url(#traffic-fill)"/>
        <path d={line} fill="none" stroke="currentColor" strokeLinejoin="round" strokeWidth="2.5" vectorEffect="non-scaling-stroke"/>
      </svg>
      {cursor!=null && <div className="guide" style={{left:position+"%"}}/>}
      {(peak>0 || cursor!=null) && <span className="marker" style={{left:position+"%",bottom:values[active]*100/top+"%"}}/>}
      <input type="range" min="0" max="29" aria-label="Интервал графика" value={cursor??29}
        aria-valuetext={interval(cursor??29)+" UTC · "+value(values[cursor??29])}
        onPointerMove={event=>{
          if(event.pointerType!=="mouse") return;
          const rect=event.currentTarget.getBoundingClientRect();
          point(Math.min(29,Math.max(0,Math.floor((event.clientX-rect.left)*30/rect.width))));
        }}
        onPointerLeave={event=>{if(event.pointerType==="mouse" && !event.currentTarget.matches(":focus-visible")) point(null);}}
        onFocus={()=>point(cursor??29)} onChange={e=>point(Number(e.target.value))} onBlur={()=>point(null)}
        onKeyDown={e=>{if(e.key==="Escape") point(null);}}/>
      {cursor!=null && <div className="tooltip" style={{
        left:`clamp(min(50%, 5.5rem), ${position}%, max(50%, 100% - 5.5rem))`, bottom:values[active]<top/2 ? "56%" : "6%"}}>
        {interval(cursor)} UTC<br/><strong>{value(values[cursor])}</strong></div>}
      <div className="axis">{[0,6,12,18,24,30].map(i=>
        <span key={i} style={{left:i*100/30+"%"}}>{stamp(i).slice(0,5)}</span>)}</div>
    </div>}
    <div className="footnote"><Icon name="clock"/>Приём в UTC · интервал {duration}
      {flows.intervals>0 && <button onClick={()=>setTable(!table)}>{table?"К графику":"Таблица"}</button>}
    </div>
  </>;
}

function SummaryList({alerts:a,inspect}: {alerts:NonNullable<Summary["alerts"]>; inspect:Inspect}) {
  const total=a.threats+a.ml;
  return <>
    <div className="panel-title"><h2>События сегмента</h2><span>Всего · {format(total)}</span></div>
    {(["threats","ml"] as const).map(kind=>{
      const pending=kind==="ml" ? a.unreviewed_ml : a.unreviewed-a.unreviewed_ml;
      const name=kind==="ml" ? "Аномалии ML" : "Угрозы";
      return <div key={kind} className={"jump "+kind}>
        <button onClick={()=>inspect(kind,{})}><span><Icon name={kind}/></span>{name}
          <b>{format(a[kind])}</b><Icon name="chevron"/></button>
        {pending>0 && <button className="pending" aria-label={name+". Не проверено · "+format(pending)}
          onClick={()=>inspect(kind,{status:"unreviewed"})}>Не проверено · {format(pending)}<Icon name="arrow"/></button>}
      </div>;
    })}
    <h3>Статус проверки</h3>
    <div className="ratio" aria-hidden="true">
      {[a.unreviewed,a.confirmed,a.false_positive].map((count,i)=>
        <span key={i} style={{flexGrow:count}} hidden={!count}/>)}
    </div>
    <div className="breakdown"><span>Не проверено</span><strong>{format(a.unreviewed)}</strong></div>
    <div className="breakdown"><span>Подтверждено</span><strong>{format(a.confirmed)}</strong></div>
    <div className="breakdown"><span>Ложные тревоги</span><strong>{format(a.false_positive)}</strong></div>
  </>;
}

function Protocols({flows}: {flows:Flows}) {
  const total=flows.packets;
  let consumed=0;
  return <section className="panel protocols"><h2>Протоколы</h2>
    {!total ? <p className="empty">Нет пакетов для распределения по протоколам.</p> :
    <div className="mix">
      <svg viewBox="0 0 120 120" className="ring" aria-hidden="true">
        {flows.protocols.map(({protocol,packets})=>{
          const offset=consumed, share=packets*100/total;
          consumed+=share;
          const gap=share===100 ? 0 : Math.min(1,share/4);
          return <circle key={protocol} className={protocol} cx="60" cy="60" r="50" fill="none" strokeWidth="12" pathLength="100"
            stroke="currentColor" strokeDasharray={(share-gap)+" "+(100-share+gap)} strokeDashoffset={-offset} transform="rotate(-90 60 60)"/>;
        })}
        <text x="60" y="59" textAnchor="middle">{percent(flows.protocols[0].packets,total)}</text>
        <text x="60" y="75" textAnchor="middle">{flows.protocols[0].protocol}</text>
      </svg>
      <div className="legend-list">{flows.protocols.map(({protocol,packets})=><div className="protocol" key={protocol}>
        <span><i className={protocol}/>{protocol}</span><b>{format(packets)}</b>
        <span>{percent(packets,total)}</span>
      </div>)}</div>
    </div>}
  </section>;
}

export function Overview({period,setPeriod,inspect,signOut}:{
  period:Period; setPeriod:(period:Period)=>void; inspect:Inspect; signOut:()=>void;
}) {
  const [report,setReport]=useState<Summary|null>(null);
  const [unit,setUnit]=useState<Unit>("packets");
  const [failed,fail]=useState(false);
  const [busy,working]=useState(false);
  const [refresh,update]=useState(0);
  useEffect(()=>{
    const controller=new AbortController();
    const signal=controller.signal;
    let timer:number;
    async function read() {
      working(true);
      try {
        const response=await fetch(api+"overview?period="+period,{signal});
        if (response.status===401) return signOut();
        if (!response.ok) throw Error();
        const result:Summary=await response.json();
        if (!signal.aborted) {setReport(result); fail(false);}
      } catch {
        if (!signal.aborted) fail(true);
      } finally {
        if (!signal.aborted) {
          working(false);
          timer=window.setTimeout(read,15000);
        }
      }
    }
    read();
    return ()=>{controller.abort();clearTimeout(timer);};
  },[period,refresh,signOut]);
  // Surface new alerts immediately, even while the next traffic snapshot is pending.
  const head=report?.alerts?.head;
  const [recent,show]=useState<Episode|null>(null);
  useEffect(()=>{
    if (!head) return;
    const stream=new EventSource(api+"episodes/stream?after="+head);
    stream.onmessage=event=>{
      const e:Episode=JSON.parse(event.data);
      if (e.revision===1 && e.review_status==="unreviewed") show(e);
      else show(old=>old?.episode_id===e.episode_id ? null : old);
    };
    return ()=>stream.close();
  },[head]);

  const flows=report?.flows;
  return <>
    <div className="period">
      <div className="switch" role="group" aria-label="Период обзора">
        {(Object.keys(periods) as Period[]).map(key=><button key={key} aria-pressed={period===key}
          onClick={()=>{if(key!==period){setReport(null);setPeriod(key);}}}>{periods[key]}</button>)}
      </div>
      <button className="refresh icon-button" disabled={busy} onClick={()=>update(v=>v+1)} aria-label="Обновить обзор" title="Обновить обзор"><Icon name="refresh"/></button>
    </div>
    {recent && <div className="recent" aria-live="polite">
      <button onClick={()=>inspect(recent.rule?"threats":"ml",{q:recent.episode_id,period:""})}>
        <Icon name={recent.rule?"threats":"ml"}/>Новое событие · {title(recent)} · {recent.src_ip} · {time(recent.detected_at_us)} UTC <Icon name="arrow"/>
      </button>
      <button onClick={()=>show(null)} aria-label="Скрыть уведомление"><Icon name="close"/></button>
    </div>}
    {failed && <p role="alert">Обзор не обновлён. Проверьте подключение и повторите запрос.</p>}
    {!report && !failed && <div className="skeleton" aria-live="polite">Загружаем данные сегмента…</div>}
    {report && <div className="overview">
      <section className="panel traffic">{flows ?
        <Traffic flows={flows} start={report.from_us} end={report.until_us} unit={unit} setUnit={setUnit}/> :
        <p className="notice">Хранилище сводок недоступно. Данные трафика не получены.</p>}</section>
      <section className="panel summary">{report.alerts ? <SummaryList alerts={report.alerts} inspect={inspect}/> :
        <p className="notice">История событий недоступна. Последние тревоги с диска доступны в журнале.</p>}</section>
      {flows && <>
        <section className="panel sources"><div className="panel-title"><h2>Активные источники</h2><span>По числу пакетов</span></div>
          {flows.sources.length>0 && <div className="source-head"><span>IP-адрес</span><span>Доля пакетов</span><span>Пакеты</span></div>}
          {flows.sources.map(({ip,packets})=><button key={ip} onClick={()=>inspect("threats",{q:ip})}
            aria-description="Доля и число пакетов. Открыть угрозы для этого IP-адреса." title="Перейти к угрозам узла">
            <code>{ip}</code>
            <span className="share"><meter aria-hidden="true" min={0} max={flows.packets || 1} value={packets}/>{percent(packets,flows.packets)}</span>
            <b>{format(packets)}</b><Icon name="chevron"/>
          </button>)}
          {!flows.sources.length && <p className="empty">Пока нет данных об источниках.</p>}
        </section>
        <Protocols flows={flows}/>
      </>}
    </div>}
    {report && <div className="timestamp">Сводка на {time(report.until_us)} UTC · обновление каждые 15 с</div>}
  </>;
}
