import { useEffect, useState } from "react";
import { api, time, title, type Episode } from "./episodes";
import { periods, type Period, type Journal, type Filters } from "./Filters";
import { Icon } from "./Icon";
import "./overview.css";

type Sample = {bucket:number; packets:number; bytes:number};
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
const palette:Record<string,string> = {TCP:"#215ed1", UDP:"#108277", ICMP:"#c27820", OTHER:"#8067b1"};
const bytes=(value:number)=>{
  const unit=Math.min(3,Math.floor(Math.log(Math.max(1,value))/Math.log(1024)));
  return (value/1024**unit).toLocaleString("ru-RU",{maximumFractionDigits:1})+" "+["Б","КиБ","МиБ","ГиБ"][unit];
};

function Traffic({flows, start, end}: {flows:Flows; start:number; end:number}) {
  const [unit,setUnit]=useState<"packets"|"bytes">("packets");
  const [cursor,point]=useState<number | null>(null);
  const values=Array<number>(30).fill(0);
  for (const sample of flows.series) values[sample.bucket]=sample[unit];
  const peak=Math.max(1,...values);
  const scale=10**Math.floor(Math.log10(peak));
  const top=Math.max(4,Math.ceil(peak/scale*2)*scale/2);
  const value=unit==="bytes" ? bytes : format;
  const stamp=(index:number)=>time(start+(end-start)*index/30);
  return <>
    <div className="panel-title"><h2>Сетевой трафик</h2>
      <div className="switch" aria-label="Единицы трафика">
        <button aria-pressed={unit==="packets"} onClick={()=>setUnit("packets")}>Пакеты</button>
        <button aria-pressed={unit==="bytes"} onClick={()=>setUnit("bytes")}>Байты</button>
      </div>
    </div>
    <div className="totals">
      <strong>{value(flows[unit])}</strong>
      <span>{unit==="bytes"?"полезной нагрузки":"пакетов"} · {format(flows.intervals)} сводок</span>
    </div>
    {flows.intervals ? <div className="plot" onMouseLeave={()=>point(null)}>
      {[0,1,2,3,4].map(tick=><div key={tick} className="gridline" style={{bottom:tick*25+"%"}}>
        <span>{value(Math.round(top*tick/4))}</span></div>)}
      <svg viewBox="0 0 600 180" preserveAspectRatio="none" role="img" aria-label="Трафик за 30 интервалов">
        {values.map((v,i)=>{
          const height=180*v/top;
          return <g key={i} onMouseEnter={()=>point(i)} onClick={()=>point(i)}>
            <rect x={i*20} y="0" width="20" height="180" fill={cursor===i?"#edf3fc":"transparent"}/>
            <rect x={i*20+2} y={180-height} width="16" height={height} rx="2" fill={cursor===i?"#0a409f":"#3676e6"}/>
          </g>;
        })}
      </svg>
      <input type="range" min="0" max="29" aria-label="Интервал графика" value={cursor??29}
        aria-valuetext={stamp(cursor??29)+" UTC · "+value(values[cursor??29])}
        onFocus={()=>point(cursor??29)} onChange={e=>point(Number(e.target.value))} onBlur={()=>point(null)}/>
      {cursor!=null && <div className="tooltip" style={{left:Math.max(14,Math.min(86,(cursor+.5)*100/30))+"%"}}>
        {stamp(cursor)} – {stamp(cursor+1)}<br/><strong>{value(values[cursor])}</strong></div>}
      <div className="axis">{[0,6,12,18,24,30].map(i=><span key={i}>{stamp(i).slice(0,5)}</span>)}</div>
    </div> : <p className="empty">Сводок за этот период пока нет. Проверьте состояние сенсора или выберите другой период.</p>}
    <div className="footnote"><Icon name="clock"/>Время приёма в UTC · интервал {(end-start)/30000000<60 ?
      (end-start)/30000000+" с" : (end-start)/1800000000+" мин"}</div>
  </>;
}

function SummaryList({alerts:a,inspect}: {alerts:NonNullable<Summary["alerts"]>; inspect:Inspect}) {
  const total=a.threats+a.ml;
  return <>
    <h2>События сегмента</h2>
    {(["threats","ml"] as const).map(kind=>{
      const pending=kind==="ml" ? a.unreviewed_ml : a.unreviewed-a.unreviewed_ml;
      return <div key={kind} className="jump">
        <button onClick={()=>inspect(kind,{})}><Icon name={kind}/>{kind==="ml" ? "Аномалии ML" : "Угрозы"} <b>{format(a[kind])}</b><Icon name="arrow"/></button>
        {pending>0 && <button className="pending" onClick={()=>inspect(kind,{status:"unreviewed"})}>
          Не проверено · {format(pending)}
        </button>}
      </div>;
    })}
    <h3>Статус проверки</h3>
    <svg className="ratio" viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true">
      <rect width="100" height="8" fill={total?"#91a1b6":"#e4eaf3"}/>
      <rect width={total ? 100*(a.confirmed+a.unreviewed)/total : 0} height="8" fill="#087e6e"/>
      <rect width={total ? 100*a.unreviewed/total : 0} height="8" fill="#d78a29"/>
    </svg>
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
          return <circle key={protocol} cx="60" cy="60" r="50" fill="none" strokeWidth="13" pathLength="100"
            stroke={palette[protocol]} strokeDasharray={share+" "+(100-share)} strokeDashoffset={-offset} transform="rotate(-90 60 60)"/>;
        })}
        <text x="60" y="58" textAnchor="middle">{flows.protocols[0].protocol}</text>
        <text x="60" y="75" textAnchor="middle">{Math.round(100*flows.protocols[0].packets/total)}%</text>
      </svg>
      <div>{flows.protocols.map(({protocol,packets})=><div className="protocol" key={protocol}>
        <span><i style={{backgroundColor:palette[protocol]}}/>{protocol}</span><b>{format(packets)}</b>
        <span>{(100*packets/total).toLocaleString("ru-RU",{maximumFractionDigits:1})}%</span>
      </div>)}</div>
    </div>}
  </section>;
}

export function Overview({period,setPeriod,inspect,signOut}:{
  period:Period; setPeriod:(period:Period)=>void; inspect:Inspect; signOut:()=>void;
}) {
  const [report,setReport]=useState<Summary|null>(null);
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
      <div className="switch" aria-label="Период обзора">
        {(Object.keys(periods) as Period[]).map(key=><button key={key} aria-pressed={period===key}
          onClick={()=>{if(key!==period){setReport(null);setPeriod(key);}}}>{periods[key]}</button>)}
      </div>
      <button className="refresh" disabled={busy} onClick={()=>update(v=>v+1)} aria-label="Обновить обзор" title="Обновить обзор"><Icon name="reset"/></button>
    </div>
    {recent && <div className="recent" aria-live="polite">
      <button onClick={()=>inspect(recent.rule?"threats":"ml",{q:recent.episode_id,period:""})}>
        <Icon name={recent.rule?"threats":"ml"}/>Новое событие · {title(recent)} · {recent.src_ip} · {time(recent.detected_at_us)} UTC <Icon name="arrow"/>
      </button>
      <button onClick={()=>show(null)} aria-label="Скрыть уведомление"><Icon name="close"/></button>
    </div>}
    {failed && <p role="alert">Обзор не обновлён. Проверьте подключение и повторите запрос.</p>}
    {!report && !failed && <div className="skeleton" aria-label="Загружаем данные сегмента"/>}
    {report && <div className="overview">
      <section className="panel traffic">{flows ? <Traffic flows={flows} start={report.from_us} end={report.until_us}/> :
        <p className="notice">Хранилище сводок недоступно. Данные трафика не получены.</p>}</section>
      <section className="panel summary">{report.alerts ? <SummaryList alerts={report.alerts} inspect={inspect}/> :
        <p className="notice">История событий недоступна. Последние тревоги с диска доступны в журнале.</p>}</section>
      {flows && <>
        <section className="panel sources"><div className="panel-title"><h2>Активные источники</h2><span>По числу пакетов</span></div>
          {flows.sources.map(({ip,packets})=><button key={ip} onClick={()=>inspect("threats",{q:ip})} title="Перейти к угрозам узла">
            <code>{ip}</code><meter min={0} max={flows.sources[0].packets} value={packets}/><b>{format(packets)}</b><Icon name="arrow"/>
          </button>)}
          {!flows.sources.length && <p className="empty">Пока нет данных об источниках.</p>}
        </section>
        <Protocols flows={flows}/>
      </>}
    </div>}
    {report && <div className="timestamp">Сводка на {time(report.until_us)} UTC · обновление каждые 15 с</div>}
  </>;
}
