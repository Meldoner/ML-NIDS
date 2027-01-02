import { useEffect, useRef, useState, type Dispatch, type SetStateAction } from "react";
import { createRoot } from "react-dom/client";
import { api, type Episode } from "./episodes";
import { Monitor, type MonitorStatus } from "./Monitor";
import { Icon } from "./Icon";
import { Brand, Login, ThemeButton } from "./Login";
import { JournalView, type JournalConnection } from "./Journal";
import { Overview } from "./Overview";
import { Admin, roles, type Account } from "./Admin";
import { empty, type Journal, type Filters, type Period } from "./Filters";
import "./style.css";

const sections = {overview: "Обзор", threats: "Угрозы", ml: "Аномалии ML", users: "Пользователи"};
type Section = keyof typeof sections;

const connectionLabels:Record<JournalConnection,string> = {
  connecting:"Подключение…", live:"Подключено", retrying:"Подключение…",
  invalid:"Проверьте даты", failed:"Журнал недоступен",
};

function PageHead({tab, connection, setAlerts, signOut}: {
  tab:Section; connection:JournalConnection;
  setAlerts:Dispatch<SetStateAction<Episode[]>>; signOut:()=>void;
}) {
  const [status, setStatus] = useState<MonitorStatus | null>(null);
  const heading = tab === "threats" ? "Журнал угроз" : tab === "overview" ? "Обзор сегмента" : sections[tab];
  const state = tab==="threats" || tab==="ml" ? connection : status ? "live" : "connecting";
  useEffect(() => {
    document.title = heading + " · ML-NIDS";
    return () => { document.title = "ML-NIDS · Мониторинг сети"; };
  }, [heading]);

  // Sensor counters change every second. Only queued alerts affect the rest of the workspace.
  useEffect(() => {
    const controller = new AbortController();
    const signal = controller.signal;
    let timer: number;
    async function poll() {
      try {
        const response = await fetch(api + "status", {signal});
        if (response.status === 401) return signOut();
        if (!response.ok) throw Error();
        const next:MonitorStatus = await response.json();
        if (signal.aborted) return;
        setStatus(next);
        const alerts = next.queue.alerts ?? [];
        setAlerts(old => old.length || alerts.length ? alerts : old);
      } catch {
        if (!signal.aborted) {
          setStatus(null);
          setAlerts(old => old.length ? [] : old);
        }
      }
      if (!signal.aborted) timer = window.setTimeout(poll, 1000);
    }
    poll();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [signOut,setAlerts]);

  return <div className="page-head">
    <div className="title">
      <h1>{heading}</h1>
      <span role="status" className={state==="live" ? "live" : "offline"}>{connectionLabels[state]}</span>
    </div>
    {tab!=="users" && <Monitor status={status} offline={state==="retrying"}/>}
  </div>;
}

function Workspace({user, signOut}: {user:Account; signOut:()=>void}) {
  const [tab, go] = useState<Section>("overview");
  const [filters, setFilters] = useState({threats:empty, ml:empty});
  const [period, setPeriod] = useState<Period>("1h");
  const [alerts, setAlerts] = useState<Episode[]>([]);
  const [connection, setConnection] = useState<JournalConnection>("connecting");
  const [error, setError] = useState("");
  const main = useRef<HTMLElement>(null);

  async function logout() {
    try {
      const response = await fetch(api + "session", {method:"DELETE"});
      if (!response.ok) throw Error();
      signOut();
    } catch { setError("Не удалось завершить сеанс. Повторите попытку."); }
  }

  function navigate(next: Section) {
    if (tab===next) return;
    setError(""); setConnection("connecting"); go(next);
    window.scrollTo(0,0);
  }
  function inspect(kind: Journal, conditions: Partial<Filters>) {
    setFilters(old => ({...old, [kind]:{...empty, period, ...conditions}}));
    navigate(kind);
    main.current?.focus({preventScroll:true});
  }

  const journal = tab === "threats" || tab === "ml";
  return <>
    <a className="skip" href="#workspace">К содержимому</a>
    <header><div className="bar"><Brand/>
      <nav aria-label="Разделы панели">
        {(Object.keys(sections) as Section[]).filter(key => key!=="users" || user.roles.includes("admin"))
          .map(key => <button key={key} aria-current={tab===key ? "page" : undefined} onClick={() => navigate(key)}>
            <Icon name={key}/>{sections[key]}
          </button>)}
      </nav>
      <ThemeButton/>
      <div className="account"><span aria-hidden="true">{user.username[0]}</span>
        <div><strong>{user.username}</strong><small>{user.roles.map(role => roles[role]).join(" · ")}</small></div>
      </div>
      <button className="icon-button" onClick={logout} aria-label="Выйти" title="Выйти"><Icon name="exit"/></button>
    </div></header>
    <main className="workspace" id="workspace" ref={main} tabIndex={-1}>
      <PageHead tab={tab} connection={connection} setAlerts={setAlerts} signOut={signOut}/>
      {error && <p role="alert">{error}</p>}
      {tab==="overview" && <Overview period={period} setPeriod={setPeriod} inspect={inspect} signOut={signOut}/>}
      {journal && <JournalView key={tab} kind={tab} filters={filters[tab]} change={value => setFilters(old => ({...old,[tab]:value}))}
        canDecide={user.roles.includes("analyst")} alerts={alerts} offline={connection==="retrying"}
        setConnection={setConnection} signOut={signOut}/>}
      {tab==="users" && user.roles.includes("admin") && <Admin user={user} signOut={signOut}/>}
    </main>
  </>;
}

function App() {
  const [user, setUser] = useState<Account | null>(null);
  const [state, setState] = useState<"loading" | "login" | "error">("loading");
  async function start() {
    setState("loading");
    try {
      const me = await fetch(api+"session");
      if (me.status===401) return setState("login");
      if (!me.ok) throw Error();
      setUser(await me.json());
    } catch { setState("error"); }
  }
  useEffect(() => { start(); }, []);
  if (user) return <Workspace user={user} signOut={() => {setUser(null); setState("login");}}/>;
  if (state==="login") return <Login onLogin={start}/>;
  return <main className="entrance">{state==="loading" ? "Загрузка…" :
    <div role="alert">Панель недоступна. <button onClick={start}>Повторить</button></div>}</main>;
}

createRoot(document.getElementById("root")!).render(<App/>);
