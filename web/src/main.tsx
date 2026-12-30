import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api } from "./episodes";
import { Monitor, type MonitorStatus } from "./Monitor";
import { Icon } from "./Icon";
import { Brand, Login } from "./Login";
import { JournalView } from "./Journal";
import { Overview } from "./Overview";
import { Admin, roles, type Account } from "./Admin";
import { empty, type Journal, type Filters, type Period } from "./Filters";
import "./style.css";

const sections = {overview: "Обзор", threats: "Угрозы", ml: "Аномалии ML", users: "Пользователи"};
type Section = keyof typeof sections;

function Workspace({user, signOut}: {user:Account; signOut:()=>void}) {
  const [tab, go] = useState<Section>("overview");
  const [filters, setFilters] = useState({threats:empty, ml:empty});
  const [period, setPeriod] = useState<Period>("1h");
  const [status, setStatus] = useState<MonitorStatus | null>(null);
  const [live, setLive] = useState(false);
  const [offline, setOffline] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    const signal = controller.signal;
    let timer: number;
    async function poll() {
      try {
        const response = await fetch(api + "status", {signal});
        if (response.status === 401) return signOut();
        if (!response.ok) throw Error();
        setStatus(await response.json());
      } catch {
        if (!signal.aborted) setStatus(null);
      }
      if (!signal.aborted) timer = window.setTimeout(poll, 1000);
    }
    poll();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [signOut]);

  async function logout() {
    try {
      const response = await fetch(api + "session", {method:"DELETE"});
      if (!response.ok) throw Error();
      signOut();
    } catch { setError("Не удалось завершить сеанс. Повторите попытку."); }
  }

  function navigate(next: Section) {
    if (tab===next) return;
    setError(""); setLive(false); setOffline(false); go(next);
  }
  function inspect(kind: Journal, conditions: Partial<Filters>) {
    setFilters(old => ({...old, [kind]:{...empty, period, ...conditions}}));
    navigate(kind);
  }

  const heading = tab === "threats" ? "Журнал угроз" : tab === "overview" ? "Обзор сегмента" : sections[tab];
  const journal = tab === "threats" || tab === "ml";
  const connected = journal ? live : Boolean(status);
  useEffect(() => {
    document.title = heading + " · ML-NIDS";
    return () => { document.title = "ML-NIDS · Мониторинг сети"; };
  }, [heading]);
  return <>
    <header><div className="bar"><Brand/>
      <nav aria-label="Разделы панели">
        {(Object.keys(sections) as Section[]).filter(key => key!=="users" || user.roles.includes("admin"))
          .map(key => <button key={key} aria-current={tab===key ? "page" : undefined} onClick={() => navigate(key)}>
            <Icon name={key}/>{sections[key]}
          </button>)}
      </nav>
      <span className="account"><Icon name="user"/><div><strong>{user.username}</strong><small>{user.roles.map(role => roles[role]).join(" · ")}</small></div></span>
      <button className="exit" onClick={logout} aria-label="Выйти" title="Выйти"><Icon name="exit"/></button>
    </div></header>
    <main className="workspace">
      <div className="title">
        <h1>{heading}</h1>
        <span role="status" className={connected ? "live" : "offline"}>{connected ? "Подключено" : "Подключение…"}</span>
      </div>
      {tab!=="users" && <Monitor status={status} offline={offline}/>}
      {error && <p role="alert">{error}</p>}
      {tab==="overview" && <Overview period={period} setPeriod={setPeriod} inspect={inspect} signOut={signOut}/>}
      {journal && <JournalView key={tab} kind={tab} filters={filters[tab]} change={value => setFilters(old => ({...old,[tab]:value}))}
        canDecide={user.roles.includes("analyst")} alerts={status?.queue.alerts ?? []}
        setLive={setLive} setOffline={setOffline} signOut={signOut}/>}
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
