import { useState } from "react";
import { api } from "./episodes";
import { Icon } from "./Icon";

export function Brand() {
  return <div className="brand">
    <svg viewBox="0 0 36 40" fill="none" aria-hidden="true">
      <path d="M18 1 34 7v11c0 10-7 16-16 21C9 34 2 28 2 18V7Z" fill="currentColor"/>
      <path d="M3 20h8l4-9 6 17 4-11 2 3h6" stroke="var(--on-accent)" strokeWidth="2.7" strokeLinejoin="round"/>
    </svg>ML-NIDS
  </div>;
}

// The preference is local to this browser. Storage can be disabled on shared workstations.
try {
  if (localStorage.getItem("ml-nids-theme")==="light") document.documentElement.dataset.theme="light";
} catch { /* Use the default theme. */ }

export function ThemeButton() {
  const [light,setLight]=useState(document.documentElement.dataset.theme==="light");
  const label=light ? "Включить тёмную тему" : "Включить светлую тему";
  return <button type="button" className="icon-button" aria-label={label} title={label} onClick={()=>{
    const theme=light ? "dark" : "light";
    document.documentElement.dataset.theme=theme;
    setLight(!light);
    try { localStorage.setItem("ml-nids-theme",theme); } catch { /* This session only. */ }
  }}><Icon name={light?"moon":"sun"}/></button>;
}

export function Login({onLogin}: {onLogin: () => void}) {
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
      <div className="login-head"><Brand/><ThemeButton/></div>
      <h1>Вход в панель</h1>
      <p>Мониторинг сетевых угроз</p>
      <label htmlFor="username">Логин</label>
      <input id="username" name="username" autoComplete="username" required autoFocus/>
      <label htmlFor="password">Пароль</label>
      <div className="password"><input id="password" name="password" type={show ? "text":"password"}
        autoComplete="current-password" required/>
        <button type="button" aria-pressed={show} aria-label={show ? "Скрыть пароль":"Показать пароль"}
          onClick={() => setShow(!show)}><Icon name={show?"hidden":"eye"}/></button></div>
      {message && <p role="alert">{message}</p>}
      <button className="primary" disabled={busy}>{busy ? "Проверка…" : "Войти"}<Icon name="arrow"/></button>
    </form>
  </main>;
}
