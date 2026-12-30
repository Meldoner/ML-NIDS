import { useState } from "react";
import { api } from "./episodes";
import { Icon } from "./Icon";

export function Brand() {
  return <div className="brand"><span><Icon name="pulse"/></span>ML-NIDS</div>;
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
