import { useEffect, useRef, useState } from "react";
import { api, date, time } from "./episodes";
import { Icon } from "./Icon";

export const roles = {viewer:"Наблюдатель", analyst:"Аналитик", admin:"Администратор"};
type Role = keyof typeof roles;
export type Account = {username:string; roles:Role[]; disabled:boolean; version:number};
type Audit = {id:number; changed_at:string; actor:string; username:string; previous:Account|null;
  current_state:Account; password_changed:boolean};
const names=(user:Account)=>user.roles.map(role=>roles[role]).join(", ");
const initial:Account={username:"",roles:["viewer"],disabled:false,version:0};
const descriptions = {viewer:"События и история решений", analyst:"Просмотр и разбор тревог", admin:"Просмотр и управление доступом"};

function Editor({account, onSave, cancel, busy}: {
  account:Account; onSave:(account:Account,password:string)=>void; cancel:()=>void; busy:boolean;
}) {
  const [entry,edit]=useState(account);
  const create = !entry.version;
  return <form className="editor" onKeyDown={event=>{
    if (event.key==="Escape" && !busy) cancel();
  }} onSubmit={event=>{
    event.preventDefault();
    onSave(entry,String(new FormData(event.currentTarget).get("password")??""));
  }}>
    <div className="panel-title"><h2>{create?"Новый пользователь":"Изменение доступа"}</h2>
      <button type="button" onClick={cancel} aria-label="Закрыть форму" disabled={busy}><Icon name="close"/></button></div>
    <label>Логин<input autoFocus required readOnly={!create} autoComplete="off" maxLength={32}
      aria-describedby={create ? "login-hint" : undefined}
      pattern="[a-z][a-z0-9._\-]{2,31}" value={entry.username} onChange={e=>edit({...entry,username:e.target.value})}/></label>
    {create && <small id="login-hint">3–32 символа. Начните со строчной латинской буквы. Допустимы цифры, точка, дефис и подчёркивание.</small>}
    <fieldset><legend>Роли</legend>
      {(Object.keys(roles) as Role[]).map(role=><label key={role} className="choice">
        <input type="checkbox" checked={entry.roles.includes(role)} onChange={e=>edit({...entry,
          roles:e.target.checked ? [...entry.roles,role] : entry.roles.filter(r=>r!==role)})}/>
        <span>{roles[role]}<small>{descriptions[role]}</small></span>
      </label>)}
      {!entry.roles.length && <small role="alert">Выберите хотя бы одну роль.</small>}
    </fieldset>
    <label>{create ? "Пароль" : "Новый пароль"}<input name="password" autoComplete="new-password" type="password"
      minLength={15} maxLength={1024} required={create} aria-describedby="password-hint"/></label>
    <small id="password-hint">От 15 символов, до 1024 байт.{!create && " Оставьте поле пустым, чтобы сохранить пароль."}</small>
    {!create && <label className="choice"><input type="checkbox" checked={entry.disabled}
      onChange={e=>edit({...entry,disabled:e.target.checked})}/>Заблокировать вход</label>}
    {!create && <p className="muted">После сохранения пользователю нужно будет войти заново.</p>}
    <div className="actions"><button className="confirm" disabled={busy || !entry.roles.length}>
      {busy ? "Сохранение…" : create ? "Создать аккаунт" : "Сохранить изменения"}</button>
      <button type="button" disabled={busy} onClick={cancel}>Отмена</button></div>
  </form>;
}

export function Admin({user,signOut}: {user:Account; signOut:()=>void}) {
  const [people,setPeople]=useState<Account[]>([]);
  const [history,setHistory]=useState<Audit[]>([]);
  const [selected,select]=useState<Account|null>(null);
  const [error,setError]=useState("");
  const [success,notify]=useState("");
  const [generation,reload]=useState(0);
  const [busy,working]=useState(false);
  const [loading,setLoading]=useState(true);
  const opener=useRef<HTMLButtonElement|null>(null);
  useEffect(()=>{
    if (!selected && !busy && opener.current) {
      opener.current.focus();
      opener.current=null;
    }
  },[selected,busy]);
  useEffect(()=>{
    const controller=new AbortController();
    async function read() {
      try {
        const responses=await Promise.all(["users","account-audit"].map(path=>fetch(api+path,{signal:controller.signal})));
        if (responses.some(r=>r.status===401 || r.status===403)) return signOut();
        if (responses.some(r=>!r.ok)) throw Error();
        const [accounts,audit]=await Promise.all(responses.map(r=>r.json()));
        if (!controller.signal.aborted) {setPeople(accounts);setHistory(audit);}
      } catch {
        if (!controller.signal.aborted) setError("Не удалось обновить список пользователей и журнал доступа.");
      } finally {if (!controller.signal.aborted) setLoading(false);}
    }
    read();
    return ()=>controller.abort();
  },[generation,signOut]);

  function open(account:Account|null, button?:HTMLButtonElement) {
    if (button) opener.current=button;
    select(account);setError("");notify("");
  }
  async function save(entry:Account,password:string) {
    working(true);setError("");notify("");
    const {version,...rest}=entry;
    try {
      const response=await fetch(api+"users",{method:version?"PUT":"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({...rest,...(version?{version}:{}),...(password?{password}:{})})});
      if (response.status===401 || response.status===403) return signOut();
      if (response.status===409) {
        setError(version ? "Аккаунт уже изменён или это последний администратор. Обновите список и проверьте роли." : "Логин уже занят. Выберите другой.");
        return;
      }
      if (response.status===422) {setError("Проверьте логин, выбранные роли и длину пароля.");return;}
      if (!response.ok) throw Error();
      if (entry.username===user.username) return signOut();
      select(null);notify(version?"Права пользователя обновлены.":"Аккаунт создан.");
      reload(v=>v+1);
    } catch {setError("Сохранение не подтверждено. Проверьте подключение и обновите список.");}
    finally {working(false);}
  }
  return <div className="admin">
    {success && <p className="success" aria-live="polite">{success}</p>}
    {error && <p role="alert">{error} <button onClick={()=>{open(null);reload(v=>v+1);}}>Обновить список</button></p>}
    <div className="accounts">
      <section className="panel directory">
        <div className="panel-title"><h2>Учётные записи</h2>
          <button className="solid" disabled={busy} onClick={e=>open(initial,e.currentTarget)}><Icon name="plus"/>Добавить</button></div>
        {loading && <p className="muted">Загрузка аккаунтов…</p>}
        {people.map(person=><button key={person.username} className="person" disabled={busy}
          aria-pressed={person.username===selected?.username} onClick={e=>open(person,e.currentTarget)}>
          <div><strong>{person.username}{person.username===user.username && " (вы)"}</strong>
            <small>{names(person)}</small></div>
          <span className={person.disabled ? "positive" : "available"}>{person.disabled ? "Заблокирован" : "Активен"}</span>
          <Icon name="arrow"/>
        </button>)}
      </section>
      <section className="panel">{selected ?
        <Editor key={selected.username} account={selected} busy={busy} onSave={save} cancel={()=>open(null)}/> :
        <div className="audit"><div className="panel-title"><h2>Журнал доступа</h2>
          <button onClick={()=>reload(v=>v+1)} aria-label="Обновить журнал"><Icon name="reset"/></button></div>
          {history.map(item=>{
            const at=Date.parse(item.changed_at)*1000;
            return <div key={item.id} className="entry">
              <strong>{item.username}</strong><time>{date(at)} · {time(at)} UTC</time>
              <p>{item.previous ? names(item.previous)+" → " : "Создание · "}{names(item.current_state)}</p>
              <small>{item.actor==="@bootstrap"?"Первичная настройка":item.actor}
                {item.current_state.disabled ? " · Вход заблокирован" : item.previous?.disabled ? " · Вход разрешён" : ""}
                {item.password_changed && item.previous && " · Пароль изменён"}</small>
            </div>;
          })}
        </div>}
      </section>
    </div>
  </div>;
}
