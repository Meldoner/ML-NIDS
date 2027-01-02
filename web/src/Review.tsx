import { useEffect, useState } from "react";
import { api, date, time, type Episode } from "./episodes";

export const reviews = { unreviewed: "Не проверено", confirmed: "Подтверждено", false_positive: "Ложная тревога" };
type Decision = {
  decision_id: string; actor: string; decided_at: string;
  previous_status: Episode["review_status"] | null;
  review_status: Episode["review_status"];
};

export function Review({episode, canDecide, pin}: {episode: Episode; canDecide: boolean; pin: () => void}) {
  const url = api + "episodes/" + encodeURIComponent(episode.episode_id) + "/reviews";
  const [pending, setPending] = useState(false);
  const [queued, setQueued] = useState<number | null>(null);
  const [message, setMessage] = useState("");
  const [open, setOpen] = useState(false);
  const [history, setHistory] = useState<Decision[] | null>(null);
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    setUnavailable(false);
    setHistory(null);
    fetch(url, {signal: controller.signal}).then(async response => {
      if (!response.ok) throw Error();
      const entries = await response.json();
      if (!controller.signal.aborted) setHistory(entries);
    }).catch(() => { if (!controller.signal.aborted) setUnavailable(true); });
    return () => controller.abort();
  }, [open, url, episode.revision]);

  async function submit(status: Decision["review_status"]) {
    pin();
    setPending(true);
    setMessage("");
    try {
      const response = await fetch(url, {method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({revision: episode.revision, status})});
      if (response.status === 202) {
        setQueued(episode.revision);
        return;
      }
      if (response.status === 409) setMessage("Карточка изменилась или решение уже в очереди. Проверьте текущий статус.");
      else if ([401, 403].includes(response.status)) setMessage("Нет права на изменение. Войдите заново.");
      else setMessage("Сохранение не подтверждено. Проверьте доступ и состояние хранилища.");
    } catch { setMessage("Нет подтверждения от сервера. Проверьте историю перед повтором."); }
    finally { setPending(false); }
  }

  return <section className="review" aria-label="Решение аналитика">
    {!canDecide && <p className="muted">Только просмотр. Для изменения статуса нужна роль аналитика.</p>}
    {canDecide && <div className="actions">
      {episode.review_status !== "confirmed" &&
        <button className="confirm" disabled={pending || queued===episode.revision} onClick={() => submit("confirmed")}>Подтвердить угрозу</button>}
      {episode.review_status !== "false_positive" &&
        <button disabled={pending || queued===episode.revision} onClick={() => submit("false_positive")}>Отметить ложной</button>}
    </div>}
    {queued===episode.revision && <p className="notice" aria-live="polite">Решение принято в очередь. Ожидаем обновления истории.</p>}
    {message && <p className="notice" aria-live="polite">{message}</p>}
    <details onToggle={event => setOpen(event.currentTarget.open)}>
      <summary>История решений</summary>
      {unavailable ? <p>История решений недоступна</p> : !history ? <p>Загрузка…</p> :
        !history.length ? <p>Решений пока нет</p> : history.map(entry => {
          const at = Date.parse(entry.decided_at)*1000;
          return <div key={entry.decision_id} className="entry">
            <strong>{entry.actor}</strong> · {date(at)} {time(at)} UTC
            <div>{entry.previous_status && reviews[entry.previous_status] + " → "}{reviews[entry.review_status]}</div>
          </div>;
        })}
    </details>
  </section>;
}
