export type Episode = {
  episode_id: string;
  revision: number;
  first_seen_us: number;
  detected_at_us: number;
  src_ip: string;
  dst_ip: string;
  dst_port: number;
  sensor_id: string;
  run_id: string;
  batch_id: string;
  interval_ids: string[];
  port_count: number;
  rule: string;
  review_status: "unreviewed" | "confirmed" | "false_positive";
  ml_status: string;
  evidence: { threshold: number; window_ms: number; ports: number[]; protocol: string; partial: boolean };
};

export type Change = { cursor: string; episode: Episode };
export type Page = { items: Change[]; has_more: boolean };

export function merge(current: Change[], changes: Change[]) {
  // A slow history response must not replace a more recent SSE revision.
  const byID = new Map(current.map(item => [item.episode.episode_id, item]));
  for (const item of changes) {
    const {episode_id, revision} = item.episode;
    if (revision > (byID.get(episode_id)?.episode.revision ?? 0)) byID.set(episode_id, item);
  }
  return [...byID.values()].sort((a, b) => Number(BigInt(b.cursor) - BigInt(a.cursor)));
}

export const api = "/api/v2/";
export const title = (e: Episode) => e.rule === "port_scan" ? "Сканирование портов" : e.rule;
export const date = (us: number) => new Date(us / 1000).toLocaleDateString("ru-RU", {timeZone: "UTC"});
export const time = (us: number) => new Date(us / 1000).toISOString().slice(11, 19);
