export type Episode = {
  episode_id: string;
  revision: number;
  first_seen_us: number;
  detected_at_us: number;
  src_ip: string;
  dst_ip: string;
  dst_port?: number;
  sensor_id: string;
  run_id: string;
  batch_id: string;
  interval_ids: string[];
  port_count?: number;
  rule: string;
  severity?: "low" | "medium" | "high";
  review_status: "unreviewed" | "confirmed" | "false_positive";
  ml_status: string;
  evidence: {
    protocol: string; partial: boolean; threshold?: number; window_ms?: number; ports?: number[];
    value?: number; ack_count?: number; max_ack_ratio?: number;
    null_flag_count?: number; fin_only_count?: number; xmas_flag_count?: number;
  };
  // Older port scan cards predate the five-second context.
  context?: {
    window_ms: number; source_packets: number; source_ports: number; source_hosts: number;
    target_packets: number; target_sources: number; service_packets: number; service_sources: number;
  };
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
const titles: Record<string, string> = {
  port_scan: "Сканирование портов",
  horizontal_scan: "Горизонтальное сканирование",
  multi_target_scan: "Сканирование множества узлов",
  syn_flood: "SYN-флуд", udp_flood: "UDP-флуд", icmp_flood: "ICMP-флуд",
  syn_ack_imbalance: "Дисбаланс SYN и ACK",
  large_icmp: "Крупный пакет ICMP",
  tcp_flag_anomaly: "Аномальные флаги TCP",
};
export const title = (e: Episode) => titles[e.rule] ?? e.rule;
export const date = (us: number) => new Date(us / 1000).toLocaleDateString("ru-RU", {timeZone: "UTC"});
export const time = (us: number) => new Date(us / 1000).toISOString().slice(11, 19);
