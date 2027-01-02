export const models = ["isolation_forest", "lightgbm"] as const;
export const modelNames = {isolation_forest: "Isolation Forest", lightgbm: "LightGBM"};
type Assessment = {
  version: string; score: number; triggered: boolean; predicted_class?: string;
  interval_id?: string; confirmed_by_repeat?: boolean;
  deviations?: {feature: string; value: number; benign_p99: number}[];
};
export type Episode = {
  assessments?: Partial<Record<typeof models[number], Assessment>>;
  features?: Record<string, number>;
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
    source_count?: number; source_cap?: number; min_gap_ms?: number; max_payload_bytes?: number; delayed_resets?: boolean;
    null_flag_count?: number; fin_only_count?: number; xmas_flag_count?: number;
  };
  // Older port scan cards predate the five-second context.
  context?: {
    window_ms: number; source_packets: number; source_ports: number; source_hosts: number;
    target_packets: number; target_sources: number; service_packets: number; service_sources: number;
  };
};

export type Change = { cursor: string; episode: Episode };
export type Page = { head: string; items: Change[]; has_more: boolean };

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
export const titles: Record<string, string> = {
  anomaly: "Аномалия без классификации", brute_force: "Возможный перебор паролей",
  dos: "Возможный отказ в обслуживании", ddos: "Возможный DDoS",
  port_scan: "Сканирование портов",
  horizontal_scan: "Горизонтальное сканирование",
  multi_target_scan: "Сканирование множества узлов",
  syn_flood: "SYN-флуд", udp_flood: "UDP-флуд", icmp_flood: "ICMP-флуд",
  distributed_udp_flood: "Распределённый UDP-флуд",
  slow_tcp: "Медленные TCP-соединения",
  syn_ack_imbalance: "Дисбаланс SYN и ACK",
  large_icmp: "Крупный пакет ICMP",
  tcp_flag_anomaly: "Аномальные флаги TCP",
};
export function eventType(e: Episode) {
  return e.rule || (e.assessments?.lightgbm?.triggered && e.assessments.lightgbm.predicted_class) || "anomaly";
}
export const title = (e: Episode) => titles[eventType(e)] ?? eventType(e);
export const signaled = (e: Episode) => models.some(key => e.assessments?.[key]?.triggered);
export const detector = (e: Episode) => !e.rule ? "Только ML" : signaled(e) ? "Правило + ML" : "Правило";
const features: Record<string,string> = {
  packet_count:"Пакеты", payload_bytes:"Полезная нагрузка, байт", iat_mean_ms:"Средний интервал, мс",
  syn_count:"Пакеты SYN", ack_count:"Пакеты ACK", duration_ms:"Длительность, мс",
  source_ports:"Порты назначения", source_hosts:"Узлы назначения",
  service_short_tcp_per_sec:"Короткие TCP-обмены в секунду", target_packets:"Пакеты к цели",
};
export const featureName = (key: string) => features[key] ?? key;
export const date = (us: number) => new Date(us / 1000).toLocaleDateString("ru-RU", {timeZone: "UTC"});
export const time = (us: number) => new Date(us / 1000).toISOString().slice(11, 19);
