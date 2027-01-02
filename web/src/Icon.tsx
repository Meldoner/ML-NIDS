const paths = {
  overview: "M3 3h7v10H3zM14 3h7v6h-7zM3 17h7v4H3zM14 13h7v8h-7z",
  threats: "M12 2 3 6v6q0 6 9 10 9-4 9-10V6zM12 7v5m0 4h.01",
  ml: "M2 13h4l3-9 5 16 3-7h5M19 3v5m-2.5-2.5h5",
  sun: "M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0zM12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5",
  moon: "M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10Z",
  sensor: "M14 12a2 2 0 1 1-4 0 2 2 0 1 1 4 0ZM7.8 7.8a6 6 0 0 0 0 8.4m8.4 0a6 6 0 0 0 0-8.4M5 5a10 10 0 0 0 0 14m14 0a10 10 0 0 0 0-14",
  chevron: "m9 6 6 6-6 6",
  filters: "M3 7h3m5 0h10M3 17h10m5 0h3M11 7a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0ZM18 17a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0Z",
  refresh: "M21 4v6h-6M3 20v-6h6M4.3 8a8.6 8.6 0 0 1 15-1l1.7 3M3 14l1.7 3a8.6 8.6 0 0 0 15-1",
  users: "M14 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0zM2 21v-2a5 5 0 0 1 5-5h6a5 5 0 0 1 5 5v2M17 3q6 4 0 8m2 3q4 1 3 7",
  back: "M21 12H3m6-6-6 6 6 6",
  reset: "M3 11a9 9 0 1 1 2 7M3 4v7h7",
  plus: "M12 4v16M4 12h16",
  check: "m5 12 4 4 10-10",
  clock: "M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0zM12 6v6l4 2",
  close: "M6 6l12 12M6 18 18 6",
  pulse: "M2 12h5l3-9 4 18 3-9h5",
  scan: "M3 9V4h5m8 0h5v5M3 15v5h5m8 0h5v-5M2 12h20M12 9v6",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6",
  exit: "M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5",
  host: "M3 4h18v13H3zM8 21h8m-4-4v4",
  server: "M3 3h18v7H3zM3 14h18v7H3zM7 6.5h1M7 17.5h1",
  arrow: "M2 12h19m-6-6 6 6-6 6",
  eye: "M1.5 12q10.5-16 21 0-10.5 16-21 0ZM15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
  hidden: "M3 3l18 18M9 5a10 10 0 0 1 3-.5Q18 4.5 22 12a17 17 0 0 1-3 4M6 6q-3 3-4 6 4 7.5 10 7.5a11 11 0 0 0 5-1.5M10 10a3 3 0 0 0 4 4",
  user: "M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0ZM4 21a8 7 0 0 1 16 0",
};

export function Icon({name}: {name: keyof typeof paths}) {
  return <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"
    strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[name]}/></svg>;
}
