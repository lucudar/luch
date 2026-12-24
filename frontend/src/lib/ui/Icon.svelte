<script lang="ts">
  // One stroke icon set (24px grid, 1.75 stroke), drawn for this app.
  let { name, size = 18, stroke = 1.75 }: { name: string; size?: number; stroke?: number } = $props();
  const P: Record<string, string> = {
    power: 'M12 3v8 M6.3 6.8a8 8 0 1 0 11.4 0',
    home: 'M4 11l8-6.5 8 6.5 M6 9.5V20h12V9.5',
    servers: 'M4 5h16v5H4z M4 14h16v5H4z M8 7.5h.01 M8 16.5h.01',
    subs: 'M5 5a14 14 0 0 1 14 14 M5 11a8 8 0 0 1 8 8 M6 18h.01',
    route: 'M6 3v6a4 4 0 0 0 4 4h4a4 4 0 0 1 4 4v4 M6 21v-4 M18 3v3 M3 6l3-3 3 3 M15 6l3-3 3 3',
    settings: 'M4 7h10 M18 7h2 M4 17h4 M12 17h8 M16 4.5v5 M10 14.5v5',
    log: 'M4 5h16v14H4z M7.5 10l2.5 2-2.5 2 M12.5 14.5h4',
    plus: 'M12 5v14 M5 12h14',
    refresh: 'M20 11a8 8 0 0 0-14.6-4.5L4 8 M4 4v4h4 M4 13a8 8 0 0 0 14.6 4.5L20 16 M20 20v-4h-4',
    trash: 'M5 7h14 M10 7V5h4v2 M7 7l1 13h8l1-13',
    clipboard: 'M9 4h6v3H9z M9 5.5H6V21h12V5.5h-3',
    check: 'M5 12.5l4.5 4.5L19 7.5',
    x: 'M6 6l12 12 M18 6L6 18',
    alert: 'M12 4l9 16H3z M12 10v4 M12 17.2h.01',
    arrow: 'M5 12h14 M13 6l6 6-6 6',
    chevron: 'M9 6l6 6-6 6',
    down: 'M6 9l6 6 6-6',
    external: 'M14 4h6v6 M20 4l-9 9 M18 14v6H4V6h6',
    copy: 'M9 9h11v11H9z M5 15V4h11',
    download: 'M12 4v11 M7 10l5 5 5-5 M5 20h14',
    zap: 'M13 3L5 13.5h6L10 21l9-11h-6z',
    shield: 'M12 3l7.5 3v5.5c0 4.6-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.9-7.5-9.5V6z',
    lock: 'M6 11h12v9H6z M8.5 11V8a3.5 3.5 0 0 1 7 0v3',
    globe: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z M3.5 9h17 M3.5 15h17 M12 3c-3 3.5-3 14.5 0 18 M12 3c3 3.5 3 14.5 0 18',
    app: 'M4 5h16v14H4z M4 9h16',
    help: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z M9.5 9.5a2.5 2.5 0 0 1 4.8 1c0 1.7-2.3 2-2.3 3.5 M12 17.2h.01',
    sun: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z M12 2.5v2 M12 19.5v2 M4.6 4.6l1.4 1.4 M18 18l1.4 1.4 M2.5 12h2 M19.5 12h2 M4.6 19.4L6 18 M18 6l1.4-1.4',
    arrowdown: 'M12 5v14 M6 13l6 6 6-6',
    arrowup: 'M12 19V5 M6 11l6-6 6 6',
    more: 'M6 12h.01 M12 12h.01 M18 12h.01',
    info: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z M12 11v5 M12 7.8h.01',
    megaphone: 'M4 10v4h3l7 4V6L7 10z M17.5 9.5a3.5 3.5 0 0 1 0 5',
    gauge: 'M4.5 17a8 8 0 1 1 15 0 M12 13l3.5-4',
    chart: 'M5 20V12 M10 20V6 M15 20v-9 M20 20V9',
    star: 'M12 3.8l2.5 5.1 5.6.8-4 3.9.9 5.6-5-2.6-5 2.6.9-5.6-4-3.9 5.6-.8z',
    search: 'M10.5 4a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13z M15.5 15.5L20 20',
    qr: 'M4 4h6v6H4z M14 4h6v6h-6z M4 14h6v6H4z M14 14h2v2h-2z M18 14h2 M14 18h2v2 M18 18h2v2h-2',
    sort: 'M7 4v16 M4 7l3-3 3 3 M17 20V4 M14 17l3 3 3-3',
    play: 'M8 5.5v13l10-6.5z',
    wrench: 'M14.5 6.5a4 4 0 0 0 5 5L12 19a2.1 2.1 0 0 1-3-3l7.5-7.5 M14.5 6.5L17 4',
  };
</script>

<svg class="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width={stroke}
  stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  <path d={P[name] ?? P.help} />
</svg>
