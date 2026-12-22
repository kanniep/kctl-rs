//! Keybindings help overlay.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Stylize;
use ratatui::text::Line;
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};

use super::popup;

pub(super) fn render_help(f: &mut Frame, area: Rect, scroll: u16) {
    let rect = popup(area, 70, 76);
    f.render_widget(Clear, rect);
    let text = "Views\n  1 Cloud Run   2 Cloud SQL   3 Memorystore Redis\n  4 AlloyDB   5 CAI resources\n  :cai / :run / :sql / :redis / :alloydb\n  : palette - Tab completes, Up/Down select, Enter runs\n  C / :cols interactive column picker (saves to config.toml)\n  :layout name,min,status reorder/hide columns (:layout default resets)\n\nScope\n  Tab focus scope tree/table; t show/hide tree; Esc back to table\n  j/k move; h/l/arrows/Space fold; Enter rescope; Backspace prev scope\n  P / :scopes interactive scope picker (no org access required)\n  :scope auto | org/<id> | folder/<id> | proj/<id>[,<id>...]\n  :profile <name> switch org profile\n  :bookmark <name> save scope; :go <name|scope> jump (Tab completes)\n  m cycle env-mode filter (ALL/alpha/beta/pro)\n\nLayout\n  bare kctl tui starts on a lazy welcome page (no API calls until you act)\n  + / _ screen mode normal/half/full; F fullscreen pane (diff: whole terminal)\n  drag pane borders or Alt-arrows to resize; tree auto-hides when narrow\n  w wrap inspector/drawer while open; Ctrl-e compact columns (auto when narrow)\n  drag the │ separators between columns to resize; :layout reset-cols resets\n  [defaults.ui] tree_percent bottom_percent min_width detail_wrap\n\nResources\n  / live filter: text, ~fuzzy, a|b, key=val, min>0, label:k=v; Esc clears\n  j/k g/G PgUp/PgDn navigate; Space select; Ctrl-a select all; Ctrl-e compact\n  S cycle sort column/direction; - back to previous view\n  Enter full-screen resource detail (J toggle raw JSON, w wrap, l logs, Esc back)\n  l full-screen live stream logs (f follow, s severity, / filter, r refresh, Esc back)\n  y show resource id\n  x Xray inventory tree (project -> type -> resource)\n\nCloud Storage (:gcs)\n  :gcs open browser; Enter open bucket/folder; Backspace up\n  j/k move; d download object; r refresh; Esc close\n\nCloud Run (:run view)\n  s scale min/max instances (MIN [MAX], - skips a field)\n  n NAT port capacity audit (production projects)\n\nMaintenance (sql/redis/alloydb views)\n  w set window (DAY HOUR [TRACK]; wraps when inspector/drawer open)\n  u apply latest maintenance\n  r reschedule (SQL/Redis)   D deny period (AlloyDB)\n  every action previews a dry-run diff; Enter confirms\n  multi-project pro mutations require typing apply\n\nMonitoring (run/sql/redis/alloydb views)\n  M metrics + logs drill-down for the selected resource\n  Tab metrics/logs; [ ] range 1h/6h/24h/7d/30d; r refresh; s severity\n  p pause auto-refresh; R cycle rate 5/15/30/60s\n  j/k navigate charts/logs; Esc close\n\nInvestigation (run/sql/redis/alloydb views)\n  I root-cause cockpit: error groups + alerts + slow traces\n  Tab errors/alerts/traces; Enter drill (trace waterfall + logs); P pulse\n  [ ] range; r refresh; p pause; R rate; Esc back/close. Works without tracing.\n\nDiagnose\n  X per-resource explain: ranked findings from config + logs + alerts\n  j/k scroll; r refresh; A AI narration (needs [defaults.ai]); Esc close\n\nAgent (:agent)\n  :agent open multi-turn operations agent; Enter ask, Ctrl-C cancel\n  Ctrl-P review staged dry-run proposal in Diff modal (Tab cycles)\n  Up/Down/PgUp/PgDn scroll; Ctrl-L or /clear reset; Esc close\n\nOperations\n  o toggle Operations/API/Log drawer ([ / ] switch All/Ops/API/Log tabs)\n  R / Ctrl-R refresh discovery + scope\n  --readonly / defaults.readonly disables all mutations\n  q quit   ? this help";
    let p = Paragraph::new(text)
        .block(Block::bordered().title(Line::from(" Keybindings — Esc to close ").bold()))
        .wrap(Wrap { trim: true })
        .scroll((scroll, 0));
    f.render_widget(p, rect);
}
