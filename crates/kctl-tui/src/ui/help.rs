//! Keybindings help overlay.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Stylize;
use ratatui::text::Line;
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};

use super::popup;

pub(super) fn render_help(f: &mut Frame, area: Rect) {
    let rect = popup(area, 70, 76);
    f.render_widget(Clear, rect);
    let text = "Views\n  1 CAI resources   2 Cloud Run   3 Cloud SQL\n  4 Memorystore Redis   5 AlloyDB\n  :cai / :run / :sql / :redis / :alloydb\n  : palette - Tab completes, Up/Down select, Enter runs\n  :layout name,min,status reorder/hide columns (:layout default resets)\n\nScope\n  t toggle/focus scope tree; arrows navigate; Enter rescopes\n  :scope org/<id> | folder/<id> | proj/<id>[,<id>...]\n  :profile <name> switch org profile\n  :bookmark <name> save scope; :go <name|scope> jump (Tab completes)\n  m cycle env-mode filter (ALL/alpha/beta/pro)\n\nResources\n  / live filter: text, ~fuzzy, a|b, key=val, min>0, label:k=v; Esc clears\n  j/k g/G PgUp/PgDn navigate; Space select; Ctrl-a select all; Ctrl-e compact\n  S cycle sort column/direction; - back to previous view\n  Enter inspect raw JSON (arrows scroll, Esc close); y show id\n  x Xray inventory tree (project -> type -> resource)\n\nCloud Storage (:gcs)\n  :gcs open browser; Enter open bucket/folder; Backspace up\n  j/k move; d download object; r refresh; Esc close\n\nCloud Run (:run view)\n  s scale min/max instances (MIN [MAX], - skips a field)\n  n NAT port capacity audit (production projects)\n\nMaintenance (sql/redis/alloydb views)\n  w set window (DAY HOUR [TRACK])   u apply latest maintenance\n  r reschedule (SQL/Redis)   D deny period (AlloyDB)\n  every action previews a dry-run diff; Enter confirms\n  multi-project pro mutations require typing apply\n\nMonitoring (run/sql/redis/alloydb views)\n  M metrics + logs drill-down for the selected resource\n  Tab metrics/logs; [ ] range 1h/6h/24h/7d/30d; r refresh; s severity\n  p pause auto-refresh; R cycle rate 5/15/30/60s\n  j/k navigate charts/logs; Esc close\n\nInvestigation (run/sql/redis/alloydb views)\n  I root-cause cockpit: error groups + alerts + slow traces\n  Tab errors/alerts/traces; Enter drill (trace waterfall + logs); P pulse\n  [ ] range; r refresh; p pause; R rate; Esc back/close. Works without tracing.\n\nDiagnose\n  X per-resource explain: ranked findings from config + logs + alerts\n  j/k scroll; r refresh; A AI narration (needs [defaults.ai]); Esc close\n\nAgent (:agent)\n  :agent open the tool-calling agent; type a question, Enter ask\n  read tools investigate live; scale previews are dry-run only\n  j/k scroll transcript; Esc close\n\nOperations\n  o toggle operations & log drawer (live LRO tracking)\n  R / Ctrl-R refresh discovery + scope\n  --readonly / defaults.readonly disables all mutations\n  q quit   ? this help";
    let p = Paragraph::new(text)
        .block(Block::bordered().title(Line::from(" Keybindings — Esc to close ").bold()))
        .wrap(Wrap { trim: true });
    f.render_widget(p, rect);
}
