//! Key handling: pure state transitions plus Action side effects for the loop.

use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent, MouseEventKind,
};
use tui_input::backend::crossterm::EventHandler;

use crate::app::{Action, App, Focus, FormKind, InputMode, Modal, ViewKind, parse_command};
use kctl_resources::maintenance::MaMutation;

/// Dispatch one terminal event into the app state machine.
pub fn handle(app: &mut App, event: Event) -> Action {
    match event {
        Event::Key(key) if key.kind != KeyEventKind::Release => handle_key(app, key),
        Event::Mouse(mouse) => handle_mouse(app, mouse),
        _ => Action::Nothing,
    }
}

/// Mouse wheel scrolls the explain modal, the ops drawer, or the focused pane.
fn handle_mouse(app: &mut App, mouse: MouseEvent) -> Action {
    let delta = match mouse.kind {
        MouseEventKind::ScrollUp => -3,
        MouseEventKind::ScrollDown => 3,
        _ => return Action::Nothing,
    };
    if matches!(app.modal, Modal::Explain(_)) {
        app.explain_scroll(delta);
        return Action::Nothing;
    }
    if !matches!(app.modal, Modal::None) {
        return Action::Nothing;
    }
    if app.drawer_open {
        app.drawer_scroll = (app.drawer_scroll as i32 + delta).max(0) as u16;
        return Action::Nothing;
    }
    nav(app, delta);
    Action::Nothing
}

fn handle_key(app: &mut App, key: KeyEvent) -> Action {
    // Monitoring drill-down captures keys (separate fn to avoid modal borrows).
    if matches!(app.modal, Modal::Monitor(_)) {
        return handle_monitor_key(app, key);
    }
    if matches!(app.modal, Modal::Investigate(_)) {
        return handle_investigate_key(app, key);
    }
    if matches!(app.modal, Modal::Explain(_)) {
        return handle_explain_key(app, key);
    }
    if matches!(app.modal, Modal::Xray(_)) {
        return handle_xray_key(app, key);
    }
    if matches!(app.modal, Modal::Gcs(_)) {
        return handle_gcs_key(app, key);
    }
    if matches!(app.modal, Modal::Agent(_)) {
        return handle_agent_key(app, key);
    }
    // Action modals capture keys first (form input / diff confirmation).
    match &mut app.modal {
        Modal::Form { kind, input, .. } => {
            let kind = *kind;
            match key.code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Enter => {
                    let value = input.value_and_reset();
                    app.commit_form(kind, &value);
                }
                _ => {
                    input.handle_event(&Event::Key(key));
                }
            }
            return Action::Nothing;
        }
        Modal::Diff {
            need_typed_confirm,
            confirm,
            ..
        } => {
            let typed = *need_typed_confirm;
            match key.code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Enter => return app.confirm_diff(),
                _ if typed => {
                    confirm.handle_event(&Event::Key(key));
                }
                _ => {}
            }
            return Action::Nothing;
        }
        Modal::NatAudit { .. } => {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('n') | KeyCode::Char('q')
            ) {
                app.modal = Modal::None;
            }
            return Action::Nothing;
        }
        Modal::Monitor(_) => {}
        Modal::Investigate(_) => {}
        Modal::Explain(_) => {}
        Modal::Xray(_) => {}
        Modal::Gcs(_) => {}
        Modal::Agent(_) => {}
        Modal::None => {}
    }

    // Command/filter input modes capture all keys next.
    match app.input_mode {
        InputMode::Command | InputMode::Filter => {
            let is_command = app.input_mode == InputMode::Command;
            match key.code {
                KeyCode::Esc => {
                    if app.input_mode == InputMode::Filter {
                        app.filter_text.clear();
                        app.input.reset();
                        app.recompute_filtered();
                    }
                    app.suggestions.clear();
                    app.input_mode = InputMode::Normal;
                }
                KeyCode::Enter => {
                    let value = app.input.value_and_reset();
                    let was_command = app.input_mode == InputMode::Command;
                    app.suggestions.clear();
                    app.input_mode = InputMode::Normal;
                    if was_command {
                        match parse_command(&value) {
                            Ok(cmd) => return app.execute_command(cmd),
                            Err(e) => app.status = e,
                        }
                    }
                }
                KeyCode::Tab if is_command => app.accept_suggestion(),
                KeyCode::Up if is_command => {
                    app.suggestion_sel = app.suggestion_sel.saturating_sub(1);
                }
                KeyCode::Down if is_command => {
                    if !app.suggestions.is_empty() {
                        app.suggestion_sel =
                            (app.suggestion_sel + 1).min(app.suggestions.len() - 1);
                    }
                }
                _ => {
                    app.input.handle_event(&Event::Key(key));
                    if app.input_mode == InputMode::Filter {
                        app.filter_text = app.input.value().to_string();
                        app.recompute_filtered();
                    } else {
                        app.refresh_suggestions();
                    }
                }
            }
            return Action::Nothing;
        }
        InputMode::Normal => {}
    }

    if app.help_open {
        if matches!(
            key.code,
            KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q')
        ) {
            app.help_open = false;
        }
        return Action::Nothing;
    }

    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match key.code {
        KeyCode::Char('q') => app.should_quit = true,
        KeyCode::Char(':') => {
            app.input_mode = InputMode::Command;
            app.input.reset();
            app.refresh_suggestions();
        }
        KeyCode::Char('/') => {
            app.input_mode = InputMode::Filter;
            app.input.reset();
        }
        KeyCode::Char('?') => app.help_open = true,
        KeyCode::Char('S') => app.cycle_sort(),
        KeyCode::Char('-') => {
            if app.view_history.is_empty() {
                app.status = "no previous view".into();
            } else {
                return Action::PrevView;
            }
        }
        KeyCode::Char('t') => {
            app.tree_visible = !app.tree_visible;
            app.focus = if app.tree_visible {
                Focus::Tree
            } else {
                Focus::Table
            };
        }
        KeyCode::Char('o') => {
            app.drawer_open = !app.drawer_open;
            app.drawer_scroll = 0;
        }
        KeyCode::Char('m') => app.cycle_mode(),
        KeyCode::Char('R') => return reload(app),
        KeyCode::Char('r') if ctrl => return reload(app),
        // Maintenance actions (sql/redis/alloydb views; guarded in App).
        KeyCode::Char('w') => app.open_action(FormKind::Window),
        KeyCode::Char('u') => {
            if app.view.service().is_some() {
                app.open_diff(MaMutation::ApplyLatest);
            } else {
                app.status = "maintenance actions require the sql/redis/alloydb view".into();
            }
        }
        KeyCode::Char('r') => app.open_action(FormKind::Reschedule),
        KeyCode::Char('D') => app.open_action(FormKind::Deny),
        // Cloud Run actions (:run view; guarded in App).
        KeyCode::Char('s') => app.open_action(FormKind::Scale),
        KeyCode::Char('n') => app.open_nat(),
        KeyCode::Char('M') => return app.open_monitor(),
        KeyCode::Char('I') => return app.open_investigate(),
        KeyCode::Char('X') => return app.open_explain(),
        KeyCode::Char('x') => return app.open_xray(),
        KeyCode::Char('1') => return Action::SwitchView(ViewKind::Cai),
        KeyCode::Char('2') => return Action::SwitchView(ViewKind::Run),
        KeyCode::Char('3') => return Action::SwitchView(ViewKind::Sql),
        KeyCode::Char('4') => return Action::SwitchView(ViewKind::Redis),
        KeyCode::Char('5') => return Action::SwitchView(ViewKind::AlloyDb),
        KeyCode::Char('j') | KeyCode::Down => nav(app, 1),
        KeyCode::Char('k') | KeyCode::Up => nav(app, -1),
        KeyCode::Left if app.focus == Focus::Tree => {
            app.tree_state.key_left();
        }
        KeyCode::Right if app.focus == Focus::Tree => {
            app.tree_state.key_right();
        }
        KeyCode::Char('g') => nav_edge(app, true),
        KeyCode::Char('G') => nav_edge(app, false),
        KeyCode::PageDown => nav(app, 10),
        KeyCode::PageUp => nav(app, -10),
        KeyCode::Enter => match app.focus {
            Focus::Tree => {
                if let Some(spec) = app.selected_tree_scope() {
                    return Action::Reload(spec);
                }
            }
            Focus::Table => app.open_inspector(),
            Focus::Inspector => {}
        },
        KeyCode::Esc => match app.focus {
            Focus::Inspector => {
                app.focus = Focus::Table;
                app.inspector = None;
            }
            _ => {
                app.selected.clear();
                app.drawer_open = false;
            }
        },
        KeyCode::Char(' ') if app.focus == Focus::Table => app.toggle_selection(),
        KeyCode::Char('a') if ctrl => app.select_all_filtered(),
        KeyCode::Char('e') if ctrl => app.compact = !app.compact,
        KeyCode::Char('y') => {
            if let Some(row) = app.current_row() {
                app.status = format!("id: {}", row.full_name());
            }
        }
        _ => {}
    }
    Action::Nothing
}

fn handle_explain_key(app: &mut App, key: KeyEvent) -> Action {
    match key.code {
        KeyCode::Esc | KeyCode::Char('q') => app.modal = Modal::None,
        KeyCode::Char('r') => return app.explain_refresh(),
        KeyCode::Char('A') => return app.explain_ai(),
        KeyCode::Char('j') | KeyCode::Down => app.explain_scroll(1),
        KeyCode::Char('k') | KeyCode::Up => app.explain_scroll(-1),
        KeyCode::PageDown => app.explain_scroll(10),
        KeyCode::PageUp => app.explain_scroll(-10),
        _ => {}
    }
    Action::Nothing
}

fn handle_agent_key(app: &mut App, key: KeyEvent) -> Action {
    match key.code {
        KeyCode::Esc => app.modal = Modal::None,
        KeyCode::Enter => return app.agent_submit(),
        KeyCode::Up => app.agent_scroll(-1),
        KeyCode::Down => app.agent_scroll(1),
        KeyCode::PageUp => app.agent_scroll(-10),
        KeyCode::PageDown => app.agent_scroll(10),
        KeyCode::Backspace => {
            if let Modal::Agent(state) = &mut app.modal {
                state.input.pop();
            }
        }
        KeyCode::Char(c) => {
            if let Modal::Agent(state) = &mut app.modal
                && !state.running
            {
                state.input.push(c);
            }
        }
        _ => {}
    }
    Action::Nothing
}

fn handle_investigate_key(app: &mut App, key: KeyEvent) -> Action {
    match key.code {
        KeyCode::Esc | KeyCode::Char('q') => {
            app.investigate_back();
            Action::Nothing
        }
        KeyCode::Tab => {
            app.investigate_tab_cycle();
            Action::Nothing
        }
        KeyCode::Char(']') => app.investigate_range(true),
        KeyCode::Char('[') => app.investigate_range(false),
        KeyCode::Char('r') => app.investigate_refresh(),
        KeyCode::Char('p') => {
            app.investigate_toggle_pause();
            Action::Nothing
        }
        KeyCode::Char('R') => {
            app.investigate_cycle_refresh();
            Action::Nothing
        }
        KeyCode::Char('P') => {
            app.investigate_pulse();
            Action::Nothing
        }
        KeyCode::Enter => app.investigate_enter(),
        KeyCode::Char('j') | KeyCode::Down => {
            app.investigate_nav(1);
            Action::Nothing
        }
        KeyCode::Char('k') | KeyCode::Up => {
            app.investigate_nav(-1);
            Action::Nothing
        }
        KeyCode::PageDown => {
            app.investigate_nav(10);
            Action::Nothing
        }
        KeyCode::PageUp => {
            app.investigate_nav(-10);
            Action::Nothing
        }
        _ => Action::Nothing,
    }
}

fn handle_monitor_key(app: &mut App, key: KeyEvent) -> Action {
    match key.code {
        KeyCode::Esc | KeyCode::Char('q') => {
            app.modal = Modal::None;
            Action::Nothing
        }
        KeyCode::Tab => {
            app.monitor_toggle_tab();
            Action::Nothing
        }
        KeyCode::Char(']') => app.monitor_range(true),
        KeyCode::Char('[') => app.monitor_range(false),
        KeyCode::Char('r') => app.monitor_refresh(),
        KeyCode::Char('s') => app.monitor_cycle_severity(),
        KeyCode::Char('p') => {
            app.monitor_toggle_pause();
            Action::Nothing
        }
        KeyCode::Char('R') => {
            app.monitor_cycle_refresh();
            Action::Nothing
        }
        KeyCode::Char('j') | KeyCode::Down => {
            app.monitor_nav(1);
            Action::Nothing
        }
        KeyCode::Char('k') | KeyCode::Up => {
            app.monitor_nav(-1);
            Action::Nothing
        }
        KeyCode::PageDown => {
            app.monitor_nav(10);
            Action::Nothing
        }
        KeyCode::PageUp => {
            app.monitor_nav(-10);
            Action::Nothing
        }
        _ => Action::Nothing,
    }
}

fn handle_xray_key(app: &mut App, key: KeyEvent) -> Action {
    match key.code {
        KeyCode::Esc | KeyCode::Char('q') => app.modal = Modal::None,
        KeyCode::Char('j') | KeyCode::Down => xray_scroll(app, 1),
        KeyCode::Char('k') | KeyCode::Up => xray_scroll(app, -1),
        KeyCode::PageDown => xray_scroll(app, 10),
        KeyCode::PageUp => xray_scroll(app, -10),
        _ => {}
    }
    Action::Nothing
}

fn xray_scroll(app: &mut App, delta: i32) {
    if let Modal::Xray(s) = &mut app.modal {
        s.scroll = if delta >= 0 {
            s.scroll.saturating_add(delta as u16)
        } else {
            s.scroll.saturating_sub((-delta) as u16)
        };
    }
}

/// Keys for the Cloud Storage browser: navigate buckets/folders, drill in,
/// go up, view object metadata, and download.
fn handle_gcs_key(app: &mut App, key: KeyEvent) -> Action {
    if matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) {
        app.modal = Modal::None;
        return Action::Nothing;
    }
    let Modal::Gcs(state) = &mut app.modal else {
        return Action::Nothing;
    };
    let (count, is_objects) = match &state.listing {
        None => (state.buckets.len(), false),
        Some(l) => (l.prefixes.len() + l.objects.len(), true),
    };
    match key.code {
        KeyCode::Down | KeyCode::Char('j') => {
            if count > 0 {
                state.selected = (state.selected + 1).min(count - 1);
            }
            Action::Nothing
        }
        KeyCode::Up | KeyCode::Char('k') => {
            state.selected = state.selected.saturating_sub(1);
            Action::Nothing
        }
        KeyCode::Enter => {
            if state.loading {
                return Action::Nothing;
            }
            if !is_objects {
                let bucket = state.buckets.get(state.selected).map(|b| b.name.clone());
                if let Some(bucket) = bucket {
                    state.loading = true;
                    state.note = None;
                    return Action::LoadGcsObjects {
                        bucket,
                        prefix: String::new(),
                    };
                }
                return Action::Nothing;
            }
            let (folder, obj) = {
                let l = state.listing.as_ref().unwrap();
                if state.selected < l.prefixes.len() {
                    (Some(l.prefixes[state.selected].clone()), None)
                } else {
                    (
                        None,
                        Some(l.objects[state.selected - l.prefixes.len()].clone()),
                    )
                }
            };
            if let Some(prefix) = folder {
                let bucket = state.bucket.clone();
                state.loading = true;
                return Action::LoadGcsObjects { bucket, prefix };
            }
            if let Some(obj) = obj {
                state.note = Some(format!(
                    "{}  {} bytes  {}  {}",
                    obj.name, obj.size, obj.content_type, obj.updated
                ));
            }
            Action::Nothing
        }
        KeyCode::Backspace => {
            if !is_objects || state.loading {
                return Action::Nothing;
            }
            if state.prefix.is_empty() {
                state.listing = None;
                state.bucket = String::new();
                state.selected = 0;
                state.note = None;
                Action::Nothing
            } else {
                let parent = parent_prefix(&state.prefix);
                let bucket = state.bucket.clone();
                state.loading = true;
                Action::LoadGcsObjects {
                    bucket,
                    prefix: parent,
                }
            }
        }
        KeyCode::Char('d') => {
            if !is_objects || state.loading {
                return Action::Nothing;
            }
            let object = {
                let l = state.listing.as_ref().unwrap();
                if state.selected >= l.prefixes.len() {
                    Some(l.objects[state.selected - l.prefixes.len()].name.clone())
                } else {
                    None
                }
            };
            if let Some(object) = object {
                let bucket = state.bucket.clone();
                state.loading = true;
                state.note = Some(format!("downloading {object}…"));
                return Action::DownloadGcs { bucket, object };
            }
            Action::Nothing
        }
        KeyCode::Char('r') => {
            if state.loading {
                return Action::Nothing;
            }
            state.loading = true;
            if is_objects {
                Action::LoadGcsObjects {
                    bucket: state.bucket.clone(),
                    prefix: state.prefix.clone(),
                }
            } else {
                Action::LoadGcsBuckets
            }
        }
        _ => Action::Nothing,
    }
}

/// Parent of a GCS prefix: `a/b/` -> `a/`, `a/` -> ``.
fn parent_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(i) => format!("{}/", &trimmed[..i]),
        None => String::new(),
    }
}

fn reload(app: &App) -> Action {
    match app.spec.clone() {
        Some(spec) => Action::Reload(spec),
        None => Action::Nothing,
    }
}

fn nav(app: &mut App, delta: i32) {
    match app.focus {
        Focus::Tree => {
            if delta > 0 {
                for _ in 0..delta {
                    app.tree_state.key_down();
                }
            } else {
                for _ in 0..(-delta) {
                    app.tree_state.key_up();
                }
            }
        }
        Focus::Table => {
            let len = app.filtered.len();
            if len == 0 {
                return;
            }
            let cur = app.table_state.selected().unwrap_or(0) as i32;
            let next = (cur + delta).clamp(0, len as i32 - 1) as usize;
            app.table_state.select(Some(next));
        }
        Focus::Inspector => {
            if delta > 0 {
                for _ in 0..delta {
                    app.inspector_scroll.scroll_down();
                }
            } else {
                for _ in 0..(-delta) {
                    app.inspector_scroll.scroll_up();
                }
            }
        }
    }
}

fn nav_edge(app: &mut App, top: bool) {
    match app.focus {
        Focus::Tree => {
            if top {
                app.tree_state.select_first();
            } else {
                app.tree_state.select_last();
            }
        }
        Focus::Table => {
            let len = app.filtered.len();
            if len > 0 {
                app.table_state.select(Some(if top { 0 } else { len - 1 }));
            }
        }
        Focus::Inspector => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{AppEvent, GcsState, Row};
    use crossterm::event::KeyEventState;
    use kctl_core::config::default_mode_map;
    use kctl_core::scope::ScopeSpec;
    use kctl_gcp::storage::{Bucket, GcsListing, GcsObject};
    use kctl_resources::CaiAdapter;
    use kctl_resources::cloudrun::parse_run_service;
    use kctl_resources::maintenance::parse_sql_instance;
    use serde_json::json;

    #[test]
    fn gcs_keys_drill_and_download() {
        let mut app = App::new(
            "acme".into(),
            "ops".into(),
            default_mode_map(),
            ViewKind::Cai,
        );
        app.modal = Modal::Gcs(Box::new(GcsState {
            generation: app.generation,
            buckets: vec![Bucket {
                name: "b1".into(),
                location: "US".into(),
                storage_class: "STANDARD".into(),
                time_created: String::new(),
            }],
            ..Default::default()
        }));
        let a = press(&mut app, KeyCode::Enter);
        assert!(matches!(a, Action::LoadGcsObjects { bucket, .. } if bucket == "b1"));
        if let Modal::Gcs(s) = &mut app.modal {
            s.loading = false;
            s.bucket = "b1".into();
            s.listing = Some(GcsListing {
                prefixes: vec!["logs/".into()],
                objects: vec![GcsObject {
                    name: "b1/a.txt".into(),
                    size: 3,
                    updated: String::new(),
                    content_type: "text/plain".into(),
                }],
            });
            s.selected = 1;
        }
        let a = press(&mut app, KeyCode::Char('d'));
        assert!(matches!(a, Action::DownloadGcs { object, .. } if object == "b1/a.txt"));
        if let Modal::Gcs(s) = &mut app.modal {
            s.loading = false;
            s.prefix = String::new();
        }
        let _ = press(&mut app, KeyCode::Backspace);
        assert!(matches!(&app.modal, Modal::Gcs(s) if s.listing.is_none()));
        let _ = press(&mut app, KeyCode::Esc);
        assert!(matches!(app.modal, Modal::None));
    }

    #[test]
    fn parent_prefix_strips_last_segment() {
        assert_eq!(parent_prefix("a/b/"), "a/");
        assert_eq!(parent_prefix("a/"), "");
        assert_eq!(parent_prefix(""), "");
    }

    fn key(code: KeyCode) -> Event {
        Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
    }
    fn ctrl(code: KeyCode) -> Event {
        Event::Key(KeyEvent::new(code, KeyModifiers::CONTROL))
    }
    fn press(app: &mut App, code: KeyCode) -> Action {
        handle(app, key(code))
    }
    fn load(app: &mut App, rows: Vec<Row>) {
        app.set_scope(ScopeSpec {
            org: Some("1".into()),
            recursive: true,
            ..Default::default()
        });
        let g = app.generation;
        app.apply(AppEvent::DiscoveryDone {
            generation: g,
            rows,
            warnings: vec![],
        });
        app.table_state.select(Some(0));
    }
    fn cai_app() -> App {
        let mut app = App::new(
            "acme".into(),
            "ops".into(),
            default_mode_map(),
            ViewKind::Cai,
        );
        let rows = (0..3)
            .map(|i| {
                let v = json!({"name": format!("//run.googleapis.com/projects/app-pro/locations/l/services/svc{i}"), "assetType": "run.googleapis.com/Service", "state": "ACTIVE"});
                Row::Cai(CaiAdapter::normalize(&v))
            })
            .collect();
        load(&mut app, rows);
        app
    }
    fn run_app() -> App {
        let mut app = App::new(
            "acme".into(),
            "ops".into(),
            default_mode_map(),
            ViewKind::Run,
        );
        let rows = (0..2)
            .map(|i| {
                let v = json!({"name": format!("projects/app-pro/locations/asia-southeast1/services/svc{i}"), "template": {"scaling": {"minInstanceCount": 2, "maxInstanceCount": 10}}});
                Row::Run(parse_run_service("app-pro", &v))
            })
            .collect();
        load(&mut app, rows);
        app
    }
    fn ma_app() -> App {
        let mut app = App::new(
            "acme".into(),
            "ops".into(),
            default_mode_map(),
            ViewKind::Sql,
        );
        let rows = (0..2)
            .map(|i| {
                let v = json!({"name": format!("db{i}"), "region": "asia-southeast1", "maintenanceVersion": "PG_16_1", "availableMaintenanceVersions": ["PG_16_1", "PG_16_2"], "settings": {"maintenanceWindow": {"day": 1, "hour": 1}}});
                Row::Ma(parse_sql_instance("app-pro", &v))
            })
            .collect();
        load(&mut app, rows);
        app
    }

    #[test]
    fn xray_opens_scrolls_and_closes() {
        let mut app = cai_app();
        press(&mut app, KeyCode::Char('x'));
        assert!(matches!(app.modal, Modal::Xray(_)));
        press(&mut app, KeyCode::Char('j'));
        assert!(matches!(&app.modal, Modal::Xray(s) if s.scroll == 1));
        press(&mut app, KeyCode::Char('k'));
        assert!(matches!(&app.modal, Modal::Xray(s) if s.scroll == 0));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.modal, Modal::None));
    }

    #[test]
    fn ignores_non_key_and_release_events() {
        let mut app = cai_app();
        assert!(matches!(
            handle(&mut app, Event::FocusGained),
            Action::Nothing
        ));
        assert!(matches!(
            handle(&mut app, Event::Resize(80, 24)),
            Action::Nothing
        ));
        let release = Event::Key(KeyEvent {
            code: KeyCode::Char('q'),
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Release,
            state: KeyEventState::NONE,
        });
        handle(&mut app, release);
        assert!(!app.should_quit);
    }

    #[test]
    fn quit_and_input_modes() {
        let mut app = cai_app();
        press(&mut app, KeyCode::Char('q'));
        assert!(app.should_quit);
        let mut app = cai_app();
        press(&mut app, KeyCode::Char(':'));
        assert_eq!(app.input_mode, InputMode::Command);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.input_mode, InputMode::Normal);
        press(&mut app, KeyCode::Char('/'));
        assert_eq!(app.input_mode, InputMode::Filter);
    }

    #[test]
    fn view_switch_keys() {
        let mut app = cai_app();
        assert!(matches!(
            press(&mut app, KeyCode::Char('1')),
            Action::SwitchView(ViewKind::Cai)
        ));
        assert!(matches!(
            press(&mut app, KeyCode::Char('2')),
            Action::SwitchView(ViewKind::Run)
        ));
        assert!(matches!(
            press(&mut app, KeyCode::Char('3')),
            Action::SwitchView(ViewKind::Sql)
        ));
        assert!(matches!(
            press(&mut app, KeyCode::Char('4')),
            Action::SwitchView(ViewKind::Redis)
        ));
        assert!(matches!(
            press(&mut app, KeyCode::Char('5')),
            Action::SwitchView(ViewKind::AlloyDb)
        ));
    }

    #[test]
    fn navigation_and_selection() {
        let mut app = cai_app();
        press(&mut app, KeyCode::Char('j'));
        assert_eq!(app.table_state.selected(), Some(1));
        press(&mut app, KeyCode::Char('k'));
        assert_eq!(app.table_state.selected(), Some(0));
        press(&mut app, KeyCode::Char('G'));
        assert_eq!(app.table_state.selected(), Some(2));
        press(&mut app, KeyCode::Char('g'));
        assert_eq!(app.table_state.selected(), Some(0));
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.selected.len(), 1);
        press(&mut app, KeyCode::Char(' '));
        assert!(app.selected.is_empty());
        handle(&mut app, ctrl(KeyCode::Char('a')));
        assert_eq!(app.selected.len(), 3);
    }

    #[test]
    fn toggles_tree_drawer_help_mode() {
        let mut app = cai_app();
        let tv = app.tree_visible;
        press(&mut app, KeyCode::Char('t'));
        assert_ne!(app.tree_visible, tv);
        let dr = app.drawer_open;
        press(&mut app, KeyCode::Char('o'));
        assert_ne!(app.drawer_open, dr);
        press(&mut app, KeyCode::Char('?'));
        assert!(app.help_open);
        press(&mut app, KeyCode::Esc);
        assert!(!app.help_open);
        press(&mut app, KeyCode::Char('m'));
        assert_eq!(app.mode_filter.as_deref(), Some("alpha"));
    }

    #[test]
    fn reload_key() {
        let mut app = cai_app();
        assert!(matches!(
            press(&mut app, KeyCode::Char('R')),
            Action::Reload(_)
        ));
        assert!(matches!(
            handle(&mut app, ctrl(KeyCode::Char('r'))),
            Action::Reload(_)
        ));
        app.spec = None;
        assert!(matches!(
            press(&mut app, KeyCode::Char('R')),
            Action::Nothing
        ));
    }

    #[test]
    fn command_enter_executes() {
        let mut app = cai_app();
        press(&mut app, KeyCode::Char(':'));
        press(&mut app, KeyCode::Char('q'));
        press(&mut app, KeyCode::Enter);
        assert!(app.should_quit);
        let mut app = cai_app();
        press(&mut app, KeyCode::Char(':'));
        for c in "sql".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        assert!(matches!(
            press(&mut app, KeyCode::Enter),
            Action::SwitchView(ViewKind::Sql)
        ));
    }

    #[test]
    fn mouse_wheel_navigates_table() {
        let mut app = cai_app();
        app.table_state.select(Some(0));
        let down = Event::Mouse(MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 0,
            row: 0,
            modifiers: KeyModifiers::NONE,
        });
        handle(&mut app, down);
        assert!(app.table_state.selected().unwrap() > 0);
    }

    #[test]
    fn sort_and_prev_view() {
        let mut app = cai_app();
        press(&mut app, KeyCode::Char('S'));
        assert!(app.sort.is_some());
        press(&mut app, KeyCode::Char('S'));
        assert!(app.sort.unwrap().1); // second press = desc
        app.view_history.push(ViewKind::Cai);
        app.view = ViewKind::Run;
        assert!(matches!(
            press(&mut app, KeyCode::Char('-')),
            Action::PrevView
        ));
        assert!(!app.compact);
        handle(&mut app, ctrl(KeyCode::Char('e')));
        assert!(app.compact);
    }

    #[test]
    fn layout_command_sets_columns() {
        let mut app = cai_app();
        press(&mut app, KeyCode::Char(':'));
        for c in "layout name,state".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        press(&mut app, KeyCode::Enter);
        let keys: Vec<&str> = app.active_columns().iter().map(|c| c.key).collect();
        assert_eq!(keys, vec!["name", "state"]);
        assert!(app.status.contains("layout"));
    }

    #[test]
    fn explain_key_opens_modal() {
        let mut app = cai_app();
        press(&mut app, KeyCode::Char('X'));
        assert!(matches!(app.modal, Modal::Explain(_)));
        press(&mut app, KeyCode::Char('j'));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.modal, Modal::None));
    }

    #[test]
    fn readonly_blocks_mutation_entry() {
        let mut app = cai_app();
        app.readonly = true;
        app.open_action(FormKind::Window);
        assert!(matches!(app.modal, Modal::None));
        assert!(app.status.contains("read-only"));
        assert!(matches!(app.confirm_diff(), Action::Nothing));
        // read-only views still open
        app.open_nat();
        assert!(app.status.contains("read-only") || app.status.contains(":run"));
    }

    #[test]
    fn command_tab_completes_and_arrows_select() {
        let mut app = cai_app();
        press(&mut app, KeyCode::Char(':'));
        assert!(!app.suggestions.is_empty()); // ':' lists all commands
        for c in "sc".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        assert_eq!(app.suggestions.len(), 1); // scope
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.input.value(), "scope ");
        assert_eq!(app.suggestions.len(), 3); // scope kinds
        press(&mut app, KeyCode::Down);
        assert_eq!(app.suggestion_sel, 1);
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.input.value(), "scope folder/");
        assert!(app.suggestions.is_empty()); // ids are free-form
        press(&mut app, KeyCode::Up);
        assert_eq!(app.suggestion_sel, 0);
    }

    #[test]
    fn filter_typing_and_esc() {
        let mut app = cai_app();
        press(&mut app, KeyCode::Char('/'));
        press(&mut app, KeyCode::Char('s'));
        press(&mut app, KeyCode::Char('v'));
        assert_eq!(app.filter_text, "sv");
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.input_mode, InputMode::Normal);
        assert!(app.filter_text.is_empty());
    }

    #[test]
    fn enter_inspector_and_esc() {
        let mut app = cai_app();
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.focus, Focus::Inspector);
        assert!(app.inspector.is_some());
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.focus, Focus::Table);
        assert!(app.inspector.is_none());
    }

    #[test]
    fn y_shows_id() {
        let mut app = cai_app();
        press(&mut app, KeyCode::Char('y'));
        assert!(app.status.starts_with("id: "));
    }

    #[test]
    fn run_view_action_keys() {
        let mut app = run_app();
        press(&mut app, KeyCode::Char('s'));
        assert!(matches!(
            app.modal,
            Modal::Form {
                kind: FormKind::Scale,
                ..
            }
        ));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.open_monitor(), Action::OpenMonitor(_)));
        assert!(matches!(app.modal, Modal::Monitor(_)));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(
            press(&mut app, KeyCode::Char('I')),
            Action::OpenInvestigate(_)
        ));
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('n'));
        assert!(matches!(app.modal, Modal::NatAudit { .. }));
    }

    #[test]
    fn ma_view_action_keys() {
        let mut app = ma_app();
        press(&mut app, KeyCode::Char('w'));
        assert!(matches!(
            app.modal,
            Modal::Form {
                kind: FormKind::Window,
                ..
            }
        ));
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('u'));
        assert!(matches!(app.modal, Modal::Diff { .. }));
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('r'));
        assert!(matches!(
            app.modal,
            Modal::Form {
                kind: FormKind::Reschedule,
                ..
            }
        ));
    }

    #[test]
    fn maintenance_keys_guarded_on_cai() {
        let mut app = cai_app();
        press(&mut app, KeyCode::Char('u'));
        assert!(matches!(app.modal, Modal::None));
        assert!(app.status.contains("sql/redis/alloydb"));
    }

    #[test]
    fn form_modal_esc_and_commit() {
        let mut app = ma_app();
        press(&mut app, KeyCode::Char('w'));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.modal, Modal::None));
        press(&mut app, KeyCode::Char('w'));
        for c in "SUN 2".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.modal, Modal::Diff { .. }));
    }

    #[test]
    fn diff_modal_esc_and_confirm() {
        let mut app = ma_app();
        press(&mut app, KeyCode::Char('u'));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.modal, Modal::None));
        press(&mut app, KeyCode::Char('u'));
        assert!(matches!(
            press(&mut app, KeyCode::Enter),
            Action::Apply { .. }
        ));
    }

    #[test]
    fn nataudit_modal_closes() {
        let mut app = run_app();
        press(&mut app, KeyCode::Char('n'));
        assert!(matches!(app.modal, Modal::NatAudit { .. }));
        press(&mut app, KeyCode::Char('n'));
        assert!(matches!(app.modal, Modal::None));
    }

    #[test]
    fn monitor_modal_keys() {
        let mut app = run_app();
        app.open_monitor();
        press(&mut app, KeyCode::Tab);
        assert!(matches!(&app.modal, Modal::Monitor(s) if s.tab == crate::app::MonitorTab::Logs));
        assert!(matches!(
            press(&mut app, KeyCode::Char(']')),
            Action::RefreshMonitor
        ));
        assert!(matches!(
            press(&mut app, KeyCode::Char('s')),
            Action::RefreshMonitor
        ));
        press(&mut app, KeyCode::Char('j'));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.modal, Modal::None));
    }

    #[test]
    fn investigate_modal_keys() {
        let mut app = run_app();
        app.open_investigate();
        press(&mut app, KeyCode::Tab);
        assert!(
            matches!(&app.modal, Modal::Investigate(s) if s.tab == crate::app::InvestigateTab::Alerts)
        );
        assert!(matches!(
            press(&mut app, KeyCode::Char(']')),
            Action::RefreshInvestigate
        ));
        press(&mut app, KeyCode::Char('j'));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.modal, Modal::None));
    }

    #[test]
    fn agent_modal_type_submit_and_close() {
        let mut app = run_app();
        app.open_agent();
        assert!(matches!(app.modal, Modal::Agent(_)));
        press(&mut app, KeyCode::Char('h'));
        press(&mut app, KeyCode::Char('i'));
        assert!(matches!(&app.modal, Modal::Agent(s) if s.input == "hi"));
        let a = press(&mut app, KeyCode::Enter);
        assert!(matches!(a, Action::RunAgent { question, .. } if question == "hi"));
        assert!(
            matches!(&app.modal, Modal::Agent(s) if s.running && s.input.is_empty() && s.transcript.len() == 1)
        );
        press(&mut app, KeyCode::Char('x'));
        assert!(matches!(&app.modal, Modal::Agent(s) if s.input.is_empty()));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.modal, Modal::None));
    }
}
