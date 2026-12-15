//! Key handling: pure state transitions plus Action side effects for the loop.

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use tui_input::backend::crossterm::EventHandler;

use crate::app::{Action, App, Focus, FormKind, InputMode, Modal, ViewKind, parse_command};
use kctl_resources::maintenance::MaMutation;

/// Dispatch one terminal event into the app state machine.
pub fn handle(app: &mut App, event: Event) -> Action {
    match event {
        Event::Key(key) if key.kind != KeyEventKind::Release => handle_key(app, key),
        _ => Action::Nothing,
    }
}

fn handle_key(app: &mut App, key: KeyEvent) -> Action {
    // Monitoring drill-down captures keys (separate fn to avoid modal borrows).
    if matches!(app.modal, Modal::Monitor(_)) {
        return handle_monitor_key(app, key);
    }
    if matches!(app.modal, Modal::Investigate(_)) {
        return handle_investigate_key(app, key);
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
        Modal::None => {}
    }

    // Command/filter input modes capture all keys next.
    match app.input_mode {
        InputMode::Command | InputMode::Filter => {
            match key.code {
                KeyCode::Esc => {
                    if app.input_mode == InputMode::Filter {
                        app.filter_text.clear();
                        app.input.reset();
                        app.recompute_filtered();
                    }
                    app.input_mode = InputMode::Normal;
                }
                KeyCode::Enter => {
                    let value = app.input.value_and_reset();
                    let was_command = app.input_mode == InputMode::Command;
                    app.input_mode = InputMode::Normal;
                    if was_command {
                        match parse_command(&value) {
                            Ok(cmd) => return app.execute_command(cmd),
                            Err(e) => app.status = e,
                        }
                    }
                }
                _ => {
                    app.input.handle_event(&Event::Key(key));
                    if app.input_mode == InputMode::Filter {
                        app.filter_text = app.input.value().to_string();
                        app.recompute_filtered();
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
        }
        KeyCode::Char('/') => {
            app.input_mode = InputMode::Filter;
            app.input.reset();
        }
        KeyCode::Char('?') => app.help_open = true,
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
        KeyCode::Char('y') => {
            if let Some(row) = app.current_row() {
                app.status = format!("id: {}", row.full_name());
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
