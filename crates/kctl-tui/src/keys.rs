//! Key handling: pure state transitions plus Action side effects for the loop.

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use tui_input::backend::crossterm::EventHandler;

use crate::app::{Action, App, Focus, InputMode, ViewKind, parse_command};

/// Dispatch one terminal event into the app state machine.
pub fn handle(app: &mut App, event: Event) -> Action {
    match event {
        Event::Key(key) if key.kind != KeyEventKind::Release => handle_key(app, key),
        _ => Action::Nothing,
    }
}

fn handle_key(app: &mut App, key: KeyEvent) -> Action {
    // Command/filter input modes capture all keys first.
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
        KeyCode::Char('1') => {
            app.view = ViewKind::Cai;
            return reload(app);
        }
        KeyCode::Char('2') => app.status = "Cloud Run view lands in M3 — staying on CAI".into(),
        KeyCode::Char('3') => app.status = "Cloud SQL view lands in M2 — staying on CAI".into(),
        KeyCode::Char('4') => {
            app.status = "Memorystore Redis view lands in M2 — staying on CAI".into()
        }
        KeyCode::Char('5') => app.status = "AlloyDB view lands in M2 — staying on CAI".into(),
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
            if let Some(a) = app.current_asset() {
                app.status = format!("id: {}", a.full_name);
            }
        }
        _ => {}
    }
    Action::Nothing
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
