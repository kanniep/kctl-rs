//! Key handling: pure state transitions plus Action side effects for the loop.

use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::{Position, Rect};
use tui_input::backend::crossterm::EventHandler;

use crate::app::{
    Action, App, ColDrag, Focus, FormKind, IamFormKind, IamTab, InputMode, Modal, ResizeDrag,
    ScreenMode, SecretDetailState, SecretFormKind, SecretFormState, SecretRevealState, SecretsTab,
    StorageDownloadForm, StorageHardenForm, StorageObjectEntry, StorageTab, StorageUploadForm,
    ViewKind, next_severity_filter, parse_add_version_path, parse_command,
    parse_policy_update_form,
};
use kctl_resources::maintenance::MaMutation;

/// Dispatch one terminal event into the app state machine.
pub fn handle(app: &mut App, event: Event) -> Action {
    match event {
        Event::Key(key) if key.kind != KeyEventKind::Release => handle_key(app, key),
        Event::Mouse(mouse) => handle_mouse(app, mouse),
        _ => Action::Nothing,
    }
}

/// Mouse: click selects/focuses (double-click activates), drag resizes panes
/// and columns, wheel scrolls every scrollable surface (Shift+wheel pans cols).
fn handle_mouse(app: &mut App, mouse: MouseEvent) -> Action {
    match mouse.kind {
        MouseEventKind::Down(MouseButton::Left) => {
            let dbl = register_click(app, &mouse);
            return handle_left_down(app, mouse, dbl);
        }
        MouseEventKind::Drag(MouseButton::Left) => {
            if let Some(d) = app.col_drag.clone() {
                let w = (i32::from(d.base) + i32::from(mouse.column) - i32::from(d.anchor))
                    .clamp(4, 120);
                app.col_overrides.insert(d.key, w as u16);
                return Action::Nothing;
            }
            if let Some(drag) = app.resizing {
                apply_drag(app, drag, mouse.column, mouse.row);
            }
            return Action::Nothing;
        }
        MouseEventKind::Up(MouseButton::Left) => {
            app.resizing = None;
            app.col_drag = None;
            return Action::Nothing;
        }
        _ => {}
    }
    let (delta, horiz): (i32, bool) = match mouse.kind {
        MouseEventKind::ScrollUp => (-3, false),
        MouseEventKind::ScrollDown => (3, false),
        MouseEventKind::ScrollLeft => (-1, true),
        MouseEventKind::ScrollRight => (1, true),
        _ => return Action::Nothing,
    };
    let horiz = horiz || mouse.modifiers.contains(KeyModifiers::SHIFT);
    if horiz {
        // Shift+wheel / horizontal wheel: pan columns like Left/Right.
        if matches!(app.modal, Modal::None)
            && !app.help_open
            && !app.welcome
            && app.detail.is_none()
            && app.logs.is_none()
            && app.focus == Focus::Table
        {
            app.col_scroll = (app.col_scroll as i32 + delta.signum()).max(0) as usize;
        }
        return Action::Nothing;
    }
    if let Some(s) = &mut app.logs {
        if delta < 0 {
            s.follow = false;
        }
        s.scroll = (s.scroll as i32 + delta).max(0) as u16;
        return Action::Nothing;
    }
    if let Some(d) = &mut app.detail {
        d.scroll = (d.scroll as i32 + delta).max(0) as u16;
        return Action::Nothing;
    }
    if app.welcome {
        app.welcome_nav(delta);
        return Action::Nothing;
    }
    if matches!(app.modal, Modal::Explain(_)) {
        app.explain_scroll(delta);
        return Action::Nothing;
    }
    if matches!(app.modal, Modal::Agent(_)) {
        app.agent_scroll(delta);
        return Action::Nothing;
    }
    if app.help_open {
        app.help_scroll = (app.help_scroll as i32 + delta).max(0) as u16;
        return Action::Nothing;
    }
    match &mut app.modal {
        Modal::ScopePicker(s) => {
            s.move_selection(delta);
            return Action::Nothing;
        }
        Modal::ColumnPicker(s) => {
            if !s.items.is_empty() {
                s.cursor = (s.cursor as i32 + delta).clamp(0, s.items.len() as i32 - 1) as usize;
            }
            return Action::Nothing;
        }
        Modal::Investigate(_) => {
            app.investigate_nav(delta);
            return Action::Nothing;
        }
        Modal::Xray(s) => {
            s.scroll = (s.scroll as i32 + delta).max(0) as u16;
            return Action::Nothing;
        }
        Modal::StorageUpload(_) | Modal::StorageHarden(_) | Modal::StorageDownload(_) => {
            return Action::Nothing;
        }
        _ => {}
    }
    if app.input_mode == InputMode::Command && !app.suggestions.is_empty() {
        app.suggestion_sel =
            (app.suggestion_sel as i32 + delta).clamp(0, app.suggestions.len() as i32 - 1) as usize;
        return Action::Nothing;
    }
    if !matches!(app.modal, Modal::None) {
        return Action::Nothing;
    }
    if app.inspector.is_some() && app.focus == Focus::Inspector {
        nav(app, delta);
        return Action::Nothing;
    }
    if app.drawer_open {
        app.drawer_scroll = (app.drawer_scroll as i32 + delta).max(0) as u16;
        return Action::Nothing;
    }
    nav(app, delta);
    Action::Nothing
}

/// Track left-clicks; two clicks on the same cell within 400ms = double-click.
fn register_click(app: &mut App, mouse: &MouseEvent) -> bool {
    let now = std::time::Instant::now();
    let dbl = app.last_click.is_some_and(|(t, c, r)| {
        now.duration_since(t) <= std::time::Duration::from_millis(400)
            && c == mouse.column
            && r == mouse.row
    });
    app.last_click = Some((now, mouse.column, mouse.row));
    dbl
}

/// Left-click routing: overlays/modals first, then chrome pills, separators,
/// pane borders, and finally pane bodies (focus + row/node selection).
fn handle_left_down(app: &mut App, mouse: MouseEvent, dbl: bool) -> Action {
    let pos = Position {
        x: mouse.column,
        y: mouse.row,
    };
    let area = app.screen_area;
    if app.help_open {
        // Click outside the help popup dismisses it.
        if !crate::ui::popup(area, 70, 76).contains(pos) {
            app.help_open = false;
        }
        return Action::Nothing;
    }
    if !matches!(app.modal, Modal::None) {
        return modal_left_down(app, mouse, dbl, area);
    }
    if app.input_mode == InputMode::Command
        && let Some(rect) = crate::ui::suggestions_rect(area, app)
    {
        let y0 = rect.y + 1;
        if mouse.row >= y0 && mouse.row < rect.bottom().saturating_sub(1) {
            let idx = usize::from(mouse.row - y0);
            if idx < app.suggestions.len() {
                app.suggestion_sel = idx;
                if dbl {
                    return handle_key(app, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
                }
            }
            return Action::Nothing;
        }
    }
    if app.welcome || app.detail.is_some() || app.logs.is_some() {
        return Action::Nothing;
    }
    // Status-bar view pills switch views (mouse parity with keys 1-5).
    if let Some((_, v)) = app.view_tab_rects.iter().find(|(r, _)| r.contains(pos)) {
        return Action::SwitchView(*v);
    }
    // Drawer tab pills: clicking All / Ops / API / Log switches tabs directly.
    if app.drawer_open
        && let Some((_, tab)) = app.drawer_tab_rects.iter().find(|(r, _)| r.contains(pos))
    {
        app.drawer_tab = *tab;
        app.drawer_scroll = 0;
        return Action::Nothing;
    }
    // Column separators take priority (they live inside the table).
    let g = app.table_geom.clone();
    if mouse.row >= g.inner.y
        && mouse.row < g.inner.bottom()
        && let Some(b) = g.borders.iter().find(|b| {
            // ±1 tolerance: the separator gap is only one cell wide.
            mouse.column >= b.x.saturating_sub(1) && mouse.column <= b.x.saturating_add(1)
        })
    {
        app.col_drag = Some(ColDrag {
            key: b.key.clone(),
            anchor: mouse.column,
            base: b.width,
        });
        return Action::Nothing;
    }
    app.resizing = hit_border(app, mouse.column, mouse.row);
    if app.resizing.is_some() {
        return Action::Nothing;
    }
    // Pane bodies: click focuses; table rows select (double-click = detail),
    // tree nodes select (double-click = rescope), like Enter on each pane.
    match app
        .pane_rects
        .iter()
        .find(|(r, _)| r.contains(pos))
        .map(|(_, f)| *f)
    {
        Some(Focus::Tree) => {
            app.focus = Focus::Tree;
            if dbl {
                if let Some(id) = app.tree_state.rendered_at(pos) {
                    app.tree_state.select(id.to_vec());
                }
                if let Some(spec) = app.selected_tree_scope() {
                    return Action::Reload(spec);
                }
            } else {
                app.tree_state.click_at(pos);
            }
        }
        Some(Focus::Table) => {
            app.focus = Focus::Table;
            let g = &app.table_geom;
            if mouse.row >= g.first_row_y && mouse.row < g.inner.bottom() {
                let idx = g.offset + usize::from(mouse.row - g.first_row_y);
                if idx < app.filtered.len() {
                    app.table_state.select(Some(idx));
                    if dbl {
                        app.open_inspector();
                    }
                }
            }
        }
        Some(Focus::Inspector) => app.focus = Focus::Inspector,
        None => {}
    }
    Action::Nothing
}

/// Clicks inside modal popups: list rows select (double-click activates via
/// the same path as Enter), diff footer buttons confirm/cancel.
fn modal_left_down(app: &mut App, mouse: MouseEvent, dbl: bool, area: Rect) -> Action {
    let pos = Position {
        x: mouse.column,
        y: mouse.row,
    };
    let mut activate = false;
    let mut cancel = false;
    match &mut app.modal {
        Modal::Diff { .. } => {
            if let Some((_, confirm)) = app.diff_btn_rects.iter().find(|(r, _)| r.contains(pos)) {
                if *confirm {
                    activate = true;
                } else {
                    cancel = true;
                }
            }
        }
        Modal::ScopePicker(s) => {
            let rect = crate::ui::popup(area, 76, 80);
            let inner = Rect {
                x: rect.x + 1,
                y: rect.y + 1,
                width: rect.width.saturating_sub(2),
                height: rect.height.saturating_sub(2),
            };
            // Two filter rows above the list; scroll follows the selection.
            let list_y = inner.y + 2;
            let list_h = inner.height.saturating_sub(2);
            let h = usize::from(list_h);
            let scroll = if h > 0 && s.selected >= h {
                s.selected - h + 1
            } else {
                0
            };
            let filtered = s.filtered_indices();
            if mouse.row >= list_y && mouse.row < list_y + list_h {
                let idx = scroll + usize::from(mouse.row - list_y);
                if idx < filtered.len() {
                    s.selected = idx;
                    activate = dbl;
                }
            }
        }
        Modal::ColumnPicker(s) => {
            let rect = crate::ui::popup(area, 56, 75);
            let inner = Rect {
                x: rect.x + 1,
                y: rect.y + 1,
                width: rect.width.saturating_sub(2),
                height: rect.height.saturating_sub(2),
            };
            let h = usize::from(inner.height);
            let offset = if s.items.len() <= h {
                0
            } else {
                s.cursor.saturating_sub(h / 2).min(s.items.len() - h)
            };
            if mouse.row >= inner.y && mouse.row < inner.bottom() {
                let idx = offset + usize::from(mouse.row - inner.y);
                if idx < s.items.len() {
                    s.cursor = idx;
                    s.items[idx].2 = !s.items[idx].2;
                    activate = dbl;
                }
            }
        }

        _ => {}
    }
    if cancel {
        app.modal = Modal::None;
        return Action::Nothing;
    }
    if activate {
        return handle_key(app, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    }
    Action::Nothing
}

/// Welcome page keys: menu navigation, discovery, picker, view shortcuts.
fn handle_welcome_key(app: &mut App, key: KeyEvent) -> Action {
    match key.code {
        KeyCode::Char(':') => {
            app.input_mode = InputMode::Command;
            app.input.reset();
            app.refresh_suggestions();
        }
        KeyCode::Char('P') => return app.open_scope_picker(),
        KeyCode::Char('?') => app.help_open = true,
        KeyCode::Char('q') => app.should_quit = true,
        KeyCode::Char(c @ '1'..='8') => {
            let view = match c {
                '1' => ViewKind::Run,
                '2' => ViewKind::Sql,
                '3' => ViewKind::Redis,
                '4' => ViewKind::AlloyDb,
                '5' => ViewKind::Cai,
                '6' => ViewKind::Iam,
                '7' => ViewKind::Secrets,
                _ => ViewKind::Storage,
            };
            return Action::SwitchView(view);
        }
        KeyCode::Char('j') | KeyCode::Down => app.welcome_nav(1),
        KeyCode::Char('k') | KeyCode::Up => app.welcome_nav(-1),
        KeyCode::Char('g') => app.welcome_sel = 0,
        KeyCode::Char('G') => {
            app.welcome_sel = app.welcome_items().len().saturating_sub(1);
        }
        KeyCode::Enter => return app.welcome_activate(),
        _ => {}
    }
    Action::Nothing
}

/// Hit-test the shared pane borders (tree|table vertical, table|bottom
/// horizontal). Accepts either side of the doubled border line.
fn hit_border(app: &App, col: u16, row: u16) -> Option<ResizeDrag> {
    let l = &app.pane_layout;
    if let Some(x) = l.tree_border_x
        && (col == x || col == x.saturating_add(1))
        && row >= l.content.y
        && row < l.content.bottom()
    {
        return Some(ResizeDrag::Tree);
    }
    if let Some(y) = l.bottom_border_y
        && (row == y || row == y.saturating_sub(1))
        && col >= l.right.x
        && col < l.right.right()
    {
        return Some(ResizeDrag::Bottom);
    }
    None
}

/// Convert the drag position into a clamped pane share (session-only, like
/// sofka/lazygit: config defaults are not written back).
fn apply_drag(app: &mut App, drag: ResizeDrag, col: u16, row: u16) {
    let l = app.pane_layout;
    match drag {
        ResizeDrag::Tree => {
            let pct = (u32::from(col.saturating_sub(l.content.x)) + 1) * 100
                / u32::from(l.content.width.max(1));
            app.tree_percent = (pct as u16).clamp(15, 60);
        }
        ResizeDrag::Bottom => {
            let pct = u32::from(l.right.bottom().saturating_sub(row)) * 100
                / u32::from(l.right.height.max(1));
            app.bottom_percent = (pct as u16).clamp(15, 70);
        }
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
    if matches!(app.modal, Modal::Explain(_)) {
        return handle_explain_key(app, key);
    }
    if matches!(app.modal, Modal::Xray(_)) {
        return handle_xray_key(app, key);
    }
    if matches!(app.modal, Modal::StorageUpload(_)) {
        return handle_storage_upload_key(app, key);
    }
    if matches!(app.modal, Modal::StorageHarden(_)) {
        return handle_storage_harden_key(app, key);
    }
    if matches!(app.modal, Modal::StorageDownload(_)) {
        return handle_storage_download_key(app, key);
    }
    if matches!(app.modal, Modal::Agent(_)) {
        return handle_agent_key(app, key);
    }
    if matches!(app.modal, Modal::ScopePicker(_)) {
        return handle_scope_picker_key(app, key);
    }
    if matches!(app.modal, Modal::ColumnPicker(_)) {
        return handle_column_picker_key(app, key);
    }
    if app.logs.is_some() {
        return handle_logs_key(app, key);
    }
    if app.detail.is_some() {
        return handle_detail_key(app, key);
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
        Modal::StorageUpload(_) | Modal::StorageHarden(_) | Modal::StorageDownload(_) => {}
        Modal::Agent(_) => {}
        Modal::ScopePicker(_) => {}
        Modal::ColumnPicker(_) => {}
        Modal::IamForm(state) => {
            let kind = state.kind;
            match key.code {
                KeyCode::Esc => app.cancel_iam_modal(),
                KeyCode::Enter => {
                    let values = state.values();
                    return app.submit_iam_form(kind, &values);
                }
                KeyCode::Tab | KeyCode::Down => state.next_field(),
                KeyCode::BackTab | KeyCode::Up => state.prev_field(),
                _ => {
                    if let Some(field) = state.fields.get_mut(state.active) {
                        field.input.handle_event(&Event::Key(key));
                    }
                }
            }
            return Action::Nothing;
        }
        Modal::IamDiff(state) => {
            let need_typed = state.need_typed_confirm;
            match key.code {
                KeyCode::Esc => app.cancel_iam_modal(),
                KeyCode::Enter => return app.confirm_iam_diff(),
                KeyCode::Char('y' | 'Y') if !need_typed => return app.confirm_iam_diff(),
                _ if need_typed => {
                    state.confirm.handle_event(&Event::Key(key));
                }
                _ => {}
            }
            return Action::Nothing;
        }
        Modal::IamDossier(state) => {
            match key.code {
                KeyCode::Esc => app.cancel_iam_modal(),
                KeyCode::Tab => state.next_section(),
                KeyCode::BackTab => state.prev_section(),
                KeyCode::Char('j') | KeyCode::Down => {
                    state.scroll = state.scroll.saturating_add(1);
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    state.scroll = state.scroll.saturating_sub(1);
                }
                KeyCode::PageDown => state.scroll = state.scroll.saturating_add(10),
                KeyCode::PageUp => state.scroll = state.scroll.saturating_sub(10),
                _ => {}
            }
            return Action::Nothing;
        }
        Modal::IamResult(state) => {
            match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => app.cancel_iam_modal(),
                KeyCode::Char('j') | KeyCode::Down => {
                    state.scroll = state.scroll.saturating_add(1);
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    state.scroll = state.scroll.saturating_sub(1);
                }
                KeyCode::PageDown => state.scroll = state.scroll.saturating_add(10),
                KeyCode::PageUp => state.scroll = state.scroll.saturating_sub(10),
                _ => {}
            }
            return Action::Nothing;
        }
        Modal::SecretReveal(state) => {
            match key.code {
                // Esc / q immediately remask & zeroize/drop the SecretPayload.
                KeyCode::Esc | KeyCode::Char('q') => {
                    app.clear_secret_payload();
                    app.status = "secret payload cleared & remasked".into();
                }
                KeyCode::Char('x') | KeyCode::Char('v') => {
                    state.toggle_reveal();
                    let label = if state.is_revealed() {
                        "secret plaintext REVEALED — press x/v to mask or Esc to clear"
                    } else {
                        "secret payload masked"
                    };
                    app.status = label.into();
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    state.scroll = state.scroll.saturating_add(1);
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    state.scroll = state.scroll.saturating_sub(1);
                }
                KeyCode::PageDown => state.scroll = state.scroll.saturating_add(10),
                KeyCode::PageUp => state.scroll = state.scroll.saturating_sub(10),
                _ => {}
            }
            return Action::Nothing;
        }
        Modal::SecretDetail(state) => {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    app.modal = Modal::None;
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    state.scroll = state.scroll.saturating_add(1);
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    state.scroll = state.scroll.saturating_sub(1);
                }
                KeyCode::PageDown => state.scroll = state.scroll.saturating_add(10),
                KeyCode::PageUp => state.scroll = state.scroll.saturating_sub(10),
                KeyCode::Char('g') | KeyCode::Home => state.scroll = 0,
                _ => {}
            }
            return Action::Nothing;
        }
        Modal::SecretForm(state) => {
            match key.code {
                KeyCode::Esc => {
                    app.modal = Modal::None;
                    app.status = "cancelled".into();
                }
                KeyCode::Tab | KeyCode::Down => state.next_field(),
                KeyCode::BackTab | KeyCode::Up => state.prev_field(),
                KeyCode::Enter => {
                    let kind = state.kind.clone();
                    let values = state.values();
                    return submit_secret_form(app, kind, &values);
                }
                _ => {
                    if let Some(field) = state.fields.get_mut(state.active) {
                        field.input.handle_event(&Event::Key(key));
                    }
                }
            }
            return Action::Nothing;
        }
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
                        if app.view == ViewKind::Secrets {
                            app.clear_secret_payload();
                            app.secrets.set_filter(String::new());
                        } else if app.view == ViewKind::Storage {
                            app.storage.clamp_selections("");
                        }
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
                        if app.view == ViewKind::Secrets {
                            app.clear_secret_payload();
                            app.secrets.set_filter(app.filter_text.clone());
                        } else if app.view == ViewKind::Storage {
                            app.storage.clamp_selections(&app.filter_text);
                        }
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

    // Welcome page: lazy startup, dedicated key set (no resource keys yet).
    if app.welcome {
        return handle_welcome_key(app, key);
    }

    // IAM view: dedicated keys (tabs, scope target checkboxes, guided actions).
    if app.view == ViewKind::Iam
        && matches!(app.modal, Modal::None)
        && let Some(action) = handle_iam_key(app, key)
    {
        return action;
    }

    // Secrets view: dedicated keys (sub-tabs, metadata inspect, explicit masked reveal, mutations).
    if app.view == ViewKind::Secrets
        && matches!(app.modal, Modal::None)
        && let Some(action) = handle_secrets_key(app, key)
    {
        return action;
    }

    // Storage view: unified GCS + AWS S3 Buckets / Objects / Posture explorer.
    if app.view == ViewKind::Storage
        && matches!(app.modal, Modal::None)
        && let Some(action) = handle_storage_key(app, key)
    {
        return action;
    }

    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let alt = key.modifiers.contains(KeyModifiers::ALT);
    match key.code {
        // Pane resizing (Alt+arrows): discrete nudges, clamped in App.
        KeyCode::Left if alt => app.nudge_tree_percent(-5),
        KeyCode::Right if alt => app.nudge_tree_percent(5),
        KeyCode::Up if alt => app.nudge_bottom_percent(5),
        KeyCode::Down if alt => app.nudge_bottom_percent(-5),
        // Screen zoom modes (lazygit-style): + next, _ previous, F full toggle.
        KeyCode::Char('+') => app.cycle_screen_mode(true),
        KeyCode::Char('_') => app.cycle_screen_mode(false),
        KeyCode::Char('F') => {
            if matches!(app.modal, Modal::Diff { .. }) {
                app.modal_fullscreen = !app.modal_fullscreen;
            } else {
                app.screen_mode = if app.screen_mode == ScreenMode::Full {
                    ScreenMode::Normal
                } else {
                    ScreenMode::Full
                };
            }
        }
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
        KeyCode::Char('P') => return app.open_scope_picker(),
        KeyCode::Tab => {
            if !app.tree_visible {
                app.tree_visible = true;
                app.focus = Focus::Tree;
            } else {
                app.focus = match app.focus {
                    Focus::Tree => Focus::Table,
                    Focus::Table | Focus::Inspector => Focus::Tree,
                };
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
        KeyCode::Char(']') if app.drawer_open => {
            app.drawer_tab = app.drawer_tab.next();
            app.drawer_scroll = 0;
        }
        KeyCode::Char('[') if app.drawer_open => {
            app.drawer_tab = app.drawer_tab.prev();
            app.drawer_scroll = 0;
        }
        KeyCode::Char('m') => app.cycle_mode(),
        KeyCode::Char('R') => return reload(app),
        KeyCode::Char('r') if ctrl => return reload(app),
        // Maintenance actions (sql/redis/alloydb views; guarded in App).
        KeyCode::Char('w') => {
            // Wrap toggle while reading documents; maintenance window otherwise.
            if app.focus == Focus::Inspector || app.drawer_open {
                app.detail_wrap = !app.detail_wrap;
                app.status = format!("wrap: {}", if app.detail_wrap { "on" } else { "off" });
            } else {
                app.open_action(FormKind::Window);
            }
        }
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
        KeyCode::Char('C') => app.open_column_picker(),
        KeyCode::Char('1') => return Action::SwitchView(ViewKind::Run),
        KeyCode::Char('2') => return Action::SwitchView(ViewKind::Sql),
        KeyCode::Char('3') => return Action::SwitchView(ViewKind::Redis),
        KeyCode::Char('4') => return Action::SwitchView(ViewKind::AlloyDb),
        KeyCode::Char('5') => return Action::SwitchView(ViewKind::Cai),
        KeyCode::Char('6') => return Action::SwitchView(ViewKind::Iam),
        KeyCode::Char('7') => return Action::SwitchView(ViewKind::Secrets),
        KeyCode::Char('8') => return Action::SwitchView(ViewKind::Storage),
        KeyCode::Char('j') | KeyCode::Down => nav(app, 1),
        KeyCode::Char('k') | KeyCode::Up => nav(app, -1),
        KeyCode::Left | KeyCode::Char('h') if app.focus == Focus::Tree => {
            app.tree_state.key_left();
        }
        KeyCode::Right | KeyCode::Char('l') if app.focus == Focus::Tree => {
            app.tree_state.key_right();
        }
        KeyCode::Left | KeyCode::Char('h') if app.focus == Focus::Table => {
            app.col_scroll = app.col_scroll.saturating_sub(1);
        }
        KeyCode::Right if app.focus == Focus::Table => {
            app.col_scroll = app.col_scroll.saturating_add(1);
        }
        KeyCode::Char('l') if app.focus == Focus::Table => return app.open_logs(),
        KeyCode::Char(' ') if app.focus == Focus::Tree => {
            app.tree_state.toggle_selected();
        }
        KeyCode::Backspace if app.focus == Focus::Tree => {
            if let Some(prev) = app.scope_history.pop() {
                return Action::PrevScope(prev);
            }
            app.status = "no previous scope".into();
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
                app.close_inspector();
            }
            Focus::Tree => {
                app.focus = Focus::Table;
            }
            Focus::Table => {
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

/// IAM view keys. Returns `None` to fall through to the global keymap
/// (reload, command palette, filter, help, drawer, zoom, view switches).
/// Submit a guided Secret Manager form and emit a dry-run planning action.
fn submit_secret_form(app: &mut App, kind: SecretFormKind, values: &[String]) -> Action {
    if app.readonly {
        app.modal = Modal::None;
        app.status = "read-only mode — mutations disabled".into();
        return Action::Nothing;
    }
    match kind {
        SecretFormKind::AddVersion { project, secret_id } => {
            let raw = values.first().map(String::as_str).unwrap_or("");
            match parse_add_version_path(raw) {
                Ok(path) => {
                    app.modal = Modal::None;
                    app.loading = true;
                    app.status = format!("reading {path} & planning AddVersion…");
                    Action::SecretsPlanAddVersionFile {
                        project,
                        secret_id,
                        path,
                        generation: app.generation,
                    }
                }
                Err(e) => {
                    app.status = e;
                    Action::Nothing
                }
            }
        }
        SecretFormKind::UpdatePolicy { project, secret_id } => {
            match parse_policy_update_form(&project, &secret_id, values) {
                Ok(op) => {
                    app.modal = Modal::None;
                    app.loading = true;
                    app.status = format!("planning policy update for {project}/{secret_id}…");
                    Action::SecretsPlan {
                        ops: vec![op],
                        generation: app.generation,
                    }
                }
                Err(e) => {
                    app.status = e;
                    Action::Nothing
                }
            }
        }
    }
}

/// Keymap for the multi-scope `:secrets` view.
///
/// SECURITY: Never triggers `access_secret_version` automatically during
/// navigation or inspection. Payload fetch happens ONLY on explicit `r` / `Enter`
/// inside the Versions tab. Any navigation, tab switch, or Esc immediately
/// calls `app.clear_secret_payload()`.
fn handle_secrets_key(app: &mut App, key: KeyEvent) -> Option<Action> {
    use kctl_resources::secrets::SecretMutation;

    match key.code {
        // Sub-tab switching: Tab / BackTab / [ / ] / 1 / 2 / 3.
        KeyCode::Tab | KeyCode::Char(']') => {
            app.clear_secret_payload();
            let next = app.secrets.tab.next();
            app.secrets.switch_tab(next);
            app.status = format!("secrets tab: {}", next.label());
            Some(Action::Nothing)
        }
        KeyCode::BackTab | KeyCode::Char('[') => {
            app.clear_secret_payload();
            let prev = app.secrets.tab.prev();
            app.secrets.switch_tab(prev);
            app.status = format!("secrets tab: {}", prev.label());
            Some(Action::Nothing)
        }
        KeyCode::Char('1') => {
            app.clear_secret_payload();
            app.secrets.switch_tab(SecretsTab::Secrets);
            Some(Action::Nothing)
        }
        KeyCode::Char('2') => {
            app.clear_secret_payload();
            app.secrets.switch_tab(SecretsTab::Versions);
            Some(Action::Nothing)
        }
        KeyCode::Char('3') => {
            app.clear_secret_payload();
            app.secrets.switch_tab(SecretsTab::Hygiene);
            Some(Action::Nothing)
        }
        // Navigation (immediately clears any revealed payload).
        KeyCode::Char('j') | KeyCode::Down => {
            app.clear_secret_payload();
            if app.focus == Focus::Tree && app.tree_visible {
                nav(app, 1);
            } else {
                app.secrets.move_selection(1);
            }
            Some(Action::Nothing)
        }
        KeyCode::Char('k') | KeyCode::Up => {
            app.clear_secret_payload();
            if app.focus == Focus::Tree && app.tree_visible {
                nav(app, -1);
            } else {
                app.secrets.move_selection(-1);
            }
            Some(Action::Nothing)
        }
        KeyCode::PageDown => {
            app.clear_secret_payload();
            app.secrets.move_selection(10);
            Some(Action::Nothing)
        }
        KeyCode::PageUp => {
            app.clear_secret_payload();
            app.secrets.move_selection(-10);
            Some(Action::Nothing)
        }
        KeyCode::Char('g') | KeyCode::Home => {
            app.clear_secret_payload();
            app.secrets.jump_selection(false);
            Some(Action::Nothing)
        }
        KeyCode::Char('G') | KeyCode::End => {
            app.clear_secret_payload();
            app.secrets.jump_selection(true);
            Some(Action::Nothing)
        }
        // Cycle sort order.
        KeyCode::Char('S') => {
            app.clear_secret_payload();
            app.secrets.cycle_sort();
            app.status = format!("sort: {}", app.secrets.sort_label());
            Some(Action::Nothing)
        }
        // Jump from Secrets/Hygiene to Versions tab for the selected secret.
        KeyCode::Char('v') if app.secrets.tab != SecretsTab::Versions => {
            app.clear_secret_payload();
            if app.secrets.tab == SecretsTab::Hygiene
                && let Some(row) = app.secrets.selected_hygiene_row()
            {
                app.secrets.active_secret_idx = Some(row.secret_idx);
            }
            app.secrets.switch_tab(SecretsTab::Versions);
            Some(Action::Nothing)
        }
        // Strictly metadata-only YAML detail modal (NEVER fetches payload).
        KeyCode::Char('d') => {
            app.clear_secret_payload();
            if let Some(item) = app.secrets.context_secret_item() {
                let detail = SecretDetailState::from_item(item);
                app.modal = Modal::SecretDetail(Box::new(detail));
            } else {
                app.status = "no secret selected".into();
            }
            Some(Action::Nothing)
        }
        // Enter: metadata YAML on Secrets/Hygiene; explicit masked reveal on Versions.
        KeyCode::Enter => {
            if app.focus == Focus::Tree && app.tree_visible {
                return None; // Let global tree scoping handler run.
            }
            match app.secrets.tab {
                SecretsTab::Secrets | SecretsTab::Hygiene => {
                    app.clear_secret_payload();
                    if let Some(item) = app.secrets.context_secret_item() {
                        let detail = SecretDetailState::from_item(item);
                        app.modal = Modal::SecretDetail(Box::new(detail));
                    } else {
                        app.status = "no secret selected".into();
                    }
                    Some(Action::Nothing)
                }
                SecretsTab::Versions => Some(trigger_secret_reveal(app)),
            }
        }
        // Explicit payload reveal hotkey on Versions tab (NEVER called automatically).
        KeyCode::Char('r') => {
            if app.secrets.tab == SecretsTab::Versions {
                Some(trigger_secret_reveal(app))
            } else if let Some(item) = app.secrets.context_secret_item() {
                let project = item.secret.project.clone();
                let secret_id = item.secret.secret_id.clone();
                app.secrets.loading_versions = true;
                app.status = format!("refreshing versions metadata for {project}/{secret_id}…");
                Some(Action::SecretLoadVersions {
                    project,
                    secret_id,
                    generation: app.generation,
                })
            } else {
                Some(Action::Nothing)
            }
        }
        // Guided mutation: DisableVersion (D).
        KeyCode::Char('D') => {
            if app.readonly {
                app.status = "read-only mode — mutations disabled".into();
                return Some(Action::Nothing);
            }
            let Some((item, ver)) = app.secrets.selected_version_record() else {
                app.status = "switch to Versions tab (2) and select a version to disable".into();
                return Some(Action::Nothing);
            };
            let project = item.secret.project.clone();
            let secret_id = item.secret.secret_id.clone();
            let version_id = ver.version_id.clone();
            let etag = ver.etag.clone();
            app.loading = true;
            app.status = format!("planning DisableVersion {project}/{secret_id}@{version_id}…");
            Some(Action::SecretsPlan {
                ops: vec![SecretMutation::DisableVersion {
                    project,
                    secret_id,
                    version_id,
                    etag,
                }],
                generation: app.generation,
            })
        }
        // Guided mutation: EnableVersion (E).
        KeyCode::Char('E') => {
            if app.readonly {
                app.status = "read-only mode — mutations disabled".into();
                return Some(Action::Nothing);
            }
            let Some((item, ver)) = app.secrets.selected_version_record() else {
                app.status = "switch to Versions tab (2) and select a version to enable".into();
                return Some(Action::Nothing);
            };
            let project = item.secret.project.clone();
            let secret_id = item.secret.secret_id.clone();
            let version_id = ver.version_id.clone();
            let etag = ver.etag.clone();
            app.loading = true;
            app.status = format!("planning EnableVersion {project}/{secret_id}@{version_id}…");
            Some(Action::SecretsPlan {
                ops: vec![SecretMutation::EnableVersion {
                    project,
                    secret_id,
                    version_id,
                    etag,
                }],
                generation: app.generation,
            })
        }
        // Guided mutation: DestroyVersion (X) — irreversible, requires typed "apply" in Modal::Diff.
        KeyCode::Char('X') => {
            if app.readonly {
                app.status = "read-only mode — mutations disabled".into();
                return Some(Action::Nothing);
            }
            let Some((item, ver)) = app.secrets.selected_version_record() else {
                app.status = "switch to Versions tab (2) and select a version to destroy".into();
                return Some(Action::Nothing);
            };
            let project = item.secret.project.clone();
            let secret_id = item.secret.secret_id.clone();
            let version_id = ver.version_id.clone();
            let etag = ver.etag.clone();
            app.loading = true;
            app.status =
                format!("planning PERMANENT DestroyVersion {project}/{secret_id}@{version_id}…");
            Some(Action::SecretsPlan {
                ops: vec![SecretMutation::DestroyVersion {
                    project,
                    secret_id,
                    version_id,
                    etag,
                }],
                generation: app.generation,
            })
        }
        // Guided mutation: AddVersion from local file path (a).
        KeyCode::Char('a') => {
            if app.readonly {
                app.status = "read-only mode — mutations disabled".into();
                return Some(Action::Nothing);
            }
            let Some(item) = app.secrets.context_secret_item() else {
                app.status = "select a secret before adding a version".into();
                return Some(Action::Nothing);
            };
            let form = SecretFormState::add_version(
                item.secret.project.clone(),
                item.secret.secret_id.clone(),
            );
            app.modal = Modal::SecretForm(Box::new(form));
            Some(Action::Nothing)
        }
        // Guided mutation: UpdatePolicy (u) — expiry / rotation / labels.
        KeyCode::Char('u') => {
            if app.readonly {
                app.status = "read-only mode — mutations disabled".into();
                return Some(Action::Nothing);
            }
            let Some(item) = app.secrets.context_secret_item() else {
                app.status = "select a secret before updating policy".into();
                return Some(Action::Nothing);
            };
            let form = SecretFormState::update_policy(&item.secret);
            app.modal = Modal::SecretForm(Box::new(form));
            Some(Action::Nothing)
        }
        // Esc: clear payload, return focus from tree, or clear filter.
        KeyCode::Esc => {
            app.clear_secret_payload();
            if app.focus == Focus::Tree {
                app.focus = Focus::Table;
            } else if !app.filter_text.is_empty() || !app.secrets.filter.is_empty() {
                app.filter_text.clear();
                app.secrets.set_filter(String::new());
                app.status = "filter cleared".into();
            }
            Some(Action::Nothing)
        }
        _ => None,
    }
}

/// Open masked `Modal::SecretReveal` and emit `Action::SecretAccess` for the
/// currently selected version.
fn trigger_secret_reveal(app: &mut App) -> Action {
    let Some((item, ver)) = app.secrets.selected_version_record() else {
        app.status = "no secret version selected".into();
        return Action::Nothing;
    };
    if matches!(ver.state, kctl_gcp::secrets::SecretVersionState::Destroyed) {
        app.status = format!(
            "version {} is DESTROYED and cannot be accessed",
            ver.version_id
        );
        return Action::Nothing;
    }
    let project = item.secret.project.clone();
    let secret_id = item.secret.secret_id.clone();
    let version_id = ver.version_id.clone();
    app.clear_secret_payload();
    let modal =
        SecretRevealState::new_loading(project.clone(), secret_id.clone(), version_id.clone());
    app.modal = Modal::SecretReveal(Box::new(modal));
    app.status = format!("accessing {project}/{secret_id}@{version_id} (will display masked)…");
    Action::SecretAccess {
        project,
        secret_id,
        version_id,
        generation: app.generation,
    }
}

fn handle_iam_key(app: &mut App, key: KeyEvent) -> Option<Action> {
    match key.code {
        KeyCode::Tab => {
            app.iam.tab = app.iam.tab.next();
            app.iam.selected = 0;
            app.iam.clamp_selection();
            Some(Action::Nothing)
        }
        KeyCode::BackTab => {
            app.iam.tab = app.iam.tab.prev();
            app.iam.selected = 0;
            app.iam.clamp_selection();
            Some(Action::Nothing)
        }
        KeyCode::Char('1') => {
            app.iam.tab = IamTab::Principals;
            app.iam.selected = 0;
            app.iam.clamp_selection();
            Some(Action::Nothing)
        }
        KeyCode::Char('2') => {
            app.iam.tab = IamTab::Bindings;
            app.iam.selected = 0;
            app.iam.clamp_selection();
            Some(Action::Nothing)
        }
        KeyCode::Char('3') => {
            app.iam.tab = IamTab::Roles;
            app.iam.selected = 0;
            app.iam.clamp_selection();
            Some(Action::Nothing)
        }
        KeyCode::Char('m') => {
            app.iam.toggle_expansion();
            app.status = format!("target expansion: {:?}", app.iam.expansion);
            Some(Action::Nothing)
        }
        KeyCode::Char(' ') => {
            if app.tree_visible && !app.iam.scope_nodes.is_empty() {
                app.iam.toggle_node(app.iam.tree_sel);
            }
            Some(Action::Nothing)
        }
        KeyCode::Char('j') | KeyCode::Down => {
            if app.focus == Focus::Tree && app.tree_visible {
                app.iam.move_tree(1);
            } else {
                app.iam.move_selection(1);
            }
            Some(Action::Nothing)
        }
        KeyCode::Char('k') | KeyCode::Up => {
            if app.focus == Focus::Tree && app.tree_visible {
                app.iam.move_tree(-1);
            } else {
                app.iam.move_selection(-1);
            }
            Some(Action::Nothing)
        }
        KeyCode::Home => {
            if app.focus == Focus::Tree && app.tree_visible {
                app.iam.tree_sel = 0;
            } else {
                app.iam.selected = 0;
            }
            Some(Action::Nothing)
        }
        KeyCode::End => {
            if app.focus == Focus::Tree && app.tree_visible {
                app.iam.tree_sel = app.iam.scope_nodes.len().saturating_sub(1);
            } else {
                app.iam.selected = app.iam.list_len().saturating_sub(1);
            }
            Some(Action::Nothing)
        }
        KeyCode::PageDown => {
            app.iam.move_selection(10);
            Some(Action::Nothing)
        }
        KeyCode::PageUp => {
            app.iam.move_selection(-10);
            Some(Action::Nothing)
        }
        KeyCode::Char('g') => {
            app.open_iam_form(IamFormKind::Grant);
            Some(Action::Nothing)
        }
        KeyCode::Char('r') => {
            app.open_iam_form(IamFormKind::Revoke);
            Some(Action::Nothing)
        }
        KeyCode::Char('s') => {
            app.open_iam_form(IamFormKind::SyncRoles);
            Some(Action::Nothing)
        }
        KeyCode::Char('u') => {
            app.open_iam_form(IamFormKind::UpdateRole);
            Some(Action::Nothing)
        }
        KeyCode::Char('c') => {
            app.open_iam_form(IamFormKind::CreateRole);
            Some(Action::Nothing)
        }
        KeyCode::Char('d') => {
            app.open_iam_form(IamFormKind::DeleteRole);
            Some(Action::Nothing)
        }
        KeyCode::Enter => {
            if app.focus == Focus::Tree && app.tree_visible {
                app.iam.toggle_node(app.iam.tree_sel);
                return Some(Action::Nothing);
            }
            let member = match app.iam.tab {
                IamTab::Principals => app.iam.selected_principal().map(|p| p.member.clone()),
                IamTab::Bindings => app.iam.selected_binding().map(|b| b.member.clone()),
                IamTab::Roles => None,
            };
            match member {
                Some(m) => Some(app.open_iam_dossier(m)),
                None => Some(Action::Nothing),
            }
        }
        KeyCode::Esc => {
            if app.focus == Focus::Tree {
                app.focus = Focus::Table;
            } else {
                app.iam.checked.clear();
                app.selected.clear();
            }
            Some(Action::Nothing)
        }
        _ => None,
    }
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

fn sync_detail_search(app: &mut App, jump: bool) {
    let theme = app.theme;
    if let Some(d) = &mut app.detail {
        d.match_lines = crate::ui::detail::detail_match_lines(d, &theme);
        if d.match_lines.is_empty() {
            d.match_idx = 0;
        } else {
            if jump || d.match_idx >= d.match_lines.len() {
                d.match_idx = 0;
            }
            if jump {
                d.scroll = d.match_lines[d.match_idx].saturating_sub(2);
            }
        }
    }
}

fn handle_detail_key(app: &mut App, key: KeyEvent) -> Action {
    let searching = app.detail.as_ref().is_some_and(|d| d.searching);
    if searching {
        match key.code {
            KeyCode::Esc => {
                if let Some(d) = &mut app.detail {
                    d.searching = false;
                    d.search.clear();
                    d.match_lines.clear();
                    d.match_idx = 0;
                }
            }
            KeyCode::Enter => {
                if let Some(d) = &mut app.detail {
                    d.searching = false;
                }
                sync_detail_search(app, true);
            }
            KeyCode::Backspace => {
                if let Some(d) = &mut app.detail {
                    d.search.pop();
                }
                sync_detail_search(app, true);
            }
            KeyCode::Char(c) => {
                if let Some(d) = &mut app.detail {
                    d.search.push(c);
                }
                sync_detail_search(app, true);
            }
            _ => {}
        }
        return Action::Nothing;
    }

    match key.code {
        KeyCode::Esc => {
            let has_search = app.detail.as_ref().is_some_and(|d| !d.search.is_empty());
            if has_search {
                if let Some(d) = &mut app.detail {
                    d.search.clear();
                    d.match_lines.clear();
                    d.match_idx = 0;
                }
            } else {
                app.detail = None;
                app.close_inspector();
                app.focus = Focus::Table;
            }
        }
        KeyCode::Char('q') => {
            app.detail = None;
            app.close_inspector();
            app.focus = Focus::Table;
        }
        KeyCode::Char('/') => {
            if let Some(d) = &mut app.detail {
                d.searching = true;
            }
        }
        KeyCode::Char('n') => {
            if let Some(d) = &mut app.detail
                && !d.match_lines.is_empty()
            {
                d.match_idx = (d.match_idx + 1) % d.match_lines.len();
                d.scroll = d.match_lines[d.match_idx].saturating_sub(2);
            }
        }
        KeyCode::Char('N') => {
            if let Some(d) = &mut app.detail
                && !d.match_lines.is_empty()
            {
                d.match_idx = if d.match_idx == 0 {
                    d.match_lines.len() - 1
                } else {
                    d.match_idx - 1
                };
                d.scroll = d.match_lines[d.match_idx].saturating_sub(2);
            }
        }
        KeyCode::Char('J') | KeyCode::Tab => {
            if let Some(d) = &mut app.detail {
                d.raw_json = !d.raw_json;
                d.scroll = 0;
            }
            sync_detail_search(app, true);
        }
        KeyCode::Char('w') => {
            app.detail_wrap = !app.detail_wrap;
            app.status = format!("wrap: {}", if app.detail_wrap { "on" } else { "off" });
        }
        KeyCode::Char('l') => return app.open_logs(),
        KeyCode::Char('M') => return app.open_monitor(),
        KeyCode::Char('j') | KeyCode::Down => {
            if let Some(d) = &mut app.detail {
                d.scroll = d.scroll.saturating_add(1);
            }
        }
        KeyCode::Char('k') | KeyCode::Up => {
            if let Some(d) = &mut app.detail {
                d.scroll = d.scroll.saturating_sub(1);
            }
        }
        KeyCode::PageDown => {
            if let Some(d) = &mut app.detail {
                d.scroll = d.scroll.saturating_add(12);
            }
        }
        KeyCode::PageUp => {
            if let Some(d) = &mut app.detail {
                d.scroll = d.scroll.saturating_sub(12);
            }
        }
        KeyCode::Char('g') => {
            if let Some(d) = &mut app.detail {
                d.scroll = 0;
            }
        }
        KeyCode::Char('G') => {
            if let Some(d) = &mut app.detail {
                d.scroll = u16::MAX / 2;
            }
        }
        _ => {}
    }
    Action::Nothing
}

fn handle_logs_key(app: &mut App, key: KeyEvent) -> Action {
    let filtering = app.logs.as_ref().is_some_and(|s| s.filtering);
    if filtering {
        match key.code {
            KeyCode::Esc => {
                if let Some(s) = &mut app.logs {
                    s.filtering = false;
                    s.filter.clear();
                }
            }
            KeyCode::Enter => {
                if let Some(s) = &mut app.logs {
                    s.filtering = false;
                }
            }
            KeyCode::Backspace => {
                if let Some(s) = &mut app.logs {
                    s.filter.pop();
                }
            }
            KeyCode::Char(c) => {
                if let Some(s) = &mut app.logs {
                    s.filter.push(c);
                }
            }
            _ => {}
        }
        return Action::Nothing;
    }
    match key.code {
        KeyCode::Esc | KeyCode::Char('q') => {
            app.logs = None;
        }
        KeyCode::Char('/') => {
            if let Some(s) = &mut app.logs {
                s.filtering = true;
            }
        }
        KeyCode::Char('f') | KeyCode::Char(' ') => {
            if let Some(s) = &mut app.logs {
                s.follow = !s.follow;
                s.ticks = 0;
            }
        }
        KeyCode::Char('w') => {
            app.detail_wrap = !app.detail_wrap;
            app.status = format!("wrap: {}", if app.detail_wrap { "on" } else { "off" });
        }
        KeyCode::Char('s') => {
            if let Some(s) = &mut app.logs {
                s.cycle_severity();
                s.entries.clear();
                s.last_ts = None;
                s.loading = true;
                s.ticks = 0;
                return Action::LoadLogs {
                    target: s.target.clone(),
                    severity: s.severity.clone(),
                    since: None,
                    generation: s.generation,
                };
            }
        }
        KeyCode::Char('r') => {
            if let Some(s) = &mut app.logs {
                s.loading = true;
                s.ticks = 0;
                return Action::LoadLogs {
                    target: s.target.clone(),
                    severity: s.severity.clone(),
                    since: s.last_ts.clone(),
                    generation: s.generation,
                };
            }
        }
        KeyCode::Char('j') | KeyCode::Down => {
            if let Some(s) = &mut app.logs {
                s.scroll = s.scroll.saturating_add(1);
            }
        }
        KeyCode::Char('k') | KeyCode::Up => {
            if let Some(s) = &mut app.logs {
                s.follow = false;
                s.scroll = s.scroll.saturating_sub(1);
            }
        }
        KeyCode::PageDown => {
            if let Some(s) = &mut app.logs {
                s.scroll = s.scroll.saturating_add(15);
            }
        }
        KeyCode::PageUp => {
            if let Some(s) = &mut app.logs {
                s.follow = false;
                s.scroll = s.scroll.saturating_sub(15);
            }
        }
        KeyCode::Char('g') => {
            if let Some(s) = &mut app.logs {
                s.follow = false;
                s.scroll = 0;
            }
        }
        KeyCode::Char('G') => {
            if let Some(s) = &mut app.logs {
                s.follow = true;
            }
        }
        _ => {}
    }
    Action::Nothing
}

fn handle_column_picker_key(app: &mut App, key: KeyEvent) -> Action {
    match key.code {
        KeyCode::Esc | KeyCode::Char('q') => {
            app.modal = Modal::None;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            if let Modal::ColumnPicker(s) = &mut app.modal {
                s.move_cursor(-1);
            }
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if let Modal::ColumnPicker(s) = &mut app.modal {
                s.move_cursor(1);
            }
        }
        KeyCode::Char(' ') => {
            if let Modal::ColumnPicker(s) = &mut app.modal {
                s.toggle();
            }
        }
        KeyCode::Char('a') => {
            if let Modal::ColumnPicker(s) = &mut app.modal {
                s.select_all();
            }
        }
        KeyCode::Char('r') => {
            if let Modal::ColumnPicker(s) = &mut app.modal {
                s.reset_defaults();
            }
        }
        KeyCode::Enter => return app.apply_column_picker(),
        _ => {}
    }
    Action::Nothing
}

fn handle_scope_picker_key(app: &mut App, key: KeyEvent) -> Action {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match key.code {
        KeyCode::Esc => {
            app.modal = Modal::None;
        }
        KeyCode::Up => {
            if let Modal::ScopePicker(s) = &mut app.modal {
                s.move_selection(-1);
            }
        }
        KeyCode::Down => {
            if let Modal::ScopePicker(s) = &mut app.modal {
                s.move_selection(1);
            }
        }
        KeyCode::Char('k') if ctrl => {
            if let Modal::ScopePicker(s) = &mut app.modal {
                s.move_selection(-1);
            }
        }
        KeyCode::Char('j') if ctrl => {
            if let Modal::ScopePicker(s) = &mut app.modal {
                s.move_selection(1);
            }
        }
        KeyCode::PageUp => {
            if let Modal::ScopePicker(s) = &mut app.modal {
                s.move_selection(-10);
            }
        }
        KeyCode::PageDown => {
            if let Modal::ScopePicker(s) = &mut app.modal {
                s.move_selection(10);
            }
        }
        KeyCode::Char(' ') => {
            if let Modal::ScopePicker(s) = &mut app.modal {
                s.toggle_current();
            }
        }
        KeyCode::Enter => {
            let chosen = match &app.modal {
                Modal::ScopePicker(s) => s.build_spec(),
                _ => None,
            };
            if let Some(spec) = chosen {
                app.modal = Modal::None;
                return Action::Reload(spec);
            }
        }
        KeyCode::Backspace => {
            if let Modal::ScopePicker(s) = &mut app.modal {
                s.filter.pop();
                s.clamp_selection();
            }
        }
        KeyCode::Char(c) if !ctrl => {
            if let Modal::ScopePicker(s) = &mut app.modal {
                s.filter.push(c);
                s.clamp_selection();
            }
        }
        _ => {}
    }
    Action::Nothing
}

fn handle_agent_key(app: &mut App, key: KeyEvent) -> Action {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match key.code {
        KeyCode::Esc => return app.close_agent(),
        KeyCode::Char('c') if ctrl => {
            if matches!(&app.modal, Modal::Agent(s) if s.running) {
                return app.agent_cancel_turn();
            }
            return app.close_agent();
        }
        KeyCode::Char('l') if ctrl => return app.agent_clear(),
        KeyCode::Char('p') if ctrl => return app.agent_review_proposal(),
        KeyCode::Char('n') if ctrl => app.agent_cycle_proposal(),
        KeyCode::Tab => app.agent_cycle_proposal(),
        KeyCode::Enter => return app.agent_submit(),
        KeyCode::Up => app.agent_scroll(-1),
        KeyCode::Down => app.agent_scroll(1),
        KeyCode::PageUp => app.agent_scroll(-10),
        KeyCode::PageDown => app.agent_scroll(10),
        _ => {
            if let Modal::Agent(state) = &mut app.modal
                && !state.running
            {
                state.input.handle_event(&Event::Key(key));
            }
        }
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

/// Dedicated key handler for the multi-cloud Storage view (Buckets, Objects, Posture).
fn handle_storage_key(app: &mut App, key: KeyEvent) -> Option<Action> {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    // Let global chrome keys pass through to the outer handler.
    if matches!(
        key.code,
        KeyCode::Char(':' | '/' | '?' | 'q' | 'b' | '4'..='8')
    ) || (ctrl && matches!(key.code, KeyCode::Char('l' | 'p' | 'k')))
        || matches!(key.code, KeyCode::Char('L' | 'P'))
    {
        return None;
    }

    match key.code {
        KeyCode::Tab | KeyCode::Char(']') => {
            app.storage.tab = app.storage.tab.next();
            if app.storage.tab == StorageTab::Objects
                && app.storage.active_bucket_key.is_none()
                && let Some(bucket) = app.storage.selected_bucket(&app.filter_text).cloned()
            {
                return Some(open_storage_bucket(app, bucket));
            }
            app.storage.clamp_selections(&app.filter_text);
            return Some(Action::Nothing);
        }
        KeyCode::BackTab | KeyCode::Char('[') => {
            app.storage.tab = app.storage.tab.prev();
            app.storage.clamp_selections(&app.filter_text);
            return Some(Action::Nothing);
        }
        KeyCode::Char('1') => {
            app.storage.tab = StorageTab::Buckets;
            app.storage.clamp_selections(&app.filter_text);
            return Some(Action::Nothing);
        }
        KeyCode::Char('2') => {
            app.storage.tab = StorageTab::Objects;
            if app.storage.active_bucket_key.is_none()
                && let Some(bucket) = app.storage.selected_bucket(&app.filter_text).cloned()
            {
                return Some(open_storage_bucket(app, bucket));
            }
            app.storage.clamp_selections(&app.filter_text);
            return Some(Action::Nothing);
        }
        KeyCode::Char('3') => {
            app.storage.tab = StorageTab::Posture;
            app.storage.clamp_selections(&app.filter_text);
            return Some(Action::Nothing);
        }
        KeyCode::Char('p') => {
            app.storage.provider_filter = app.storage.provider_filter.next();
            app.storage.clamp_selections(&app.filter_text);
            app.status = format!("storage provider: {}", app.storage.provider_filter.label());
            return Some(Action::Nothing);
        }
        KeyCode::Char('r') | KeyCode::Char('R') => {
            if app.storage.tab == StorageTab::Objects
                && let Some(bucket) = app.storage.active_bucket().cloned()
            {
                let prefix = app.storage.prefix.clone();
                let request_id = app.storage.next_request_id();
                app.storage.objects_loading = true;
                app.storage.objects_error = None;
                app.status = format!("Refreshing {}/{}...", bucket.bucket.name, prefix);
                return Some(Action::StorageListObjects {
                    bucket,
                    prefix,
                    page_token: None,
                    append: false,
                    generation: app.generation,
                    request_id,
                });
            }
            app.storage.loading = true;
            app.storage.error = None;
            app.status = "Refreshing storage buckets...".into();
            return Some(Action::RefreshStorage);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            app.storage.move_selection(1, &app.filter_text);
            return Some(Action::Nothing);
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.storage.move_selection(-1, &app.filter_text);
            return Some(Action::Nothing);
        }
        KeyCode::PageDown => {
            app.storage.move_selection(15, &app.filter_text);
            return Some(Action::Nothing);
        }
        KeyCode::PageUp => {
            app.storage.move_selection(-15, &app.filter_text);
            return Some(Action::Nothing);
        }
        KeyCode::Char('g') | KeyCode::Home => {
            app.storage.jump_edge(true, &app.filter_text);
            return Some(Action::Nothing);
        }
        KeyCode::Char('G') | KeyCode::End => {
            app.storage.jump_edge(false, &app.filter_text);
            return Some(Action::Nothing);
        }
        _ => {}
    }

    match app.storage.tab {
        StorageTab::Buckets => match key.code {
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                if let Some(bucket) = app.storage.selected_bucket(&app.filter_text).cloned() {
                    return Some(open_storage_bucket(app, bucket));
                }
                Some(Action::Nothing)
            }
            KeyCode::Char('h') => {
                if let Some(bucket) = app.storage.selected_bucket(&app.filter_text).cloned() {
                    open_storage_harden_modal(app, bucket);
                }
                Some(Action::Nothing)
            }
            KeyCode::Char('u') => {
                if let Some(bucket) = app.storage.selected_bucket(&app.filter_text).cloned() {
                    open_storage_upload_modal(app, bucket, String::new());
                }
                Some(Action::Nothing)
            }
            _ => None,
        },
        StorageTab::Objects => match key.code {
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                let Some(bucket) = app.storage.active_bucket().cloned() else {
                    return Some(Action::Nothing);
                };
                let Some(entry) = app.storage.selected_object_entry(&app.filter_text) else {
                    return Some(Action::Nothing);
                };
                match entry {
                    StorageObjectEntry::Prefix(p) => Some(drill_storage_prefix(app, bucket, p)),
                    StorageObjectEntry::Object(obj) => {
                        Some(request_storage_preview(app, bucket, obj.key))
                    }
                }
            }
            KeyCode::Char(' ') => {
                if let Some(StorageObjectEntry::Object(obj)) =
                    app.storage.selected_object_entry(&app.filter_text)
                    && !app.storage.selected_objects.remove(&obj.key)
                {
                    app.storage.selected_objects.insert(obj.key);
                }
                Some(Action::Nothing)
            }
            KeyCode::Char('v') => {
                let Some(bucket) = app.storage.active_bucket().cloned() else {
                    return Some(Action::Nothing);
                };
                let Some(StorageObjectEntry::Object(obj)) =
                    app.storage.selected_object_entry(&app.filter_text)
                else {
                    return Some(Action::Nothing);
                };
                if app.storage.preview.open && app.storage.preview.key == obj.key {
                    app.storage.preview.close();
                    return Some(Action::Nothing);
                }
                Some(request_storage_preview(app, bucket, obj.key))
            }
            KeyCode::Char('x') => {
                if app.storage.preview.open {
                    app.storage.preview.hex_mode = !app.storage.preview.hex_mode;
                    app.storage.preview.scroll = 0;
                }
                Some(Action::Nothing)
            }
            KeyCode::Char('J') => {
                if app.storage.preview.open {
                    app.storage.preview.scroll = app.storage.preview.scroll.saturating_add(3);
                }
                Some(Action::Nothing)
            }
            KeyCode::Char('K') => {
                if app.storage.preview.open {
                    app.storage.preview.scroll = app.storage.preview.scroll.saturating_sub(3);
                }
                Some(Action::Nothing)
            }
            KeyCode::Backspace | KeyCode::Left => {
                let Some(bucket) = app.storage.active_bucket().cloned() else {
                    app.storage.tab = StorageTab::Buckets;
                    return Some(Action::Nothing);
                };
                if !app.storage.prefix.is_empty() {
                    let parent = parent_prefix(&app.storage.prefix);
                    return Some(drill_storage_prefix(app, bucket, parent));
                }
                app.storage.preview.close();
                app.storage.tab = StorageTab::Buckets;
                Some(Action::Nothing)
            }
            KeyCode::Esc => {
                if app.storage.preview.open {
                    app.storage.preview.close();
                    return Some(Action::Nothing);
                }
                if !app.storage.prefix.is_empty()
                    && let Some(bucket) = app.storage.active_bucket().cloned()
                {
                    let parent = parent_prefix(&app.storage.prefix);
                    return Some(drill_storage_prefix(app, bucket, parent));
                }
                app.storage.tab = StorageTab::Buckets;
                Some(Action::Nothing)
            }
            KeyCode::Char('n') => {
                if app.storage.objects_loading {
                    return Some(Action::Nothing);
                }
                let Some(token) = app.storage.next_page_token.clone() else {
                    app.status = "No more object pages".into();
                    return Some(Action::Nothing);
                };
                let Some(bucket) = app.storage.active_bucket().cloned() else {
                    return Some(Action::Nothing);
                };
                let request_id = app.storage.next_request_id();
                app.storage.objects_loading = true;
                app.storage.objects_error = None;
                app.status = format!(
                    "Loading next page of {}/{}...",
                    bucket.bucket.name, app.storage.prefix
                );
                Some(Action::StorageListObjects {
                    bucket,
                    prefix: app.storage.prefix.clone(),
                    page_token: Some(token),
                    append: true,
                    generation: app.generation,
                    request_id,
                })
            }
            KeyCode::Char('d') => {
                let Some(bucket) = app.storage.active_bucket().cloned() else {
                    return Some(Action::Nothing);
                };
                let Some(entry) = app.storage.selected_object_entry(&app.filter_text) else {
                    return Some(Action::Nothing);
                };
                let StorageObjectEntry::Object(obj) = entry else {
                    app.status = "Select an object (not a folder) to download".into();
                    return Some(Action::Nothing);
                };
                app.modal = Modal::StorageDownload(Box::new(StorageDownloadForm::new(
                    bucket, obj.key, obj.size,
                )));
                Some(Action::Nothing)
            }
            KeyCode::Char('u') => {
                if let Some(bucket) = app.storage.active_bucket().cloned() {
                    let prefix = app.storage.prefix.clone();
                    open_storage_upload_modal(app, bucket, prefix);
                }
                Some(Action::Nothing)
            }
            KeyCode::Char('h') => {
                if let Some(bucket) = app.storage.active_bucket().cloned() {
                    open_storage_harden_modal(app, bucket);
                }
                Some(Action::Nothing)
            }
            KeyCode::Char('D') => {
                if app.readonly {
                    app.status = "read-only mode: object delete disabled".into();
                    return Some(Action::Nothing);
                }
                let Some(bucket) = app.storage.active_bucket().cloned() else {
                    return Some(Action::Nothing);
                };
                let keys: Vec<String> = if !app.storage.selected_objects.is_empty() {
                    let mut ks: Vec<String> =
                        app.storage.selected_objects.iter().cloned().collect();
                    ks.sort();
                    ks
                } else if let Some(StorageObjectEntry::Object(obj)) =
                    app.storage.selected_object_entry(&app.filter_text)
                {
                    vec![obj.key]
                } else {
                    app.status = "Select an object (not a folder) to delete".into();
                    return Some(Action::Nothing);
                };
                app.loading = true;
                app.status = format!(
                    "Computing dry-run delete plan for {} object(s)...",
                    keys.len()
                );
                Some(Action::StoragePlanDelete {
                    bucket,
                    keys,
                    generation: app.generation,
                })
            }
            _ => None,
        },
        StorageTab::Posture => match key.code {
            KeyCode::Char('s') => {
                app.storage.severity_filter = next_severity_filter(app.storage.severity_filter);
                app.storage.clamp_selections(&app.filter_text);
                Some(Action::Nothing)
            }
            KeyCode::Enter => {
                if let Some(row) = app.storage.selected_posture_row(&app.filter_text) {
                    let filtered = app.storage.filtered_bucket_indices(&app.filter_text);
                    if let Some(pos) = filtered.iter().position(|&idx| idx == row.bucket_idx) {
                        app.storage.bucket_table.select(Some(pos));
                    }
                    app.storage.tab = StorageTab::Buckets;
                }
                Some(Action::Nothing)
            }
            KeyCode::Char('h') => {
                if let Some(row) = app.storage.selected_posture_row(&app.filter_text)
                    && let Some(bucket) = app.storage.buckets.get(row.bucket_idx).cloned()
                {
                    open_storage_harden_modal(app, bucket);
                }
                Some(Action::Nothing)
            }
            _ => None,
        },
    }
}

fn open_storage_bucket(app: &mut App, bucket: crate::app::UnifiedBucket) -> Action {
    app.storage.enter_bucket(&bucket);
    let request_id = app.storage.next_request_id();
    app.status = format!("Listing {}...", bucket.bucket.name);
    Action::StorageListObjects {
        bucket,
        prefix: String::new(),
        page_token: None,
        append: false,
        generation: app.generation,
        request_id,
    }
}

fn drill_storage_prefix(
    app: &mut App,
    bucket: crate::app::UnifiedBucket,
    prefix: String,
) -> Action {
    app.storage.begin_prefix(prefix.clone());
    let request_id = app.storage.next_request_id();
    app.status = format!("Listing {}/{}...", bucket.bucket.name, prefix);
    Action::StorageListObjects {
        bucket,
        prefix,
        page_token: None,
        append: false,
        generation: app.generation,
        request_id,
    }
}

fn request_storage_preview(
    app: &mut App,
    bucket: crate::app::UnifiedBucket,
    key: String,
) -> Action {
    let request_id = app.storage.next_request_id();
    app.storage.preview.begin_load(bucket.key(), key.clone());
    Action::StoragePreviewObject {
        bucket,
        key,
        generation: app.generation,
        request_id,
    }
}

fn open_storage_upload_modal(app: &mut App, bucket: crate::app::UnifiedBucket, prefix: String) {
    if app.readonly {
        app.status = "read-only mode: upload disabled".into();
        return;
    }
    app.modal = Modal::StorageUpload(Box::new(StorageUploadForm::new(bucket, &prefix)));
}

fn open_storage_harden_modal(app: &mut App, bucket: crate::app::UnifiedBucket) {
    if app.readonly {
        app.status = "read-only mode: bucket hardening disabled".into();
        return;
    }
    app.modal = Modal::StorageHarden(Box::new(StorageHardenForm::new(bucket)));
}

fn handle_storage_upload_key(app: &mut App, key: KeyEvent) -> Action {
    match key.code {
        KeyCode::Esc => {
            app.modal = Modal::None;
            app.status = "upload cancelled".into();
            Action::Nothing
        }
        KeyCode::Tab | KeyCode::Down => {
            if let Modal::StorageUpload(form) = &mut app.modal {
                form.next_field();
            }
            Action::Nothing
        }
        KeyCode::BackTab | KeyCode::Up => {
            if let Modal::StorageUpload(form) = &mut app.modal {
                form.prev_field();
            }
            Action::Nothing
        }
        KeyCode::Enter => {
            let (bucket, object_key, local_path, content_type) = {
                let Modal::StorageUpload(form) = &mut app.modal else {
                    return Action::Nothing;
                };
                match form.validate() {
                    Ok((obj, path, ct)) => (form.bucket.clone(), obj, path, ct),
                    Err(e) => {
                        form.error = Some(e);
                        return Action::Nothing;
                    }
                }
            };
            app.modal = Modal::None;
            app.loading = true;
            app.status = format!("Computing upload dry-run plan for {object_key}...");
            Action::StoragePlanUpload {
                bucket,
                local_path,
                object_key,
                content_type,
                generation: app.generation,
            }
        }
        _ => {
            if let Modal::StorageUpload(form) = &mut app.modal {
                form.error = None;
                form.active_input_mut().handle_event(&Event::Key(key));
            }
            Action::Nothing
        }
    }
}

fn handle_storage_harden_key(app: &mut App, key: KeyEvent) -> Action {
    match key.code {
        KeyCode::Esc => {
            app.modal = Modal::None;
            app.status = "hardening cancelled".into();
            Action::Nothing
        }
        KeyCode::Tab | KeyCode::Down => {
            if let Modal::StorageHarden(form) = &mut app.modal {
                form.next_field();
            }
            Action::Nothing
        }
        KeyCode::BackTab | KeyCode::Up => {
            if let Modal::StorageHarden(form) = &mut app.modal {
                form.prev_field();
            }
            Action::Nothing
        }
        KeyCode::Char('j') if matches!(&app.modal, Modal::StorageHarden(f) if f.active_field < 3) =>
        {
            if let Modal::StorageHarden(form) = &mut app.modal {
                form.next_field();
            }
            Action::Nothing
        }
        KeyCode::Char('k') if matches!(&app.modal, Modal::StorageHarden(f) if f.active_field < 3) =>
        {
            if let Modal::StorageHarden(form) = &mut app.modal {
                form.prev_field();
            }
            Action::Nothing
        }
        KeyCode::Char(' ') if matches!(&app.modal, Modal::StorageHarden(f) if f.active_field < 3) =>
        {
            if let Modal::StorageHarden(form) = &mut app.modal {
                form.error = None;
                form.toggle_active();
            }
            Action::Nothing
        }
        KeyCode::Enter => {
            let (bucket, spec, kms_key_name) = {
                let Modal::StorageHarden(form) = &mut app.modal else {
                    return Action::Nothing;
                };
                match form.build_spec() {
                    Ok((spec, kms)) => (form.bucket.clone(), spec, kms),
                    Err(e) => {
                        form.error = Some(e);
                        return Action::Nothing;
                    }
                }
            };
            app.modal = Modal::None;
            app.loading = true;
            app.status = format!(
                "Computing hardening dry-run plan for {}...",
                bucket.bucket.name
            );
            Action::StoragePlanHarden {
                bucket,
                spec,
                kms_key_name,
                generation: app.generation,
            }
        }
        _ => {
            if let Modal::StorageHarden(form) = &mut app.modal
                && form.active_field == 3
            {
                form.error = None;
                form.kms_key_name.handle_event(&Event::Key(key));
            }
            Action::Nothing
        }
    }
}

fn handle_storage_download_key(app: &mut App, key: KeyEvent) -> Action {
    match key.code {
        KeyCode::Esc => {
            app.modal = Modal::None;
            app.status = "download cancelled".into();
            Action::Nothing
        }
        KeyCode::Enter => {
            let (bucket, object_key, dest_path) = {
                let Modal::StorageDownload(form) = &mut app.modal else {
                    return Action::Nothing;
                };
                match form.validate() {
                    Ok(dest) => (form.bucket.clone(), form.object_key.clone(), dest),
                    Err(e) => {
                        form.error = Some(e);
                        return Action::Nothing;
                    }
                }
            };
            app.modal = Modal::None;
            app.loading = true;
            app.status = format!("Downloading {object_key}...");
            Action::StorageDownloadObject {
                bucket,
                key: object_key,
                dest_path,
                generation: app.generation,
            }
        }
        _ => {
            if let Modal::StorageDownload(form) = &mut app.modal {
                form.error = None;
                form.dest_path.handle_event(&Event::Key(key));
            }
            Action::Nothing
        }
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
            if app.detail_wrap {
                // Wrapped inspector scrolls by display rows (clamped at render).
                app.inspector_vscroll = (app.inspector_vscroll as i32 + delta).max(0) as u16;
            } else if delta > 0 {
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
        Focus::Inspector => {
            if top && app.detail_wrap {
                app.inspector_vscroll = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{AppEvent, Row, StorageProviderFilter, UnifiedBucket};
    use crossterm::event::KeyEventState;
    use kctl_cloud::CloudProvider;
    use kctl_core::config::default_mode_map;
    use kctl_core::scope::ScopeSpec;
    use kctl_resources::CaiAdapter;
    use kctl_resources::cloudrun::parse_run_service;
    use kctl_resources::maintenance::parse_sql_instance;
    use serde_json::json;

    #[test]
    fn storage_keys_drill_preview_download_and_mutations() {
        use kctl_cloud::storage::{
            BucketPosture, EncryptionKind, ObjectListingPage, PublicAccessPrevention,
            StorageBucket, StorageObject,
        };

        let mut app = App::new(
            "example".into(),
            "ops".into(),
            default_mode_map(),
            ViewKind::Storage,
        );
        app.welcome = false;
        let b1 = UnifiedBucket {
            bucket: StorageBucket {
                provider: CloudProvider::Gcp,
                account: "proj-1".into(),
                name: "b1".into(),
                location: "US".into(),
                storage_class: "STANDARD".into(),
                created_at: "2026-01-01T00:00:00Z".into(),
                labels: std::collections::BTreeMap::new(),
                posture: BucketPosture {
                    public_access_prevention: PublicAccessPrevention::Inherited,
                    uniform_access: Some(false),
                    versioning_enabled: Some(false),
                    encryption_kind: EncryptionKind::CloudManaged,
                    lifecycle_rules: 0,
                    retention_locked: None,
                    soft_delete_seconds: None,
                },
            },
            findings: Vec::new(),
        };
        let b2 = UnifiedBucket {
            bucket: StorageBucket {
                provider: CloudProvider::Aws,
                account: "123456789012".into(),
                name: "s3-b1".into(),
                location: "us-east-1".into(),
                storage_class: "STANDARD".into(),
                created_at: "2026-01-01T00:00:00Z".into(),
                labels: std::collections::BTreeMap::new(),
                posture: BucketPosture {
                    public_access_prevention: PublicAccessPrevention::Enforced,
                    uniform_access: Some(true),
                    versioning_enabled: Some(true),
                    encryption_kind: EncryptionKind::CloudManaged,
                    lifecycle_rules: 1,
                    retention_locked: None,
                    soft_delete_seconds: None,
                },
            },
            findings: Vec::new(),
        };
        app.storage.buckets = vec![b1, b2];
        app.storage.bucket_table.select(Some(0));

        // Provider filter cycles All -> GCP -> AWS -> All.
        let _ = press(&mut app, KeyCode::Char('p'));
        assert_eq!(app.storage.provider_filter, StorageProviderFilter::Gcp);
        assert_eq!(app.storage.filtered_bucket_indices("").len(), 1);
        let _ = press(&mut app, KeyCode::Char('p'));
        assert_eq!(app.storage.provider_filter, StorageProviderFilter::Aws);
        let _ = press(&mut app, KeyCode::Char('p'));
        assert_eq!(app.storage.provider_filter, StorageProviderFilter::All);

        // Enter opens Objects tab and dispatches StorageListObjects.
        let a = press(&mut app, KeyCode::Enter);
        assert!(
            matches!(a, Action::StorageListObjects { ref bucket, ref prefix, .. } if bucket.bucket.name == "b1" && prefix.is_empty())
        );
        assert_eq!(app.storage.tab, StorageTab::Objects);

        // Populate folder + object + next page token.
        app.storage.apply_objects_page(
            ObjectListingPage {
                prefixes: vec!["logs/".into()],
                objects: vec![StorageObject {
                    bucket: "b1".into(),
                    key: "app.json".into(),
                    size: 42,
                    updated: "2026-01-01".into(),
                    content_type: "application/json".into(),
                    etag: Some("e1".into()),
                    generation: None,
                    storage_class: Some("STANDARD".into()),
                }],
                next_page_token: Some("tok-2".into()),
                truncated: true,
            },
            false,
        );

        // 'n' loads next page.
        let a = press(&mut app, KeyCode::Char('n'));
        assert!(
            matches!(a, Action::StorageListObjects { page_token: Some(ref t), append: true, .. } if t == "tok-2")
        );
        app.storage.objects_loading = false;

        // Move to object row and open Preview Drawer + toggle hex mode.
        let _ = press(&mut app, KeyCode::Char('j'));
        let a = press(&mut app, KeyCode::Enter);
        assert!(matches!(a, Action::StoragePreviewObject { ref key, .. } if key == "app.json"));
        assert!(app.storage.preview.open);
        let _ = press(&mut app, KeyCode::Char('x'));
        assert!(app.storage.preview.hex_mode);
        let _ = press(&mut app, KeyCode::Esc);
        assert!(!app.storage.preview.open);

        // 'd' opens Download modal and Enter submits StorageDownloadObject.
        let _ = press(&mut app, KeyCode::Char('d'));
        assert!(matches!(app.modal, Modal::StorageDownload(_)));
        let a = press(&mut app, KeyCode::Enter);
        assert!(matches!(a, Action::StorageDownloadObject { ref key, .. } if key == "app.json"));

        // 'D' computes dry-run delete plan (never mutates directly).
        let a = press(&mut app, KeyCode::Char('D'));
        assert!(matches!(a, Action::StoragePlanDelete { ref keys, .. } if keys == &["app.json"]));

        // Readonly blocks 'D', 'u', 'h' mutations while still allowing 'd' download.
        app.readonly = true;
        let a = press(&mut app, KeyCode::Char('D'));
        assert!(matches!(a, Action::Nothing));
        let _ = press(&mut app, KeyCode::Char('u'));
        assert!(matches!(app.modal, Modal::None));
        let _ = press(&mut app, KeyCode::Char('h'));
        assert!(matches!(app.modal, Modal::None));
        app.readonly = false;

        // 'h' opens Harden modal; Enter computes dry-run plan (default toggles pre-checked for unhardened bucket).
        let _ = press(&mut app, KeyCode::Char('h'));
        assert!(matches!(app.modal, Modal::StorageHarden(_)));
        let a = press(&mut app, KeyCode::Enter);
        assert!(
            matches!(a, Action::StoragePlanHarden { ref spec, .. } if spec.enforce_public_access_prevention)
        );

        // Backspace at root returns to Buckets tab.
        let _ = press(&mut app, KeyCode::Backspace);
        assert_eq!(app.storage.tab, StorageTab::Buckets);
    }

    #[test]
    fn hotkey_8_switches_to_storage_from_welcome_and_table() {
        let mut app = App::new(
            "example".into(),
            "ops".into(),
            default_mode_map(),
            ViewKind::Run,
        );
        app.welcome = true;
        assert!(matches!(
            press(&mut app, KeyCode::Char('8')),
            Action::SwitchView(ViewKind::Storage)
        ));
        app.welcome = false;
        assert!(matches!(
            press(&mut app, KeyCode::Char('8')),
            Action::SwitchView(ViewKind::Storage)
        ));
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
    fn alt(code: KeyCode) -> Event {
        Event::Key(KeyEvent::new(code, KeyModifiers::ALT))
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
            Action::SwitchView(ViewKind::Run)
        ));
        assert!(matches!(
            press(&mut app, KeyCode::Char('2')),
            Action::SwitchView(ViewKind::Sql)
        ));
        assert!(matches!(
            press(&mut app, KeyCode::Char('3')),
            Action::SwitchView(ViewKind::Redis)
        ));
        assert!(matches!(
            press(&mut app, KeyCode::Char('4')),
            Action::SwitchView(ViewKind::AlloyDb)
        ));
        assert!(matches!(
            press(&mut app, KeyCode::Char('5')),
            Action::SwitchView(ViewKind::Cai)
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
        assert_eq!(app.suggestions.len(), 2); // scope, scopes
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.input.value(), "scope ");
        assert_eq!(app.suggestions.len(), 4); // auto, org/, folder/, proj/
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        assert_eq!(app.suggestion_sel, 2);
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.input.value(), "scope folder/");
        assert!(app.suggestions.is_empty()); // ids are free-form
        press(&mut app, KeyCode::Up);
        assert_eq!(app.suggestion_sel, 0);
    }

    #[test]
    fn scope_picker_opens_filters_multiselects_and_applies() {
        use kctl_core::scope::{HierarchyNode, NodeKind, ProjectNode, ScopeTree};
        let mut app = cai_app();
        let action = press(&mut app, KeyCode::Char('P'));
        assert!(matches!(action, Action::LoadAccessibleScopes));
        assert!(matches!(app.modal, Modal::ScopePicker(_)));

        let generation = app.generation;
        app.apply(crate::app::AppEvent::AccessibleScopesLoaded {
            generation,
            tree: Ok(ScopeTree {
                roots: vec![HierarchyNode {
                    kind: NodeKind::Folder,
                    id: "100".into(),
                    display_name: "Production".into(),
                    children: vec![],
                }],
                projects: vec![
                    ProjectNode {
                        project_id: "pay-pro".into(),
                        project_number: "1".into(),
                        display_name: "Payments Pro".into(),
                        parent: None,
                        ancestry_path: vec!["Production".into()],
                        ancestry_ids: vec!["100".into()],
                        labels: Default::default(),
                        inferred_mode: Some("pro".into()),
                    },
                    ProjectNode {
                        project_id: "dev-alpha".into(),
                        project_number: "2".into(),
                        display_name: "Dev Alpha".into(),
                        parent: None,
                        ancestry_path: vec![],
                        ancestry_ids: vec![],
                        labels: Default::default(),
                        inferred_mode: Some("alpha".into()),
                    },
                ],
                cai_roots: vec![],
                warnings: vec![],
            }),
        });

        // Move down to folder/100, Space to check it, move down to proj/pay-pro, Space to check it.
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char(' '));
        let action = press(&mut app, KeyCode::Enter);
        assert!(matches!(app.modal, Modal::None));
        match action {
            Action::Reload(spec) => {
                assert_eq!(spec.folders, vec!["100"]);
                assert_eq!(spec.projects, vec!["pay-pro"]);
            }
            other => panic!("expected Action::Reload, got {other:?}"),
        }
    }

    #[test]
    fn tree_focus_tab_esc_vim_fold_and_backspace_history() {
        let mut app = cai_app();
        assert!(app.tree_visible);
        assert_eq!(app.focus, Focus::Table);

        // Tab focuses the visible tree without hiding it.
        press(&mut app, KeyCode::Tab);
        assert!(app.tree_visible);
        assert_eq!(app.focus, Focus::Tree);

        // Vim h/l and Space fold/unfold in tree without crashing or switching focus.
        press(&mut app, KeyCode::Char('h'));
        press(&mut app, KeyCode::Char('l'));
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.focus, Focus::Tree);

        // Backspace pops scope_history; empty history sets status.
        press(&mut app, KeyCode::Backspace);
        assert_eq!(app.status, "no previous scope");
        app.scope_history
            .push(kctl_core::scope::ScopeSpec::accessible());
        let action = press(&mut app, KeyCode::Backspace);
        assert!(matches!(action, Action::PrevScope(s) if s.accessible));

        // Esc returns focus to Table while keeping the tree visible.
        press(&mut app, KeyCode::Esc);
        assert!(app.tree_visible);
        assert_eq!(app.focus, Focus::Table);

        // Tab on a hidden tree opens and focuses it.
        app.tree_visible = false;
        press(&mut app, KeyCode::Tab);
        assert!(app.tree_visible);
        assert_eq!(app.focus, Focus::Tree);
    }

    #[test]
    fn screen_modes_cycle_and_fullscreen_toggle() {
        let mut app = cai_app();
        assert_eq!(app.screen_mode, ScreenMode::Normal);
        press(&mut app, KeyCode::Char('+'));
        assert_eq!(app.screen_mode, ScreenMode::Half);
        press(&mut app, KeyCode::Char('+'));
        assert_eq!(app.screen_mode, ScreenMode::Full);
        press(&mut app, KeyCode::Char('_'));
        assert_eq!(app.screen_mode, ScreenMode::Half);
        press(&mut app, KeyCode::Char('F'));
        assert_eq!(app.screen_mode, ScreenMode::Full);
        press(&mut app, KeyCode::Char('F'));
        assert_eq!(app.screen_mode, ScreenMode::Normal);
    }

    #[test]
    fn alt_arrows_nudge_pane_shares_with_clamps() {
        let mut app = cai_app();
        let base_tree = app.tree_percent;
        handle(&mut app, alt(KeyCode::Right));
        assert_eq!(app.tree_percent, base_tree + 5);
        handle(&mut app, alt(KeyCode::Left));
        assert_eq!(app.tree_percent, base_tree);
        for _ in 0..20 {
            handle(&mut app, alt(KeyCode::Left));
        }
        assert_eq!(app.tree_percent, 15);
        for _ in 0..20 {
            handle(&mut app, alt(KeyCode::Right));
        }
        assert_eq!(app.tree_percent, 60);
        for _ in 0..20 {
            handle(&mut app, alt(KeyCode::Down));
        }
        assert_eq!(app.bottom_percent, 15);
        for _ in 0..20 {
            handle(&mut app, alt(KeyCode::Up));
        }
        assert_eq!(app.bottom_percent, 70);
    }

    #[test]
    fn w_toggles_wrap_only_while_reading_documents() {
        let mut app = ma_app();
        // Table focus, drawer closed: maintenance window form.
        press(&mut app, KeyCode::Char('w'));
        assert!(matches!(
            app.modal,
            Modal::Form {
                kind: FormKind::Window,
                ..
            }
        ));
        app.modal = Modal::None;
        // Drawer open: wrap toggle, no form.
        app.drawer_open = true;
        let before = app.detail_wrap;
        press(&mut app, KeyCode::Char('w'));
        assert_eq!(app.detail_wrap, !before);
        assert!(matches!(app.modal, Modal::None));
        // Inspector focus: wrap toggle back.
        app.drawer_open = false;
        app.focus = Focus::Inspector;
        press(&mut app, KeyCode::Char('w'));
        assert_eq!(app.detail_wrap, before);
    }

    #[test]
    fn tree_auto_hide_preserves_preference_and_config_clamps() {
        let mut app = cai_app();
        app.tree_min_width = 100;
        assert!(app.tree_shown(120));
        assert!(!app.tree_shown(80));
        assert!(app.tree_visible); // preference preserved while auto-hidden
        app.tree_visible = false;
        assert!(!app.tree_shown(120));
        let ui = kctl_core::config::UiConfig {
            tree_percent: 5,
            bottom_percent: 99,
            min_width: 60,
            detail_wrap: false,
            mouse: true,
        };
        app.apply_ui_config(&ui);
        assert_eq!(app.tree_percent, 15);
        assert_eq!(app.bottom_percent, 70);
        assert_eq!(app.tree_min_width, 60);
        assert!(!app.detail_wrap);
    }

    fn mouse(kind: MouseEventKind, column: u16, row: u16) -> Event {
        Event::Mouse(MouseEvent {
            kind,
            column,
            row,
            modifiers: KeyModifiers::NONE,
        })
    }

    #[test]
    fn mouse_click_row_selects_and_double_click_opens_detail() {
        use ratatui::layout::Rect;
        let mut app = cai_app();
        app.screen_area = Rect::new(0, 0, 120, 40);
        app.table_geom = crate::app::TableGeom {
            inner: Rect::new(31, 2, 88, 28),
            offset: 0,
            first_row_y: 3,
            borders: vec![],
        };
        app.pane_rects = vec![(Rect::new(31, 2, 88, 28), Focus::Table)];
        app.focus = Focus::Tree;
        handle(
            &mut app,
            mouse(MouseEventKind::Down(MouseButton::Left), 40, 4),
        );
        assert_eq!(app.focus, Focus::Table);
        assert_eq!(app.table_state.selected(), Some(1));
        assert!(app.detail.is_none());
        handle(
            &mut app,
            mouse(MouseEventKind::Up(MouseButton::Left), 40, 4),
        );
        handle(
            &mut app,
            mouse(MouseEventKind::Down(MouseButton::Left), 40, 4),
        );
        assert!(
            app.detail.is_some(),
            "double-click must open the detail page"
        );
    }

    #[test]
    fn mouse_view_pill_switches_and_shift_wheel_pans_columns() {
        use ratatui::layout::Rect;
        let mut app = cai_app();
        app.screen_area = Rect::new(0, 0, 120, 40);
        app.view_tab_rects = vec![(Rect::new(60, 0, 6, 1), ViewKind::Sql)];
        assert!(matches!(
            handle(
                &mut app,
                mouse(MouseEventKind::Down(MouseButton::Left), 62, 0)
            ),
            Action::SwitchView(ViewKind::Sql)
        ));
        app.focus = Focus::Table;
        handle(
            &mut app,
            Event::Mouse(MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: 40,
                row: 10,
                modifiers: KeyModifiers::SHIFT,
            }),
        );
        assert_eq!(app.col_scroll, 1);
        handle(&mut app, mouse(MouseEventKind::ScrollLeft, 40, 10));
        assert_eq!(app.col_scroll, 0);
    }

    #[test]
    fn mouse_wheel_and_clicks_drive_scope_picker_and_help() {
        use ratatui::layout::Rect;
        let mut app = cai_app();
        app.screen_area = Rect::new(0, 0, 120, 40);
        press(&mut app, KeyCode::Char('P'));
        // Seed accessible scopes (headless app has no live discovery).
        if let Modal::ScopePicker(s) = &mut app.modal {
            s.entries = (0..5)
                .map(|i| crate::app::ScopePickerEntry {
                    kind: crate::app::ScopePickerKind::Project,
                    id: format!("demo-{i}"),
                    label: format!("demo-{i}"),
                    detail: "project".into(),
                })
                .collect();
            s.loading = false;
        }
        let len = match &app.modal {
            Modal::ScopePicker(s) => s.entries.len(),
            _ => 0,
        };
        assert!(len > 0);
        handle(&mut app, mouse(MouseEventKind::ScrollDown, 60, 20));
        let sel = match &app.modal {
            Modal::ScopePicker(s) => s.selected,
            _ => 99,
        };
        assert_eq!(sel, 3.min(len - 1));
        // Click the first list row to select; double-click applies (Reload).
        let rect = crate::ui::popup(app.screen_area, 76, 80);
        let list_y = rect.y + 3;
        handle(
            &mut app,
            mouse(MouseEventKind::Down(MouseButton::Left), rect.x + 3, list_y),
        );
        let sel = match &app.modal {
            Modal::ScopePicker(s) => s.selected,
            _ => 99,
        };
        assert_eq!(sel, 0);
        handle(
            &mut app,
            mouse(MouseEventKind::Up(MouseButton::Left), rect.x + 3, list_y),
        );
        let action = handle(
            &mut app,
            mouse(MouseEventKind::Down(MouseButton::Left), rect.x + 3, list_y),
        );
        assert!(matches!(action, Action::Reload(_)));
        app.help_open = true;
        handle(&mut app, mouse(MouseEventKind::ScrollDown, 5, 5));
        assert_eq!(app.help_scroll, 3);
    }

    #[test]
    fn mouse_diff_footer_buttons_cancel_and_confirm() {
        use ratatui::layout::Rect;
        let mut app = run_app();
        press(&mut app, KeyCode::Char('s'));
        press(&mut app, KeyCode::Char('3'));
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.modal, Modal::Diff { .. }));
        app.diff_btn_rects = vec![
            (Rect::new(10, 30, 14, 1), true),
            (Rect::new(26, 30, 13, 1), false),
        ];
        handle(
            &mut app,
            mouse(MouseEventKind::Down(MouseButton::Left), 30, 30),
        );
        assert!(matches!(app.modal, Modal::None));
        // Re-open the diff and click the confirm pill: must dispatch the apply.
        press(&mut app, KeyCode::Char('s'));
        press(&mut app, KeyCode::Char('3'));
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.modal, Modal::Diff { .. }));
        app.diff_btn_rects = vec![(Rect::new(10, 30, 14, 1), true)];
        let action = handle(
            &mut app,
            mouse(MouseEventKind::Down(MouseButton::Left), 12, 30),
        );
        assert!(!matches!(action, Action::Nothing));
    }

    #[test]
    fn welcome_page_navigates_and_activates_lazily() {
        let mut app = cai_app();
        app.welcome = true;
        // j/k navigate the service launcher.
        press(&mut app, KeyCode::Char('j'));
        assert_eq!(app.welcome_sel, 1);
        press(&mut app, KeyCode::Char('k'));
        assert_eq!(app.welcome_sel, 0);
        // Enter on item 0 launches Cloud Run and exits welcome.
        let action = press(&mut app, KeyCode::Enter);
        assert!(matches!(action, Action::SwitchView(ViewKind::Run)));
        assert!(!app.welcome);
        // Number keys launch directly (2 -> Cloud SQL, 5 -> CAI).
        app.welcome = true;
        assert!(matches!(
            press(&mut app, KeyCode::Char('2')),
            Action::SwitchView(ViewKind::Sql)
        ));
        assert!(matches!(
            press(&mut app, KeyCode::Char('5')),
            Action::SwitchView(ViewKind::Cai)
        ));
        // P opens the scope picker over welcome (welcome stays).
        press(&mut app, KeyCode::Char('P'));
        assert!(matches!(app.modal, Modal::ScopePicker(_)));
        assert!(app.welcome);
    }

    #[test]
    fn column_picker_toggles_extras_and_persists() {
        let mut app = ma_app();
        press(&mut app, KeyCode::Char('C'));
        assert!(matches!(app.modal, Modal::ColumnPicker(_)));
        // Move to an extra column (beyond the 7 default SQL columns) and toggle it on.
        for _ in 0..7 {
            press(&mut app, KeyCode::Char('j'));
        }
        press(&mut app, KeyCode::Char(' '));
        let action = press(&mut app, KeyCode::Enter);
        assert!(matches!(action, Action::SaveLayouts(_)));
        assert!(matches!(app.modal, Modal::None));
        assert!(app.active_columns().iter().any(|c| c.key == "db_version"));
    }

    #[test]
    fn detail_page_structured_json_toggle_and_logs() {
        let mut app = ma_app();
        press(&mut app, KeyCode::Enter);
        assert!(app.detail.as_ref().is_some_and(|d| !d.raw_json));
        // J toggles raw JSON view.
        press(&mut app, KeyCode::Char('J'));
        assert!(app.detail.as_ref().is_some_and(|d| d.raw_json));
        // l jumps straight to full-screen stream logs.
        let action = press(&mut app, KeyCode::Char('l'));
        assert!(matches!(action, Action::LoadLogs { .. }));
        assert!(app.logs.is_some());
        // f pauses follow, s cycles severity and reloads.
        press(&mut app, KeyCode::Char('f'));
        assert!(!app.logs.as_ref().unwrap().follow);
        let action = press(&mut app, KeyCode::Char('s'));
        assert!(matches!(
            action,
            Action::LoadLogs {
                severity: Some(_),
                ..
            }
        ));
        // Esc closes logs back to detail; second Esc closes detail back to table.
        press(&mut app, KeyCode::Esc);
        assert!(app.logs.is_none());
        assert!(app.detail.is_some());
        press(&mut app, KeyCode::Esc);
        assert!(app.detail.is_none());
        assert_eq!(app.focus, Focus::Table);
    }

    #[test]
    fn mouse_drag_resizes_columns_with_clamps() {
        use ratatui::layout::Rect;
        let mut app = cai_app();
        app.table_geom = crate::app::TableGeom {
            inner: Rect::new(31, 2, 88, 28),
            offset: 0,
            first_row_y: 3,
            borders: vec![crate::app::ColBorder {
                x: 50,
                key: "project".into(),
                width: 18,
            }],
        };
        handle(
            &mut app,
            mouse(MouseEventKind::Down(MouseButton::Left), 50, 3),
        );
        assert!(app.col_drag.is_some());
        handle(
            &mut app,
            mouse(MouseEventKind::Drag(MouseButton::Left), 56, 3),
        );
        assert_eq!(app.col_overrides.get("project"), Some(&24));
        // active_columns picks up the override as a fixed width.
        let cols = app.active_columns();
        let p = cols.iter().find(|c| c.key == "project").unwrap();
        assert_eq!(p.width, crate::app::Width::Fixed(24));
        // Clamp at the minimum.
        handle(
            &mut app,
            mouse(MouseEventKind::Drag(MouseButton::Left), 0, 3),
        );
        assert_eq!(app.col_overrides.get("project"), Some(&4));
        handle(&mut app, mouse(MouseEventKind::Up(MouseButton::Left), 0, 3));
        assert!(app.col_drag.is_none());
        // ±1 tolerance around the separator gap.
        handle(
            &mut app,
            mouse(MouseEventKind::Down(MouseButton::Left), 51, 3),
        );
        assert!(app.col_drag.is_some());
        handle(
            &mut app,
            mouse(MouseEventKind::Up(MouseButton::Left), 51, 3),
        );
        // :layout reset-cols clears all width overrides.
        app.execute_command(crate::app::Command::Layout("reset-cols".into()));
        assert!(app.col_overrides.is_empty());
    }

    #[test]
    fn mouse_drag_resizes_panes_with_clamps() {
        use ratatui::layout::Rect;
        let mut app = cai_app();
        app.pane_layout = crate::app::PaneLayout {
            content: Rect::new(0, 1, 120, 30),
            tree_border_x: Some(29),
            right: Rect::new(30, 1, 90, 30),
            bottom_border_y: Some(20),
        };
        // Grab the tree border (either side) and drag right.
        handle(
            &mut app,
            mouse(MouseEventKind::Down(MouseButton::Left), 29, 5),
        );
        assert_eq!(app.resizing, Some(ResizeDrag::Tree));
        handle(
            &mut app,
            mouse(MouseEventKind::Drag(MouseButton::Left), 40, 5),
        );
        assert_eq!(app.tree_percent, 34); // (40+1)*100/120
        handle(
            &mut app,
            mouse(MouseEventKind::Up(MouseButton::Left), 40, 5),
        );
        assert_eq!(app.resizing, None);
        // Clamp at the extremes.
        handle(
            &mut app,
            mouse(MouseEventKind::Down(MouseButton::Left), 30, 5),
        );
        handle(
            &mut app,
            mouse(MouseEventKind::Drag(MouseButton::Left), 200, 5),
        );
        assert_eq!(app.tree_percent, 60);
        handle(
            &mut app,
            mouse(MouseEventKind::Drag(MouseButton::Left), 0, 5),
        );
        assert_eq!(app.tree_percent, 15);
        handle(&mut app, mouse(MouseEventKind::Up(MouseButton::Left), 0, 5));
        // Bottom border drag.
        handle(
            &mut app,
            mouse(MouseEventKind::Down(MouseButton::Left), 50, 20),
        );
        assert_eq!(app.resizing, Some(ResizeDrag::Bottom));
        handle(
            &mut app,
            mouse(MouseEventKind::Drag(MouseButton::Left), 50, 25),
        );
        assert_eq!(app.bottom_percent, 20); // (31-25)*100/30
        handle(
            &mut app,
            mouse(MouseEventKind::Up(MouseButton::Left), 50, 25),
        );
        // Miss: clicking inside a pane does not start a drag.
        handle(
            &mut app,
            mouse(MouseEventKind::Down(MouseButton::Left), 60, 10),
        );
        assert_eq!(app.resizing, None);
        // No border grabs while help/modal overlays are open.
        app.help_open = true;
        handle(
            &mut app,
            mouse(MouseEventKind::Down(MouseButton::Left), 29, 5),
        );
        assert_eq!(app.resizing, None);
    }

    #[test]
    fn wrapped_inspector_scrolls_by_display_rows() {
        let mut app = cai_app();
        app.inspector = Some(json!({"k": "v"}));
        app.focus = Focus::Inspector;
        app.detail_wrap = true;
        press(&mut app, KeyCode::Char('j'));
        assert_eq!(app.inspector_vscroll, 1);
        press(&mut app, KeyCode::Char('k'));
        assert_eq!(app.inspector_vscroll, 0);
        press(&mut app, KeyCode::Char('k'));
        assert_eq!(app.inspector_vscroll, 0); // never negative
        press(&mut app, KeyCode::Char('j'));
        press(&mut app, KeyCode::Char('g'));
        assert_eq!(app.inspector_vscroll, 0); // g jumps to top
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
        assert!(matches!(&app.modal, Modal::Agent(s) if s.input.value() == "hi"));
        let a = press(&mut app, KeyCode::Enter);
        assert!(matches!(a, Action::RunAgent { question, .. } if question == "hi"));
        assert!(
            matches!(&app.modal, Modal::Agent(s) if s.running && s.input.value().is_empty() && s.transcript.len() == 1)
        );
        press(&mut app, KeyCode::Char('x'));
        assert!(matches!(&app.modal, Modal::Agent(s) if s.input.value().is_empty()));
        let close_action = press(&mut app, KeyCode::Esc);
        assert!(matches!(close_action, Action::CancelAgent));
        assert!(matches!(app.modal, Modal::None));
    }

    fn secrets_app() -> App {
        use kctl_gcp::secrets::{SecretRecord, SecretVersionRecord, SecretVersionState};
        use kctl_resources::secrets::{
            SecretHygieneFinding, SecretHygieneKind, SecretHygieneSeverity, SecretInventoryItem,
        };
        use std::collections::BTreeMap;

        let mut app = App::new(
            "demo".into(),
            "quota-demo".into(),
            BTreeMap::new(),
            ViewKind::Secrets,
        );
        let items = vec![
            SecretInventoryItem {
                secret: SecretRecord {
                    name: "projects/demo-app-prod/secrets/db-password".into(),
                    project: "demo-app-prod".into(),
                    secret_id: "db-password".into(),
                    create_time: Some("2026-01-10T08:00:00Z".into()),
                    labels: BTreeMap::from([("env".into(), "prod".into())]),
                    replication_summary: "user-managed(us-central1)".into(),
                    cmek_keys: vec![
                        "projects/demo-kms/locations/us-central1/keyRings/ring/cryptoKeys/db"
                            .into(),
                    ],
                    expire_time: Some("2027-06-01T00:00:00Z".into()),
                    rotation_period: Some("2592000s".into()),
                    ..Default::default()
                },
                versions: vec![
                    SecretVersionRecord {
                        name: "projects/demo-app-prod/secrets/db-password/versions/2".into(),
                        version_id: "2".into(),
                        state: SecretVersionState::Enabled,
                        create_time: Some("2026-02-01T10:00:00Z".into()),
                        etag: Some("etag-2".into()),
                        ..Default::default()
                    },
                    SecretVersionRecord {
                        name: "projects/demo-app-prod/secrets/db-password/versions/1".into(),
                        version_id: "1".into(),
                        state: SecretVersionState::Disabled,
                        create_time: Some("2026-01-10T08:00:00Z".into()),
                        etag: Some("etag-1".into()),
                        ..Default::default()
                    },
                ],
                enabled_count: 1,
                disabled_count: 1,
                destroyed_count: 0,
                findings: vec![],
            },
            SecretInventoryItem {
                secret: SecretRecord {
                    name: "projects/demo-ops-dev/secrets/api-token".into(),
                    project: "demo-ops-dev".into(),
                    secret_id: "api-token".into(),
                    create_time: Some("2025-11-01T08:00:00Z".into()),
                    replication_summary: "automatic".into(),
                    ..Default::default()
                },
                versions: vec![SecretVersionRecord {
                    name: "projects/demo-ops-dev/secrets/api-token/versions/1".into(),
                    version_id: "1".into(),
                    state: SecretVersionState::Destroyed,
                    create_time: Some("2025-11-01T08:00:00Z".into()),
                    destroy_time: Some("2026-01-01T00:00:00Z".into()),
                    ..Default::default()
                }],
                enabled_count: 0,
                disabled_count: 0,
                destroyed_count: 1,
                findings: vec![SecretHygieneFinding {
                    kind: SecretHygieneKind::NoEnabledVersions,
                    severity: SecretHygieneSeverity::High,
                    title: "No enabled versions".into(),
                    detail: "Secret has 0 ENABLED versions".into(),
                    recommendation: "Add a new version or delete unused secret".into(),
                }],
            },
        ];
        app.secrets.set_items(items, vec![]);
        app
    }

    #[test]
    fn secrets_hotkey_7_and_command_aliases() {
        let mut app = run_app();
        assert!(matches!(
            press(&mut app, KeyCode::Char('7')),
            Action::SwitchView(ViewKind::Secrets)
        ));
        assert_eq!(ViewKind::parse("secrets").ok(), Some(ViewKind::Secrets));
        assert_eq!(ViewKind::parse("sm").ok(), Some(ViewKind::Secrets));
        assert_eq!(ViewKind::parse("secret").ok(), Some(ViewKind::Secrets));
    }

    #[test]
    fn secrets_browsing_is_strictly_metadata_only() {
        let mut app = secrets_app();
        // Navigating Secrets, Hygiene, opening metadata detail NEVER emits SecretAccess.
        assert!(matches!(
            press(&mut app, KeyCode::Char('j')),
            Action::Nothing
        ));
        assert!(matches!(
            press(&mut app, KeyCode::Char('k')),
            Action::Nothing
        ));
        assert!(matches!(press(&mut app, KeyCode::Enter), Action::Nothing));
        assert!(matches!(app.modal, Modal::SecretDetail(_)));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.modal, Modal::None));

        // Switching tabs via Tab / 1 / 2 / 3 / [ / ] never auto-fetches payloads.
        assert!(matches!(press(&mut app, KeyCode::Tab), Action::Nothing));
        assert_eq!(app.secrets.tab, SecretsTab::Versions);
        assert!(matches!(
            press(&mut app, KeyCode::Char('j')),
            Action::Nothing
        ));
        assert!(matches!(
            press(&mut app, KeyCode::Char('3')),
            Action::Nothing
        ));
        assert_eq!(app.secrets.tab, SecretsTab::Hygiene);
        assert!(matches!(
            press(&mut app, KeyCode::Char('1')),
            Action::Nothing
        ));
        assert_eq!(app.secrets.tab, SecretsTab::Secrets);
    }

    #[test]
    fn secrets_explicit_reveal_masked_by_default_and_auto_zeroizes() {
        use crate::app::AppEvent;
        use kctl_gcp::secrets::SecretPayload;

        let mut app = secrets_app();
        press(&mut app, KeyCode::Char('2'));
        assert_eq!(app.secrets.tab, SecretsTab::Versions);

        // Explicit r on Versions emits Action::SecretAccess and opens loading masked modal.
        let act = press(&mut app, KeyCode::Char('r'));
        assert!(matches!(
            act,
            Action::SecretAccess {
                ref project,
                ref secret_id,
                ref version_id,
                ..
            } if project == "demo-app-prod" && secret_id == "db-password" && version_id == "2"
        ));
        assert!(matches!(app.modal, Modal::SecretReveal(_)));

        // Delivering payload keeps it MASKED by default.
        let generation = app.generation;
        app.apply(AppEvent::SecretPayloadLoaded {
            generation,
            project: "demo-app-prod".into(),
            secret_id: "db-password".into(),
            version_id: "2".into(),
            result: Ok(SecretPayload::new(b"super-secret-demo-value".to_vec())),
        });
        if let Modal::SecretReveal(ref state) = app.modal {
            assert!(!state.is_revealed());
            assert!(state.has_payload());
            assert_eq!(state.byte_len(), Some(23));
            assert!(state.revealed_lines().is_empty());
        } else {
            panic!("expected SecretReveal modal");
        }

        // Explicit x toggles plaintext visibility; v re-masks.
        press(&mut app, KeyCode::Char('x'));
        if let Modal::SecretReveal(ref state) = app.modal {
            assert!(state.is_revealed());
            assert_eq!(state.revealed_lines(), vec!["super-secret-demo-value"]);
        } else {
            panic!("expected SecretReveal modal");
        }
        press(&mut app, KeyCode::Char('v'));
        if let Modal::SecretReveal(ref state) = app.modal {
            assert!(!state.is_revealed());
            assert!(state.revealed_lines().is_empty());
        } else {
            panic!("expected SecretReveal modal");
        }

        // Reveal again then press Esc: immediately closes & zeroizes/drops SecretPayload.
        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.modal, Modal::None));
        assert!(app.status.contains("cleared"));

        // Destroyed versions cannot be accessed.
        press(&mut app, KeyCode::Char('1'));
        press(&mut app, KeyCode::Char('j')); // api-token (only DESTROYED v1)
        press(&mut app, KeyCode::Char('2'));
        assert!(matches!(
            press(&mut app, KeyCode::Char('r')),
            Action::Nothing
        ));
        assert!(matches!(app.modal, Modal::None));
        assert!(app.status.contains("DESTROYED"));
    }

    #[test]
    fn secrets_readonly_blocks_all_mutations() {
        let mut app = secrets_app();
        app.readonly = true;
        press(&mut app, KeyCode::Char('2'));
        for ch in ['D', 'E', 'X', 'a', 'u'] {
            let act = press(&mut app, KeyCode::Char(ch));
            assert!(
                matches!(act, Action::Nothing),
                "key {ch} must be blocked in readonly"
            );
            assert!(matches!(app.modal, Modal::None));
            assert!(app.status.contains("read-only"));
        }
    }

    #[test]
    fn secrets_guided_mutations_and_destroy_typed_confirm() {
        use crate::app::AppEvent;
        use kctl_resources::secrets::{SecretMutation, SecretMutationPlan};
        use kctl_resources::{ChangeDisposition, FieldDiff, PlannedChange, ResourceId};

        let mut app = secrets_app();
        press(&mut app, KeyCode::Char('2'));

        // D -> DisableVersion plan
        assert!(matches!(
            press(&mut app, KeyCode::Char('D')),
            Action::SecretsPlan { ops, .. }
                if matches!(ops.as_slice(), [SecretMutation::DisableVersion { version_id, .. }] if version_id == "2")
        ));

        // E -> EnableVersion plan
        assert!(matches!(
            press(&mut app, KeyCode::Char('E')),
            Action::SecretsPlan { ops, .. }
                if matches!(ops.as_slice(), [SecretMutation::EnableVersion { version_id, .. }] if version_id == "2")
        ));

        // X -> DestroyVersion plan; delivering plan opens Modal::Diff with need_typed_confirm = true.
        assert!(matches!(
            press(&mut app, KeyCode::Char('X')),
            Action::SecretsPlan { ops, .. }
                if matches!(ops.as_slice(), [SecretMutation::DestroyVersion { version_id, .. }] if version_id == "2")
        ));
        let generation = app.generation;
        app.apply(AppEvent::SecretsPlanReady {
            generation,
            result: Ok(SecretMutationPlan {
                changes: vec![PlannedChange {
                    resource_id: ResourceId {
                        provider: None,
                        service: "secrets".into(),
                        project: "demo-app-prod".into(),
                        location: "global".into(),
                        name: "db-password@2".into(),
                        full_name: "projects/demo-app-prod/secrets/db-password/versions/2".into(),
                    },
                    action: "destroy_version".into(),
                    disposition: ChangeDisposition::WillChange,
                    fields: vec![FieldDiff {
                        field: "state".into(),
                        before: "ENABLED".into(),
                        after: "DESTROYED (PERMANENT)".into(),
                    }],
                }],
                operations: vec![SecretMutation::DestroyVersion {
                    project: "demo-app-prod".into(),
                    secret_id: "db-password".into(),
                    version_id: "2".into(),
                    etag: None,
                }],
            }),
        });
        assert!(matches!(
            app.modal,
            Modal::Diff {
                need_typed_confirm: true,
                ..
            }
        ));
        // Enter before typing "apply" does NOT dispatch Apply.
        assert!(matches!(press(&mut app, KeyCode::Enter), Action::Nothing));
        // Type "apply" then Enter -> dispatches Action::Apply!
        for c in "apply".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        assert!(matches!(
            press(&mut app, KeyCode::Enter),
            Action::Apply { .. }
        ));

        // a -> AddVersion form -> submit file path -> Action::SecretsPlanAddVersionFile.
        press(&mut app, KeyCode::Char('a'));
        assert!(matches!(app.modal, Modal::SecretForm(_)));
        for c in "/tmp/demo-secret.bin".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        assert!(matches!(
            press(&mut app, KeyCode::Enter),
            Action::SecretsPlanAddVersionFile { path, .. } if path == "/tmp/demo-secret.bin"
        ));

        // u -> UpdatePolicy form -> submit -> Action::SecretsPlan([UpdatePolicy]).
        press(&mut app, KeyCode::Char('u'));
        assert!(matches!(app.modal, Modal::SecretForm(_)));
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Tab);
        for c in "team=platform".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        assert!(matches!(
            press(&mut app, KeyCode::Enter),
            Action::SecretsPlan { ops, .. }
                if matches!(ops.as_slice(), [SecretMutation::UpdatePolicy { .. }])
        ));
    }
}
