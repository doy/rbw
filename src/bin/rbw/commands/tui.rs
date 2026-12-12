mod form;

use std::time::{Duration, Instant};

use ratatui::{
    crossterm::{
        event::{
            self, DisableBracketedPaste, EnableBracketedPaste, Event,
            KeyCode, KeyEvent, KeyEventKind, KeyModifiers,
        },
        execute,
    },
    layout::{Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span, Text},
    widgets::{
        Block, BorderType, Cell, Clear, HighlightSpacing, List, ListItem,
        ListState, Padding, Paragraph, Row as TRow, Table, TableState, Wrap,
    },
    DefaultTerminal, Frame,
};

use self::form::{Form, Kind};
use super::{
    decrypt_cipher, decrypt_list_cipher, generate_totp, load_db,
    parse_totp_secret, DecryptedCipher, DecryptedData, ListField,
};

const STATUS_TTL: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_secs(1);

struct Item {
    id: String,
    name: String,
    user: String,
    folder: Option<String>,
    kind: String,
    haystack: String,
}

struct Row {
    label: String,
    value: String,
    secret: bool,
    totp: bool,
    uri: bool,
}

impl Row {
    fn new(label: &str, value: &str, secret: bool) -> Self {
        Self {
            label: label.to_string(),
            value: value.to_string(),
            secret,
            totp: false,
            uri: false,
        }
    }

    // TOTP rows hold the secret, the code is generated when shown or copied
    fn current(&self) -> String {
        if self.totp {
            generate_totp(&self.value)
                .unwrap_or_else(|e| format!("error: {e}"))
        } else {
            self.value.clone()
        }
    }
}

struct Detail {
    cipher: DecryptedCipher,
    rows: Vec<Row>,
    state: ListState,
    reveal: bool,
}

enum Popup {
    Help,
    Confirm(String, Confirm),
    Generator(Generator),
    History(ListState, bool),
    NewEntry(ListState),
    Prompt(String, String, PromptFor),
}

enum Confirm {
    Trash(String),
    DiscardForm,
}

enum PromptFor {
    TextField,
    HiddenField,
}

struct Generator {
    len: usize,
    ty: usize,
    value: String,
    // insert into the form instead of copying
    for_form: bool,
}

const GEN_TYPES: [(&str, rbw::pwgen::Type); 5] = [
    ("all characters", rbw::pwgen::Type::AllChars),
    ("no symbols", rbw::pwgen::Type::NoSymbols),
    ("numbers", rbw::pwgen::Type::Numbers),
    ("non-confusables", rbw::pwgen::Type::NonConfusables),
    ("diceware words", rbw::pwgen::Type::Diceware),
];

impl Generator {
    fn regenerate(&mut self) {
        self.value = rbw::pwgen::pwgen(GEN_TYPES[self.ty].1, self.len);
    }
}

struct App {
    db: rbw::db::Db,
    items: Vec<Item>,
    folders: Vec<String>,
    folder_state: ListState,
    folders_focused: bool,
    filtered: Vec<usize>,
    query: String,
    table: TableState,
    detail: Option<Detail>,
    form: Option<Form>,
    popup: Option<Popup>,
    // message, when it was set, whether it is an error
    status: Option<(String, Instant, bool)>,
    email: String,
    locked: bool,
    gen_len: usize,
    gen_ty: usize,
    clipboard_timeout: u64,
    // the agent saves the database after a background sync
    db_path: std::path::PathBuf,
    db_mtime: Option<std::time::SystemTime>,
    quit: bool,
}

pub fn run() -> anyhow::Result<()> {
    super::unlock()?;
    let config = rbw::config::Config::load()?;
    let mut app = App {
        db: load_db()?,
        items: vec![],
        folders: vec![],
        folder_state: ListState::default().with_selected(Some(0)),
        folders_focused: false,
        filtered: vec![],
        query: String::new(),
        table: TableState::default(),
        detail: None,
        form: None,
        popup: None,
        status: None,
        email: config.email.clone().unwrap_or_default(),
        locked: false,
        gen_len: 24,
        gen_ty: 0,
        clipboard_timeout: config.clipboard_timeout,
        db_path: rbw::dirs::db_file(
            &config.server_name(),
            config.email.as_deref().unwrap_or_default(),
        ),
        db_mtime: None,
        quit: false,
    };
    app.db_mtime = mtime(&app.db_path);
    app.reload()?;

    let mut terminal = init_terminal();
    let res = app.event_loop(&mut terminal);
    restore_terminal();
    res
}

fn init_terminal() -> DefaultTerminal {
    let terminal = ratatui::init();
    // pasting into the search and form fields arrives as one event
    let _ = execute!(std::io::stdout(), EnableBracketedPaste);
    terminal
}

fn restore_terminal() {
    let _ = execute!(std::io::stdout(), DisableBracketedPaste);
    ratatui::restore();
}

// hand the terminal to something else (pinentry, an editor) for a moment
fn suspended<T>(terminal: &mut DefaultTerminal, f: impl FnOnce() -> T) -> T {
    restore_terminal();
    let res = f();
    *terminal = init_terminal();
    res
}

fn mtime(path: &std::path::Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl App {
    fn reload(&mut self) -> anyhow::Result<()> {
        let fields = [
            ListField::Name,
            ListField::User,
            ListField::Folder,
            ListField::Uri,
            ListField::EntryType,
        ];
        let mut items = self
            .db
            .entries
            .iter()
            .map(|entry| {
                let c = decrypt_list_cipher(entry, &fields)?;
                let name = c.name.unwrap_or_default();
                let user = c.user.unwrap_or_default();
                let mut haystack = format!("{name}\n{user}");
                if let Some(folder) = &c.folder {
                    haystack.push('\n');
                    haystack.push_str(folder);
                }
                for uri in c.uris.iter().flatten() {
                    haystack.push('\n');
                    haystack.push_str(uri);
                }
                Ok(Item {
                    id: c.id,
                    haystack: haystack.to_lowercase(),
                    name,
                    user,
                    folder: c.folder,
                    kind: c.entry_type.unwrap_or_default(),
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        items.sort_unstable_by(|a, b| {
            (a.name.to_lowercase(), &a.user)
                .cmp(&(b.name.to_lowercase(), &b.user))
        });
        let mut folders: Vec<String> =
            items.iter().filter_map(|i| i.folder.clone()).collect();
        folders.sort_unstable();
        folders.dedup();
        let selected_folder = self.folder_filter().map(str::to_string);
        self.folders = folders;
        // keep the same folder selected if it still exists
        let folder_index = match selected_folder.as_deref() {
            None => 0,
            Some("") => 1,
            Some(f) => self
                .folders
                .iter()
                .position(|x| x == f)
                .map_or(0, |i| i + 2),
        };
        self.folder_state.select(Some(folder_index));
        let selected_id = self.selected_item().map(|i| i.id.clone());
        self.items = items;
        self.refilter();
        if let Some(pos) = selected_id.and_then(|id| {
            self.filtered.iter().position(|&i| self.items[i].id == id)
        }) {
            self.table.select(Some(pos));
        }
        Ok(())
    }

    // None means all folders, Some("") entries without a folder
    fn folder_filter(&self) -> Option<&str> {
        match self.folder_state.selected().unwrap_or(0) {
            0 => None,
            1 => Some(""),
            i => self.folders.get(i - 2).map(String::as_str),
        }
    }

    fn refilter(&mut self) {
        let query = self.query.to_lowercase();
        let terms: Vec<&str> = query.split_whitespace().collect();
        let folder = self.folder_filter();
        self.filtered = self
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| match folder {
                None => true,
                Some("") => item.folder.is_none(),
                Some(f) => item.folder.as_deref() == Some(f),
            })
            .filter(|(_, item)| {
                terms.iter().all(|t| item.haystack.contains(t))
            })
            .map(|(i, _)| i)
            .collect();
        self.table.select((!self.filtered.is_empty()).then_some(0));
    }

    fn selected_item(&self) -> Option<&Item> {
        self.table
            .selected()
            .and_then(|i| self.filtered.get(i))
            .map(|&i| &self.items[i])
    }

    fn set_status(&mut self, msg: impl Into<String>) {
        self.status = Some((msg.into(), Instant::now(), false));
    }

    fn set_error(&mut self, msg: impl Into<String>) {
        self.status = Some((msg.into(), Instant::now(), true));
    }

    fn lock_screen(&mut self) {
        self.locked = true;
        self.items.clear();
        self.filtered.clear();
        self.folders.clear();
        self.detail = None;
        self.popup = None;
    }

    // the agent may have locked itself; pinentry needs the normal terminal
    fn ensure_unlocked(terminal: &mut DefaultTerminal) -> anyhow::Result<()> {
        if crate::actions::unlocked().is_ok() {
            return Ok(());
        }
        suspended(terminal, super::unlock)
    }

    fn unlock(
        &mut self,
        terminal: &mut DefaultTerminal,
    ) -> anyhow::Result<()> {
        Self::ensure_unlocked(terminal)?;
        self.db = load_db()?;
        self.locked = false;
        self.reload()
    }

    fn entry(&self, id: &str) -> anyhow::Result<&rbw::db::Entry> {
        self.db
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| anyhow::anyhow!("entry {id} disappeared"))
    }

    fn decrypt(
        &self,
        terminal: &mut DefaultTerminal,
        id: &str,
    ) -> anyhow::Result<DecryptedCipher> {
        Self::ensure_unlocked(terminal)?;
        let entry = self.entry(id)?;
        if entry.master_password_reprompt() {
            // the agent asks for the master password again for these
            suspended(terminal, || decrypt_cipher(entry))
        } else {
            decrypt_cipher(entry)
        }
    }

    fn open(&mut self, terminal: &mut DefaultTerminal) -> anyhow::Result<()> {
        let Some(id) = self.selected_item().map(|i| i.id.clone()) else {
            return Ok(());
        };
        let cipher = self.decrypt(terminal, &id)?;
        self.detail = Some(Detail {
            rows: rows(&cipher),
            cipher,
            state: ListState::default().with_selected(Some(0)),
            reveal: false,
        });
        Ok(())
    }

    fn sync(&mut self, terminal: &mut DefaultTerminal) -> anyhow::Result<()> {
        Self::ensure_unlocked(terminal)?;
        crate::actions::sync()?;
        self.after_change(terminal, None)?;
        self.set_status(format!("Synced, {} entries", self.items.len()));
        Ok(())
    }

    // reload after the vault changed, keeping the view on entry `id`
    fn after_change(
        &mut self,
        terminal: &mut DefaultTerminal,
        id: Option<&str>,
    ) -> anyhow::Result<()> {
        self.db_mtime = mtime(&self.db_path);
        self.db = load_db()?;
        let reopen = id
            .map(str::to_string)
            .or_else(|| self.detail.as_ref().map(|d| d.cipher.id.clone()));
        self.detail = None;
        self.reload()?;
        if let Some(id) = reopen {
            if self.db.entries.iter().any(|e| e.id == id) {
                if let Some(pos) =
                    self.filtered.iter().position(|&i| self.items[i].id == id)
                {
                    self.table.select(Some(pos));
                    self.open(terminal)?;
                }
            }
        }
        Ok(())
    }

    fn copy(&mut self, label: &str, value: &str) {
        match super::clipboard_store(value) {
            Ok(()) if self.clipboard_timeout > 0 => self.set_status(format!(
                "Copied {}, clears in {}s",
                label.to_lowercase(),
                self.clipboard_timeout
            )),
            Ok(()) => {
                self.set_status(format!("Copied {}", label.to_lowercase()));
            }
            Err(e) => self.set_error(format!("Copy failed: {e:#}")),
        }
    }

    // copy a field of the selected entry straight from the list
    fn quick_copy(
        &mut self,
        terminal: &mut DefaultTerminal,
        label: &str,
    ) -> anyhow::Result<()> {
        let Some(id) = self.selected_item().map(|i| i.id.clone()) else {
            return Ok(());
        };
        let rows = rows(&self.decrypt(terminal, &id)?);
        match rows.iter().find(|r| r.label == label) {
            Some(row) => self.copy(label, &row.current()),
            None => self.set_status(format!(
                "No {} in this entry",
                label.to_lowercase()
            )),
        }
        Ok(())
    }

    fn open_uri(&mut self, rows: &[Row], selected: Option<usize>) {
        let row = selected
            .and_then(|i| rows.get(i))
            .filter(|r| r.uri)
            .or_else(|| rows.iter().find(|r| r.uri));
        let Some(row) = row else {
            self.set_status("No URI in this entry");
            return;
        };
        let uri = if row.value.contains("://") {
            row.value.clone()
        } else {
            format!("https://{}", row.value)
        };
        let opener = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        match std::process::Command::new(opener)
            .arg(&uri)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                // reap it so it does not linger as a zombie
                std::thread::spawn(move || child.wait());
                self.set_status(format!("Opened {uri}"));
            }
            Err(e) => self.set_error(format!("Couldn't run {opener}: {e}")),
        }
    }

    fn start_edit(
        &mut self,
        terminal: &mut DefaultTerminal,
    ) -> anyhow::Result<()> {
        if self.detail.is_none() {
            self.open(terminal)?;
        }
        let Some(detail) = &self.detail else {
            return Ok(());
        };
        let entry = self.entry(&detail.cipher.id)?;
        self.form = Some(Form::edit(&detail.cipher, entry));
        Ok(())
    }

    fn ask_trash(&mut self) {
        let target = self.detail.as_ref().map_or_else(
            || self.selected_item().map(|i| (i.id.clone(), i.name.clone())),
            |d| Some((d.cipher.id.clone(), d.cipher.name.clone())),
        );
        if let Some((id, name)) = target {
            self.popup = Some(Popup::Confirm(
                format!("Move '{name}' to the trash?"),
                Confirm::Trash(id),
            ));
        }
    }

    fn trash(
        &mut self,
        terminal: &mut DefaultTerminal,
        id: &str,
    ) -> anyhow::Result<()> {
        Self::ensure_unlocked(terminal)?;
        // unwrap is safe here because the vault is unlocked, which is
        // guaranteed to populate these
        let access_token = self.db.access_token.clone().unwrap();
        let refresh_token = self.db.refresh_token.clone().unwrap();
        if let (Some(access_token), ()) =
            rbw::actions::remove(&access_token, &refresh_token, id, true)?
        {
            self.db.access_token = Some(access_token);
            super::save_db(&self.db)?;
        }
        crate::actions::sync()?;
        self.detail = None;
        self.after_change(terminal, None)?;
        self.set_status("Moved to the trash");
        Ok(())
    }

    fn save_form(
        &mut self,
        terminal: &mut DefaultTerminal,
    ) -> anyhow::Result<()> {
        let Some(form) = &self.form else {
            return Ok(());
        };
        Self::ensure_unlocked(terminal)?;
        form.save(&mut self.db)?;
        let (id, name) = (form.id.clone(), form.name().to_string());
        self.form = None;
        self.db = load_db()?;
        // a new entry has no id yet, find it by name
        let id = id.or_else(|| {
            self.db.entries.iter().find_map(|e| {
                (crate::actions::decrypt(
                    &e.name,
                    e.key.as_deref(),
                    e.org_id.as_deref(),
                )
                .ok()?
                    == name)
                    .then(|| e.id.clone())
            })
        });
        self.query.clear();
        self.folder_state.select(Some(0));
        self.after_change(terminal, id.as_deref())?;
        self.set_status(format!("Saved '{name}'"));
        Ok(())
    }

    fn edit_multiline(
        &mut self,
        terminal: &mut DefaultTerminal,
    ) -> anyhow::Result<()> {
        let Some(form) = &mut self.form else {
            return Ok(());
        };
        let value = form.row().value.clone();
        let help = format!(
            "\n# Edit {}. Lines starting with # are ignored.\n",
            form.row().label
        );
        let edited = suspended(terminal, || {
            rbw::edit::edit(&format!("{value}\n"), &help)
        })?;
        let value: Vec<&str> =
            edited.lines().filter(|l| !l.starts_with('#')).collect();
        form.set_value(value.join("\n").trim_end().to_string());
        Ok(())
    }

    fn event_loop(
        &mut self,
        terminal: &mut DefaultTerminal,
    ) -> anyhow::Result<()> {
        let mut last_check = Instant::now();
        while !self.quit {
            if self
                .status
                .as_ref()
                .is_some_and(|(_, at, _)| at.elapsed() > STATUS_TTL)
            {
                self.status = None;
            }
            terminal.draw(|f| self.draw(f))?;
            // wake up regularly to keep TOTP codes current and to notice
            // when the agent locks itself
            if event::poll(TICK)? {
                let ev = event::read()?;
                let res = match ev {
                    Event::Key(key) if key.kind == KeyEventKind::Press => {
                        self.on_key(terminal, key)
                    }
                    Event::Paste(text) => {
                        self.on_paste(&text);
                        Ok(())
                    }
                    _ => Ok(()),
                };
                if let Err(e) = res {
                    self.set_error(format!("Error: {e:#}"));
                }
            }
            if !self.locked && last_check.elapsed() >= TICK {
                last_check = Instant::now();
                if crate::actions::unlocked().is_err() {
                    self.lock_screen();
                } else if self.form.is_none()
                    && self.popup.is_none()
                    && mtime(&self.db_path) != self.db_mtime
                {
                    match self.after_change(terminal, None) {
                        Ok(()) => {
                            self.set_status("Vault updated");
                        }
                        Err(e) => self.set_error(format!("Error: {e:#}")),
                    }
                }
            }
        }
        Ok(())
    }

    fn on_paste(&mut self, text: &str) {
        match (&mut self.popup, &mut self.form) {
            (Some(Popup::Prompt(_, value, _)), _) => {
                value.push_str(text.lines().next().unwrap_or(""));
            }
            (None, Some(form)) => form.insert(text),
            (None, None) if self.detail.is_none() && !self.locked => {
                self.query.push_str(text.lines().next().unwrap_or(""));
                self.refilter();
            }
            _ => {}
        }
    }

    fn on_key(
        &mut self,
        terminal: &mut DefaultTerminal,
        key: KeyEvent,
    ) -> anyhow::Result<()> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if self.locked {
            match (ctrl, key.code) {
                (_, KeyCode::Enter) => self.unlock(terminal)?,
                (_, KeyCode::Esc) | (true, KeyCode::Char('c' | 'q')) => {
                    self.quit = true;
                }
                _ => {}
            }
            return Ok(());
        }
        if self.popup.is_some() {
            return self.popup_key(terminal, ctrl, key.code);
        }
        if self.form.is_some() {
            return self.form_key(terminal, ctrl, key.code);
        }
        match (ctrl, key.code) {
            (true, KeyCode::Char('c' | 'q')) => self.quit = true,
            (_, KeyCode::F(1)) => self.popup = Some(Popup::Help),
            (true, KeyCode::Char('g')) => self.open_generator(false),
            (true, KeyCode::Char('r')) => self.sync(terminal)?,
            (true, KeyCode::Char('l')) => {
                crate::actions::lock()?;
                self.lock_screen();
            }
            (true, KeyCode::Char('a')) => {
                self.popup = Some(Popup::NewEntry(
                    ListState::default().with_selected(Some(0)),
                ));
            }
            _ if self.detail.is_some() => {
                self.detail_key(terminal, ctrl, key.code)?;
            }
            _ => self.list_key(terminal, ctrl, key.code)?,
        }
        Ok(())
    }

    fn list_key(
        &mut self,
        terminal: &mut DefaultTerminal,
        ctrl: bool,
        code: KeyCode,
    ) -> anyhow::Result<()> {
        if self.folders_focused {
            let count = self.folders.len() + 2;
            let i = self.folder_state.selected().unwrap_or(0);
            match code {
                KeyCode::Up => {
                    self.folder_state.select(Some(i.saturating_sub(1)));
                }
                KeyCode::Down => {
                    self.folder_state.select(Some((i + 1).min(count - 1)));
                }
                KeyCode::Tab
                | KeyCode::Enter
                | KeyCode::Right
                | KeyCode::Esc => {
                    self.folders_focused = false;
                    return Ok(());
                }
                _ => {}
            }
            if self.folder_state.selected() != Some(i) {
                self.refilter();
            }
            if !matches!(code, KeyCode::Char(_) | KeyCode::Backspace) {
                return Ok(());
            }
        }
        match (ctrl, code) {
            (_, KeyCode::Esc) => {
                if self.query.is_empty() {
                    self.quit = true;
                } else {
                    self.query.clear();
                    self.refilter();
                }
            }
            (false, KeyCode::Char(c)) => {
                self.query.push(c);
                self.refilter();
            }
            (false, KeyCode::Backspace) => {
                self.query.pop();
                self.refilter();
            }
            (true, KeyCode::Char('u')) => {
                self.query.clear();
                self.refilter();
            }
            (_, KeyCode::Tab) => self.folders_focused = true,
            (_, KeyCode::Up) | (true, KeyCode::Char('p')) => {
                self.table.select_previous();
            }
            (_, KeyCode::Down) | (true, KeyCode::Char('n')) => {
                self.table.select_next();
            }
            (_, KeyCode::PageUp) => self.table.scroll_up_by(10),
            (_, KeyCode::PageDown) => self.table.scroll_down_by(10),
            (_, KeyCode::Home) => self.table.select_first(),
            (_, KeyCode::End) => {
                self.table.select(self.filtered.len().checked_sub(1));
            }
            (_, KeyCode::Enter | KeyCode::Right) => self.open(terminal)?,
            (true, KeyCode::Char('y')) => {
                self.quick_copy(terminal, "Password")?;
            }
            (true, KeyCode::Char('b')) => {
                self.quick_copy(terminal, "Username")?;
            }
            (true, KeyCode::Char('t')) => {
                self.quick_copy(terminal, "TOTP")?;
            }
            (true, KeyCode::Char('o')) => {
                if let Some(id) = self.selected_item().map(|i| i.id.clone()) {
                    let rows = rows(&self.decrypt(terminal, &id)?);
                    self.open_uri(&rows, None);
                }
            }
            (true, KeyCode::Char('e')) => self.start_edit(terminal)?,
            (true, KeyCode::Char('d')) => self.ask_trash(),
            _ => {}
        }
        Ok(())
    }

    fn detail_key(
        &mut self,
        terminal: &mut DefaultTerminal,
        ctrl: bool,
        code: KeyCode,
    ) -> anyhow::Result<()> {
        let Some(detail) = self.detail.as_mut() else {
            return Ok(());
        };
        let selected = detail.state.selected();
        let find = |label: &str| {
            detail
                .rows
                .iter()
                .find(|r| r.label == label)
                .map(|r| (r.label.clone(), r.current()))
        };
        let copy = match (ctrl, code) {
            (_, KeyCode::Esc | KeyCode::Left | KeyCode::Backspace)
            | (false, KeyCode::Char('q')) => {
                self.detail = None;
                None
            }
            (_, KeyCode::Up) | (false, KeyCode::Char('k')) => {
                detail.state.select_previous();
                None
            }
            (_, KeyCode::Down) | (false, KeyCode::Char('j')) => {
                detail.state.select_next();
                None
            }
            (false, KeyCode::Char('s')) => {
                detail.reveal = !detail.reveal;
                None
            }
            (_, KeyCode::Enter) | (false, KeyCode::Char('y' | 'c')) => {
                selected
                    .and_then(|i| detail.rows.get(i))
                    .map(|r| (r.label.clone(), r.current()))
            }
            (false, KeyCode::Char('p')) | (true, KeyCode::Char('y')) => {
                find("Password")
            }
            (false, KeyCode::Char('u')) | (true, KeyCode::Char('b')) => {
                find("Username")
            }
            (false | true, KeyCode::Char('t')) => find("TOTP"),
            (false, KeyCode::Char('h')) => {
                if detail.cipher.history.is_empty() {
                    self.set_status("No password history");
                } else {
                    self.popup = Some(Popup::History(
                        ListState::default().with_selected(Some(0)),
                        false,
                    ));
                }
                None
            }
            (false | true, KeyCode::Char('o')) => {
                let rows = std::mem::take(&mut detail.rows);
                self.open_uri(&rows, selected);
                if let Some(detail) = self.detail.as_mut() {
                    detail.rows = rows;
                }
                None
            }
            (false | true, KeyCode::Char('e')) => {
                self.start_edit(terminal)?;
                None
            }
            (false | true, KeyCode::Char('d')) => {
                self.ask_trash();
                None
            }
            _ => None,
        };
        if let Some((label, value)) = copy {
            self.copy(&label, &value);
        }
        Ok(())
    }

    fn form_key(
        &mut self,
        terminal: &mut DefaultTerminal,
        ctrl: bool,
        code: KeyCode,
    ) -> anyhow::Result<()> {
        let Some(form) = self.form.as_mut() else {
            return Ok(());
        };
        match (ctrl, code) {
            (_, KeyCode::Esc) | (true, KeyCode::Char('c' | 'q')) => {
                if form.dirty {
                    self.popup = Some(Popup::Confirm(
                        "Discard unsaved changes?".to_string(),
                        Confirm::DiscardForm,
                    ));
                } else {
                    self.form = None;
                }
            }
            (true, KeyCode::Char('s')) => self.save_form(terminal)?,
            (true, KeyCode::Char('g')) => self.open_generator(true),
            (true, KeyCode::Char('r')) => form.reveal = !form.reveal,
            (true, KeyCode::Char('f')) => {
                self.popup = Some(Popup::Prompt(
                    "New field name".to_string(),
                    String::new(),
                    PromptFor::TextField,
                ));
            }
            (true, KeyCode::Char('h')) => {
                self.popup = Some(Popup::Prompt(
                    "New hidden field name".to_string(),
                    String::new(),
                    PromptFor::HiddenField,
                ));
            }
            (true, KeyCode::Char('x')) => {
                if !form.remove_selected_field() {
                    self.set_status("Only custom fields can be removed");
                }
            }
            (true, KeyCode::Char('u')) => form.set_value(String::new()),
            (_, KeyCode::Up | KeyCode::BackTab) => {
                form.select(form.selected.saturating_sub(1));
            }
            (_, KeyCode::Down | KeyCode::Tab) => {
                form.select(form.selected + 1);
            }
            (_, KeyCode::Enter) => {
                if form.row().multiline {
                    self.edit_multiline(terminal)?;
                } else {
                    form.select(form.selected + 1);
                }
            }
            (_, KeyCode::Left) => form.move_cursor(-1),
            (_, KeyCode::Right) => form.move_cursor(1),
            (_, KeyCode::Home) | (true, KeyCode::Char('a')) => {
                form.cursor = 0;
            }
            (_, KeyCode::End) | (true, KeyCode::Char('e')) => {
                form.cursor_end();
            }
            (_, KeyCode::Backspace) => form.backspace(),
            (_, KeyCode::Delete) => form.delete(),
            (false, KeyCode::Char(c)) => {
                form.insert(c.encode_utf8(&mut [0; 4]));
            }
            _ => {}
        }
        Ok(())
    }

    fn open_generator(&mut self, for_form: bool) {
        let mut generator = Generator {
            len: self.gen_len,
            ty: self.gen_ty,
            value: String::new(),
            for_form,
        };
        generator.regenerate();
        self.popup = Some(Popup::Generator(generator));
    }

    fn popup_key(
        &mut self,
        terminal: &mut DefaultTerminal,
        ctrl: bool,
        code: KeyCode,
    ) -> anyhow::Result<()> {
        let Some(popup) = self.popup.as_mut() else {
            return Ok(());
        };
        let close = matches!(code, KeyCode::Esc)
            || (ctrl && matches!(code, KeyCode::Char('c' | 'q')));
        match popup {
            Popup::Help => self.popup = None,
            Popup::Confirm(_, action) => match code {
                KeyCode::Char('y' | 'Y') => {
                    let action =
                        std::mem::replace(action, Confirm::DiscardForm);
                    self.popup = None;
                    match action {
                        Confirm::Trash(id) => self.trash(terminal, &id)?,
                        Confirm::DiscardForm => self.form = None,
                    }
                }
                KeyCode::Char('n' | 'N') => self.popup = None,
                _ if close => self.popup = None,
                _ => {}
            },
            Popup::Generator(generator) => {
                let words =
                    GEN_TYPES[generator.ty].1 == rbw::pwgen::Type::Diceware;
                let (min, max) = if words { (3, 20) } else { (4, 128) };
                match code {
                    _ if close => self.popup = None,
                    KeyCode::Left | KeyCode::Char('-') => {
                        generator.len =
                            generator.len.saturating_sub(1).max(min);
                        generator.regenerate();
                    }
                    KeyCode::Right | KeyCode::Char('+' | '=') => {
                        generator.len = (generator.len + 1).min(max);
                        generator.regenerate();
                    }
                    KeyCode::Tab => {
                        generator.ty = (generator.ty + 1) % GEN_TYPES.len();
                        let words = GEN_TYPES[generator.ty].1
                            == rbw::pwgen::Type::Diceware;
                        generator.len = if words { 6 } else { 24 };
                        generator.regenerate();
                    }
                    KeyCode::Char(' ' | 'r') => generator.regenerate(),
                    KeyCode::Enter => {
                        self.gen_len = generator.len;
                        self.gen_ty = generator.ty;
                        let value = generator.value.clone();
                        let for_form = generator.for_form;
                        self.popup = None;
                        if for_form {
                            if let Some(form) = self.form.as_mut() {
                                match form.password_row() {
                                    Some(row) => {
                                        form.select(row);
                                        form.set_value(value);
                                    }
                                    None => self.set_status(
                                        "No password field in this entry",
                                    ),
                                }
                            }
                        } else {
                            self.copy("Generated password", &value);
                        }
                    }
                    _ => {}
                }
            }
            Popup::History(state, reveal) => match code {
                _ if close => self.popup = None,
                KeyCode::Up | KeyCode::Char('k') => state.select_previous(),
                KeyCode::Down | KeyCode::Char('j') => state.select_next(),
                KeyCode::Char('s') => *reveal = !*reveal,
                KeyCode::Enter | KeyCode::Char('y' | 'c') => {
                    let value = self.detail.as_ref().and_then(|d| {
                        state.selected().and_then(|i| d.cipher.history.get(i))
                    });
                    if let Some(value) = value.map(|h| h.password.clone()) {
                        self.copy("Old password", &value);
                    }
                }
                _ => {}
            },
            Popup::NewEntry(state) => match code {
                _ if close => self.popup = None,
                KeyCode::Up | KeyCode::Char('k') => state.select_previous(),
                KeyCode::Down | KeyCode::Char('j') => state.select_next(),
                KeyCode::Enter => {
                    let kind = Kind::ALL[state
                        .selected()
                        .unwrap_or(0)
                        .min(Kind::ALL.len() - 1)];
                    let folder = self
                        .folder_filter()
                        .filter(|f| !f.is_empty())
                        .map(str::to_string);
                    self.popup = None;
                    self.form = Some(Form::new(kind, folder.as_deref()));
                }
                _ => {}
            },
            Popup::Prompt(_, value, target) => match (ctrl, code) {
                _ if close => self.popup = None,
                (_, KeyCode::Enter) => {
                    let name = value.trim().to_string();
                    let hidden = matches!(target, PromptFor::HiddenField);
                    self.popup = None;
                    if !name.is_empty() {
                        if let Some(form) = self.form.as_mut() {
                            form.add_field(&name, hidden);
                        }
                    }
                }
                (_, KeyCode::Backspace) => {
                    value.pop();
                }
                (false, KeyCode::Char(c)) => value.push(c),
                _ => {}
            },
        }
        Ok(())
    }

    fn draw(&mut self, f: &mut Frame) {
        let [header, main, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .areas(f.area());
        self.draw_header(f, header);

        let hints: &[(&str, &str)] = if self.locked {
            draw_locked(f, main, &self.email);
            &[("Enter", "unlock"), ("Esc", "quit")]
        } else if let Some(form) = &self.form {
            draw_form(f, main, form);
            &[
                ("^s", "save"),
                ("Esc", "cancel"),
                ("Enter", "next / edit"),
                ("^g", "generate"),
                ("^r", "show secrets"),
                ("^f ^h", "add field"),
                ("^x", "remove field"),
            ]
        } else {
            let [side, body] = Layout::horizontal([
                Constraint::Length(24),
                Constraint::Min(0),
            ])
            .areas(main);
            self.draw_folders(f, side);
            if let Some(detail) = &mut self.detail {
                draw_detail(f, body, detail);
                &[
                    ("F1", "help"),
                    ("Enter", "copy"),
                    ("p u t", "password / user / code"),
                    ("s", "show"),
                    ("e", "edit"),
                    ("h", "history"),
                    ("o", "open"),
                    ("d", "trash"),
                    ("Esc", "back"),
                ]
            } else {
                self.draw_list(f, body);
                &[
                    ("F1", "help"),
                    ("Enter", "open"),
                    ("^y ^b ^t", "password / user / code"),
                    ("^a", "new"),
                    ("^e", "edit"),
                    ("^g", "generate"),
                    ("^r", "sync"),
                    ("^l", "lock"),
                ]
            }
        };
        let footer_line = match &self.status {
            Some((msg, _, true)) => {
                Line::from(Span::styled(format!(" {msg}"), theme::error()))
            }
            Some((msg, _, false)) => {
                Line::from(Span::styled(format!(" {msg}"), theme::success()))
            }
            None => hint_line(hints, footer.width),
        };
        f.render_widget(Paragraph::new(footer_line), footer);

        if let Some(popup) = &mut self.popup {
            draw_popup(f, popup, self.detail.as_ref());
        }
    }

    fn draw_header(&self, f: &mut Frame, area: Rect) {
        let left = Line::from(vec![
            Span::styled(" rbw ", theme::badge()),
            Span::raw("  "),
            Span::styled(self.email.as_str(), theme::dim()),
        ]);
        let right = if self.locked {
            Line::from(Span::styled("locked ", theme::warning()))
        } else {
            let count = self.items.len();
            let noun = if count == 1 { "entry" } else { "entries" };
            Line::from(Span::styled(format!("{count} {noun} "), theme::dim()))
        };
        f.render_widget(Paragraph::new(left), area);
        f.render_widget(Paragraph::new(right.right_aligned()), area);
    }

    fn draw_folders(&mut self, f: &mut Frame, area: Rect) {
        let mut counts = std::collections::HashMap::new();
        let mut no_folder = 0;
        for item in &self.items {
            match &item.folder {
                Some(folder) => {
                    *counts.entry(folder.as_str()).or_insert(0) += 1;
                }
                None => no_folder += 1,
            }
        }
        let mut entries =
            vec![("All", self.items.len()), ("No folder", no_folder)];
        entries.extend(self.folders.iter().map(|f| {
            (f.as_str(), counts.get(f.as_str()).copied().unwrap_or(0))
        }));
        // borders, padding and the highlight symbol
        let inner = usize::from(area.width.saturating_sub(6));
        let items: Vec<ListItem> = entries
            .into_iter()
            .map(|(name, count)| {
                let count = count.to_string();
                let room = inner.saturating_sub(count.len() + 1);
                let name: String = if name.chars().count() > room {
                    let mut short: String =
                        name.chars().take(room.saturating_sub(1)).collect();
                    short.push('…');
                    short
                } else {
                    name.to_string()
                };
                let pad =
                    inner.saturating_sub(name.chars().count() + count.len());
                ListItem::new(Line::from(vec![
                    Span::raw(name),
                    Span::raw(" ".repeat(pad)),
                    Span::styled(count, theme::dim()),
                ]))
            })
            .collect();
        let focused = self.folders_focused;
        f.render_stateful_widget(
            List::new(items)
                .block(panel("Folders", focused))
                .highlight_style(theme::selection(focused))
                .highlight_symbol("▌")
                .highlight_spacing(HighlightSpacing::Always),
            area,
            &mut self.folder_state,
        );
    }

    fn draw_list(&mut self, f: &mut Frame, area: Rect) {
        let [search, list] =
            Layout::vertical([Constraint::Length(3), Constraint::Min(0)])
                .areas(area);
        let focused = !self.folders_focused;
        let input = if self.query.is_empty() {
            Line::from(vec![
                Span::styled("› ", theme::accent()),
                Span::styled("name, user, folder or URI", theme::dim()),
            ])
        } else {
            Line::from(vec![
                Span::styled("› ", theme::accent()),
                Span::raw(self.query.as_str()),
            ])
        };
        f.render_widget(
            Paragraph::new(input).block(
                panel("Search", focused).title(
                    Line::from(Span::styled(
                        format!(
                            " {}/{} ",
                            self.filtered.len(),
                            self.items.len()
                        ),
                        theme::dim(),
                    ))
                    .right_aligned(),
                ),
            ),
            search,
        );
        if focused {
            let x =
                u16::try_from(self.query.chars().count()).unwrap_or(u16::MAX);
            f.set_cursor_position((
                (search.x + 4)
                    .saturating_add(x)
                    .min(search.right().saturating_sub(2)),
                search.y + 1,
            ));
        }

        let block = panel("Entries", focused);
        if self.filtered.is_empty() {
            let empty = if self.items.is_empty() {
                "The vault is empty. Press ^a to add an entry."
            } else {
                "Nothing matches the search."
            };
            f.render_widget(
                Paragraph::new(Span::styled(empty, theme::dim()))
                    .block(block),
                list,
            );
            return;
        }
        let rows = self.filtered.iter().map(|&i| {
            let item = &self.items[i];
            TRow::new([
                Cell::from(item.name.as_str()),
                Cell::from(item.user.as_str()),
                Cell::from(Span::styled(
                    item.folder.as_deref().unwrap_or(""),
                    theme::dim(),
                )),
                Cell::from(Span::styled(
                    item.kind.as_str(),
                    theme::kind(&item.kind),
                )),
            ])
        });
        f.render_stateful_widget(
            Table::new(
                rows,
                [
                    Constraint::Fill(3),
                    Constraint::Fill(2),
                    Constraint::Fill(1),
                    Constraint::Length(9),
                ],
            )
            .column_spacing(2)
            .header(
                TRow::new(["Name", "Username", "Folder", "Type"])
                    .style(theme::heading()),
            )
            .block(block)
            .row_highlight_style(theme::selection(focused))
            .highlight_symbol(Line::from("▌").style(theme::accent()))
            .highlight_spacing(HighlightSpacing::Always),
            list,
            &mut self.table,
        );
    }
}

// colors come from the terminal palette, so they follow its theme;
// NO_COLOR (https://no-color.org) turns them off
mod theme {
    use ratatui::style::{Color, Modifier, Style};

    static NO_COLOR: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| {
            std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
        });

    fn fg(color: Color) -> Style {
        if *NO_COLOR {
            Style::new()
        } else {
            Style::new().fg(color)
        }
    }

    pub fn accent() -> Style {
        fg(Color::Cyan)
    }

    pub fn dim() -> Style {
        if *NO_COLOR {
            Style::new().add_modifier(Modifier::DIM)
        } else {
            Style::new().fg(Color::DarkGray)
        }
    }

    pub fn heading() -> Style {
        dim().add_modifier(Modifier::BOLD)
    }

    pub fn title() -> Style {
        Style::new().add_modifier(Modifier::BOLD)
    }

    pub fn success() -> Style {
        fg(Color::Green).add_modifier(Modifier::BOLD)
    }

    pub fn warning() -> Style {
        fg(Color::Yellow).add_modifier(Modifier::BOLD)
    }

    pub fn error() -> Style {
        fg(Color::Red).add_modifier(Modifier::BOLD)
    }

    pub fn link() -> Style {
        accent().add_modifier(Modifier::UNDERLINED)
    }

    pub fn badge() -> Style {
        if *NO_COLOR {
            Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::new()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        }
    }

    pub fn border(focused: bool) -> Style {
        if focused {
            accent()
        } else {
            dim()
        }
    }

    // a focused list gets a filled row, an unfocused one only keeps its mark
    pub fn selection(focused: bool) -> Style {
        if !focused {
            Style::new().add_modifier(Modifier::BOLD)
        } else if *NO_COLOR {
            Style::new().add_modifier(Modifier::REVERSED)
        } else {
            Style::new()
                .bg(Color::DarkGray)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD)
        }
    }

    pub fn kind(kind: &str) -> Style {
        match kind {
            "Login" => fg(Color::Blue),
            "Note" => fg(Color::Yellow),
            "Card" => fg(Color::Magenta),
            "Identity" => fg(Color::Green),
            _ => fg(Color::Red),
        }
    }

    // green while there is time left to type the code, red at the end
    pub fn countdown(left: u64) -> Style {
        match left {
            0..=5 => fg(Color::Red),
            6..=10 => fg(Color::Yellow),
            _ => fg(Color::Green),
        }
    }
}

fn panel(title: &str, focused: bool) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(theme::border(focused))
        .title(Line::from(Span::styled(
            format!(" {title} "),
            theme::title(),
        )))
        .padding(Padding::horizontal(1))
}

fn popup_block(title: &str, border: Style) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(border)
        .title(Line::from(Span::styled(
            format!(" {title} "),
            theme::title(),
        )))
        .padding(Padding::new(2, 2, 1, 1))
}

// drops the hints that do not fit, so order them by importance
fn hint_line(hints: &[(&str, &str)], width: u16) -> Line<'static> {
    let mut spans = vec![Span::raw(" ")];
    let mut used = 1;
    for (i, (key, desc)) in hints.iter().enumerate() {
        let sep = if i > 0 { 5 } else { 0 };
        used += sep + key.chars().count() + 1 + desc.chars().count();
        if used > usize::from(width) {
            break;
        }
        if i > 0 {
            spans.push(Span::styled("  ·  ", theme::dim()));
        }
        spans.push(Span::styled((*key).to_string(), theme::accent()));
        spans.push(Span::raw(" "));
        spans.push(Span::styled((*desc).to_string(), theme::dim()));
    }
    Line::from(spans)
}

fn label_width<'a>(labels: impl Iterator<Item = &'a str>) -> usize {
    labels
        .map(|l| l.chars().count())
        .max()
        .unwrap_or(0)
        .clamp(8, 20)
}

// a label column and a value that may span several lines
fn field_text(
    label: Span<'static>,
    width: usize,
    value: Vec<Span<'static>>,
    rest: &[&str],
    rest_style: Style,
) -> Text<'static> {
    let pad = width.saturating_sub(label.width()) + 2;
    let mut first = vec![label, Span::raw(" ".repeat(pad))];
    first.extend(value);
    let mut text = Text::from(Line::from(first));
    for line in rest {
        text.push_line(Line::from(vec![
            Span::raw(" ".repeat(width + 2)),
            Span::styled((*line).to_string(), rest_style),
        ]));
    }
    text
}

fn masked() -> Span<'static> {
    Span::styled("••••••••", theme::dim())
}

fn totp_spans(row: &Row) -> Vec<Span<'static>> {
    let code = row.current();
    let Ok(params) = parse_totp_secret(&row.value) else {
        return vec![Span::styled(code, theme::error())];
    };
    let period = params.period.max(1);
    let left = period - now_secs() % period;
    // group the digits like authenticator apps do
    let mid = code.len() / 2;
    let grouped =
        if code.chars().all(|c| c.is_ascii_digit()) && code.len() >= 6 {
            format!("{} {}", &code[..mid], &code[mid..])
        } else {
            code
        };
    let total: usize = 10;
    let filled = usize::try_from(left * 10 / period)
        .unwrap_or(total)
        .min(total);
    vec![
        Span::styled(grouped, theme::accent().add_modifier(Modifier::BOLD)),
        Span::raw("   "),
        Span::styled("━".repeat(filled), theme::countdown(left)),
        Span::styled("━".repeat(total - filled), theme::dim()),
        Span::styled(format!(" {left:>2}s"), theme::dim()),
    ]
}

fn draw_detail(f: &mut Frame, area: Rect, detail: &mut Detail) {
    let c = &detail.cipher;
    let width = label_width(detail.rows.iter().map(|r| r.label.as_str()));
    let items: Vec<ListItem> = detail
        .rows
        .iter()
        .map(|r| {
            let label = Span::styled(r.label.clone(), theme::dim());
            if r.totp {
                return ListItem::new(field_text(
                    label,
                    width,
                    totp_spans(r),
                    &[],
                    Style::new(),
                ));
            }
            if r.secret && !detail.reveal {
                return ListItem::new(field_text(
                    label,
                    width,
                    vec![masked()],
                    &[],
                    Style::new(),
                ));
            }
            let mut lines = r.value.split('\n');
            let first = lines.next().unwrap_or("").to_string();
            let rest: Vec<&str> = lines.collect();
            let style = if r.uri { theme::link() } else { Style::new() };
            ListItem::new(field_text(
                label,
                width,
                vec![Span::styled(first, style)],
                &rest,
                style,
            ))
        })
        .collect();
    let kind = Kind::of(&c.data).label();
    let meta = c.folder.as_ref().map_or_else(
        || kind.to_string(),
        |folder| format!("{kind} · {folder}"),
    );
    let block = panel(&c.name, true).title(
        Line::from(Span::styled(format!(" {meta} "), theme::dim()))
            .right_aligned(),
    );
    if items.is_empty() {
        f.render_widget(
            Paragraph::new(Span::styled(
                "This entry has no fields.",
                theme::dim(),
            ))
            .block(block),
            area,
        );
        return;
    }
    f.render_stateful_widget(
        List::new(items)
            .block(block)
            .highlight_style(theme::selection(true))
            .highlight_symbol("▌")
            .highlight_spacing(HighlightSpacing::Always),
        area,
        &mut detail.state,
    );
}

fn draw_form(f: &mut Frame, area: Rect, form: &Form) {
    let width = label_width(form.rows.iter().map(|r| r.label.as_str()));
    let mut cursor = None;
    // top border, then one line per row line
    let mut y = area.y + 1;
    let items: Vec<ListItem> = form
        .rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let selected = i == form.selected;
            let label = if selected {
                Span::styled(
                    r.label.clone(),
                    theme::accent().add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(r.label.clone(), theme::dim())
            };
            let (value, rest, shown_len): (
                Vec<Span<'static>>,
                Vec<String>,
                usize,
            ) = if r.secret && !form.reveal && !r.value.is_empty() {
                let dots = r.value.chars().count().min(32);
                (
                    vec![Span::styled("•".repeat(dots), theme::dim())],
                    vec![],
                    dots,
                )
            } else if r.value.is_empty() {
                let hint = if r.multiline {
                    "Enter opens $EDITOR"
                } else if i == 0 {
                    "required"
                } else {
                    ""
                };
                let hint = if selected && !r.multiline { "" } else { hint };
                (vec![Span::styled(hint, theme::dim())], vec![], 0)
            } else {
                let mut lines = r.value.split('\n');
                let first = lines.next().unwrap_or("").to_string();
                let len = first.chars().count();
                (
                    vec![Span::raw(first)],
                    lines.map(str::to_string).collect(),
                    len,
                )
            };
            let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
            let text = field_text(label, width, value, &rest, Style::new());
            if selected && !r.multiline {
                // highlight symbol, label column, gap
                let x = 1 + width + 2 + form.cursor.min(shown_len);
                cursor = Some((
                    (area.x + 2)
                        .saturating_add(u16::try_from(x).unwrap_or(u16::MAX)),
                    y,
                ));
            }
            y = y.saturating_add(u16::try_from(text.height()).unwrap_or(1));
            ListItem::new(text)
        })
        .collect();
    let verb = if form.id.is_some() { "Edit" } else { "New" };
    let mut block = panel(&format!("{verb} {}", form.kind.label()), true);
    if form.dirty {
        block = block.title(
            Line::from(Span::styled(" unsaved ", theme::warning()))
                .right_aligned(),
        );
    }
    let mut state = ListState::default().with_selected(Some(form.selected));
    f.render_stateful_widget(
        List::new(items)
            .block(block)
            .highlight_symbol("▌")
            .highlight_spacing(HighlightSpacing::Always),
        area,
        &mut state,
    );
    // the list scrolls on long forms, so only place the cursor when nothing
    // was scrolled out of view
    if let Some((x, y)) = cursor {
        if state.offset() == 0
            && y < area.bottom().saturating_sub(1)
            && x < area.right()
        {
            f.set_cursor_position((x, y));
        }
    }
}

fn draw_locked(f: &mut Frame, area: Rect, email: &str) {
    let area = popup_area(area, 46, 8);
    f.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled("The vault is locked", theme::title())),
            Line::from(Span::styled(email.to_string(), theme::dim())),
            Line::default(),
            Line::from(vec![
                Span::styled("Enter", theme::accent()),
                Span::styled(" unlock  ·  ", theme::dim()),
                Span::styled("Esc", theme::accent()),
                Span::styled(" quit", theme::dim()),
            ]),
        ])
        .centered()
        .block(popup_block("rbw", theme::accent())),
        area,
    );
}

fn popup_area(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

const HELP: &[(&str, &[(&str, &str)])] = &[
    (
        "List",
        &[
            ("type", "filter, every word has to match"),
            ("Tab", "move between folders and entries"),
            ("Enter", "open the entry"),
            ("^y ^b ^t", "copy password, username, TOTP code"),
            ("^o", "open the first URI"),
            ("^a ^e ^d", "new entry, edit, move to trash"),
            ("^g", "password generator"),
            ("^r ^l", "sync, lock"),
            ("Esc ^q", "clear the search, quit"),
        ],
    ),
    (
        "Entry",
        &[
            ("j k Enter", "select, copy the selected field"),
            ("p u t", "copy password, username, TOTP code"),
            ("s", "show or hide secrets"),
            ("e d h o", "edit, trash, history, open URI"),
        ],
    ),
    (
        "Form",
        &[
            ("^s Esc", "save, cancel"),
            ("^g ^r", "generate password, show secrets"),
            ("Enter", "next field, or $EDITOR for notes"),
        ],
    ),
];

fn help_text() -> Text<'static> {
    let mut text = Text::default();
    for (i, (section, keys)) in HELP.iter().enumerate() {
        if i > 0 {
            text.push_line(Line::default());
        }
        text.push_line(Line::from(Span::styled(*section, theme::heading())));
        for (key, desc) in *keys {
            text.push_line(Line::from(vec![
                Span::styled(format!("{key:<12}"), theme::accent()),
                Span::raw(*desc),
            ]));
        }
    }
    text
}

fn draw_popup(f: &mut Frame, popup: &mut Popup, detail: Option<&Detail>) {
    let area = f.area();
    match popup {
        Popup::Help => {
            let text = help_text();
            let height = u16::try_from(text.height()).unwrap_or(u16::MAX) + 4;
            let area = popup_area(area, 60, height);
            f.render_widget(Clear, area);
            f.render_widget(
                Paragraph::new(text).block(
                    popup_block("Keys", theme::accent()).title_bottom(
                        Line::from(Span::styled(
                            " any key closes ",
                            theme::dim(),
                        ))
                        .right_aligned(),
                    ),
                ),
                area,
            );
        }
        Popup::Confirm(msg, action) => {
            let border = match action {
                Confirm::Trash(_) => theme::error(),
                Confirm::DiscardForm => theme::warning(),
            };
            let area = popup_area(area, 56, 7);
            f.render_widget(Clear, area);
            f.render_widget(
                Paragraph::new(vec![
                    Line::from(msg.as_str()),
                    Line::default(),
                    Line::from(vec![
                        Span::styled("y", theme::accent()),
                        Span::styled(" yes  ·  ", theme::dim()),
                        Span::styled("n", theme::accent()),
                        Span::styled(" no", theme::dim()),
                    ]),
                ])
                .wrap(Wrap { trim: false })
                .block(popup_block("Confirm", border)),
                area,
            );
        }
        Popup::Generator(generator) => {
            let area = popup_area(area, 72, 8);
            f.render_widget(Clear, area);
            let words =
                GEN_TYPES[generator.ty].1 == rbw::pwgen::Type::Diceware;
            let unit = if words { "words" } else { "characters" };
            let action = if generator.for_form { "use" } else { "copy" };
            f.render_widget(
                Paragraph::new(vec![
                    Line::from(Span::styled(
                        generator.value.as_str(),
                        theme::accent().add_modifier(Modifier::BOLD),
                    )),
                    Line::default(),
                    Line::from(Span::styled(
                        format!(
                            "{} {unit} · {}",
                            generator.len, GEN_TYPES[generator.ty].0
                        ),
                        theme::dim(),
                    )),
                    hint_line(
                        &[
                            ("← →", "length"),
                            ("Tab", "type"),
                            ("Space", "new"),
                            ("Enter", action),
                        ],
                        u16::MAX,
                    ),
                ])
                .centered()
                .wrap(Wrap { trim: false })
                .block(popup_block("Password generator", theme::accent())),
                area,
            );
        }
        Popup::History(state, reveal) => {
            let Some(detail) = detail else { return };
            let height = u16::try_from(detail.cipher.history.len())
                .unwrap_or(10)
                .min(10)
                + 4;
            let area = popup_area(area, 72, height);
            f.render_widget(Clear, area);
            let items: Vec<ListItem> = detail
                .cipher
                .history
                .iter()
                .map(|h| {
                    // show the date and minutes, not the full timestamp
                    let date: String =
                        h.last_used_date.chars().take(16).collect();
                    let date = date.replace('T', " ");
                    let pw = if *reveal {
                        Span::raw(h.password.clone())
                    } else {
                        masked()
                    };
                    ListItem::new(Line::from(vec![
                        Span::styled(format!("{date:<18}"), theme::dim()),
                        pw,
                    ]))
                })
                .collect();
            f.render_stateful_widget(
                List::new(items)
                    .block(
                        Block::bordered()
                            .border_type(BorderType::Rounded)
                            .border_style(theme::accent())
                            .title(Line::from(Span::styled(
                                " Password history ",
                                theme::title(),
                            )))
                            .title_bottom(
                                hint_line(
                                    &[
                                        ("Enter", "copy"),
                                        ("s", "show"),
                                        ("Esc", "close"),
                                    ],
                                    u16::MAX,
                                )
                                .right_aligned(),
                            )
                            .padding(Padding::new(1, 1, 1, 0)),
                    )
                    .highlight_style(theme::selection(true))
                    .highlight_symbol("▌")
                    .highlight_spacing(HighlightSpacing::Always),
                area,
                state,
            );
        }
        Popup::NewEntry(state) => {
            let area = popup_area(area, 32, 9);
            f.render_widget(Clear, area);
            f.render_stateful_widget(
                List::new(Kind::ALL.iter().map(|k| k.label()))
                    .block(
                        Block::bordered()
                            .border_type(BorderType::Rounded)
                            .border_style(theme::accent())
                            .title(Line::from(Span::styled(
                                " New entry ",
                                theme::title(),
                            )))
                            .padding(Padding::new(1, 1, 1, 0)),
                    )
                    .highlight_style(theme::selection(true))
                    .highlight_symbol("▌")
                    .highlight_spacing(HighlightSpacing::Always),
                area,
                state,
            );
        }
        Popup::Prompt(title, value, _) => {
            let area = popup_area(area, 52, 5);
            f.render_widget(Clear, area);
            f.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled("› ", theme::accent()),
                    Span::raw(value.as_str()),
                ]))
                .block(
                    popup_block(title, theme::accent())
                        .padding(Padding::new(1, 1, 1, 0)),
                ),
                area,
            );
            let x = u16::try_from(value.chars().count()).unwrap_or(u16::MAX);
            f.set_cursor_position((
                (area.x + 4)
                    .saturating_add(x)
                    .min(area.right().saturating_sub(2)),
                area.y + 2,
            ));
        }
    }
}

fn rows(c: &DecryptedCipher) -> Vec<Row> {
    let mut rows = vec![];
    let kind = Kind::of(&c.data);
    for spec in kind.specs() {
        match (spec.key, &c.data) {
            (
                "totp",
                DecryptedData::Login {
                    totp: Some(totp), ..
                },
            ) => {
                rows.push(Row {
                    totp: true,
                    ..Row::new("TOTP", totp, false)
                });
            }
            ("uris", DecryptedData::Login { uris, .. }) => {
                for uri in uris.iter().flatten() {
                    rows.push(Row {
                        uri: true,
                        ..Row::new("URI", &uri.uri, false)
                    });
                }
            }
            (key, data) => {
                if let Some(v) = form::data_value(data, key) {
                    rows.push(Row::new(spec.label, &v, spec.secret));
                }
            }
        }
    }
    for field in &c.fields {
        rows.push(Row::new(
            field.name.as_deref().unwrap_or("(field)"),
            field.value.as_deref().unwrap_or(""),
            field.ty == Some(rbw::api::FieldType::Hidden),
        ));
    }
    if let Some(notes) = &c.notes {
        rows.push(Row::new("Notes", notes, false));
    }
    rows
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_popup_area_fits() {
        let outer = Rect::new(0, 0, 20, 4);
        let area = popup_area(outer, 44, 5);
        assert_eq!(area, outer);
        let area = popup_area(Rect::new(0, 0, 100, 40), 44, 5);
        assert_eq!(
            (area.x, area.y, area.width, area.height),
            (28, 17, 44, 5)
        );
    }
}
