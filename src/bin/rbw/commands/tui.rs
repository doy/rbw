use ratatui::{
    crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    layout::{Constraint, Layout},
    style::{Modifier, Style},
    text::Line,
    widgets::{Block, List, ListState, Paragraph},
    DefaultTerminal, Frame,
};

use super::{
    decrypt_cipher, decrypt_list_cipher, generate_totp, load_db,
    DecryptedCipher, DecryptedData, ListField,
};

struct Item {
    id: String,
    label: String,
    haystack: String,
}

struct Row {
    label: String,
    value: String,
    secret: bool,
    totp: bool,
}

impl Row {
    fn new(label: &str, value: &str, secret: bool) -> Self {
        Self {
            label: label.to_string(),
            value: value.to_string(),
            secret,
            totp: false,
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
    title: String,
    rows: Vec<Row>,
    state: ListState,
    reveal: bool,
}

struct App {
    db: rbw::db::Db,
    items: Vec<Item>,
    filtered: Vec<usize>,
    query: String,
    list: ListState,
    detail: Option<Detail>,
    status: String,
}

pub fn run() -> anyhow::Result<()> {
    super::unlock()?;
    let mut app = App {
        db: load_db()?,
        items: vec![],
        filtered: vec![],
        query: String::new(),
        list: ListState::default(),
        detail: None,
        status: String::new(),
    };
    app.reload()?;

    let mut terminal = ratatui::init();
    let res = app.event_loop(&mut terminal);
    ratatui::restore();
    res
}

impl App {
    fn reload(&mut self) -> anyhow::Result<()> {
        let fields = [ListField::Name, ListField::User, ListField::Folder];
        let mut items = self
            .db
            .entries
            .iter()
            .map(|entry| {
                let c = decrypt_list_cipher(entry, &fields)?;
                let mut label = c.name.unwrap_or_default();
                if let Some(user) = &c.user {
                    label = format!("{label}  ({user})");
                }
                if let Some(folder) = &c.folder {
                    label = format!("{folder}/{label}");
                }
                Ok(Item {
                    id: c.id,
                    haystack: label.to_lowercase(),
                    label,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        items.sort_unstable_by(|a, b| a.haystack.cmp(&b.haystack));
        self.items = items;
        self.refilter();
        Ok(())
    }

    fn refilter(&mut self) {
        let query = self.query.to_lowercase();
        let terms: Vec<&str> = query.split_whitespace().collect();
        self.filtered = self
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                terms.iter().all(|t| item.haystack.contains(t))
            })
            .map(|(i, _)| i)
            .collect();
        self.list.select((!self.filtered.is_empty()).then_some(0));
    }

    fn selected_item(&self) -> Option<&Item> {
        self.list
            .selected()
            .and_then(|i| self.filtered.get(i))
            .map(|&i| &self.items[i])
    }

    // the agent may have locked itself; pinentry needs the normal terminal
    fn ensure_unlocked(terminal: &mut DefaultTerminal) -> anyhow::Result<()> {
        if crate::actions::unlocked().is_ok() {
            return Ok(());
        }
        ratatui::restore();
        let res = super::unlock();
        *terminal = ratatui::init();
        res
    }

    fn open(&mut self, terminal: &mut DefaultTerminal) -> anyhow::Result<()> {
        let Some(id) = self.selected_item().map(|i| i.id.clone()) else {
            return Ok(());
        };
        Self::ensure_unlocked(terminal)?;
        let entry = self
            .db
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| anyhow::anyhow!("entry {id} disappeared"))?;
        let cipher = decrypt_cipher(entry)?;
        let mut state = ListState::default();
        state.select(Some(0));
        self.detail = Some(Detail {
            title: cipher.name.clone(),
            rows: rows(&cipher),
            state,
            reveal: false,
        });
        Ok(())
    }

    fn sync(&mut self, terminal: &mut DefaultTerminal) -> anyhow::Result<()> {
        Self::ensure_unlocked(terminal)?;
        crate::actions::sync()?;
        self.db = load_db()?;
        self.detail = None;
        self.reload()?;
        self.status = format!("synced, {} entries", self.items.len());
        Ok(())
    }

    fn copy(&mut self, label: &str, value: &str) {
        self.status = match super::clipboard_store(value) {
            Ok(()) => format!("copied {label}"),
            Err(e) => format!("copy failed: {e}"),
        };
    }

    // copy a field of the selected entry straight from the list view
    fn quick_copy(
        &mut self,
        terminal: &mut DefaultTerminal,
        label: &str,
    ) -> anyhow::Result<()> {
        self.open(terminal)?;
        let Some(detail) = self.detail.take() else {
            return Ok(());
        };
        match detail.rows.iter().find(|r| r.label == label) {
            Some(row) => self.copy(label, &row.current()),
            None => self.status = format!("no {label} in this entry"),
        }
        Ok(())
    }

    fn event_loop(
        &mut self,
        terminal: &mut DefaultTerminal,
    ) -> anyhow::Result<()> {
        loop {
            terminal.draw(|f| self.draw(f))?;
            // wake once a second so TOTP codes stay current
            if !event::poll(std::time::Duration::from_secs(1))? {
                continue;
            }
            let Event::Key(key) = event::read()? else {
                continue;
            };
            if key.kind != KeyEventKind::Press {
                continue;
            }
            let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
            if ctrl && key.code == KeyCode::Char('c') {
                return Ok(());
            }
            let res = if self.detail.is_some() {
                self.detail_key(key.code);
                Ok(())
            } else {
                match (ctrl, key.code) {
                    (_, KeyCode::Esc) => return Ok(()),
                    (false, KeyCode::Char(c)) => {
                        self.query.push(c);
                        self.refilter();
                        Ok(())
                    }
                    (false, KeyCode::Backspace) => {
                        self.query.pop();
                        self.refilter();
                        Ok(())
                    }
                    (true, KeyCode::Char('u')) => {
                        self.query.clear();
                        self.refilter();
                        Ok(())
                    }
                    (_, KeyCode::Up) | (true, KeyCode::Char('p')) => {
                        self.list.select_previous();
                        Ok(())
                    }
                    (_, KeyCode::Down) | (true, KeyCode::Char('n')) => {
                        self.list.select_next();
                        Ok(())
                    }
                    (_, KeyCode::Enter) => self.open(terminal),
                    (true, KeyCode::Char('y')) => {
                        self.quick_copy(terminal, "Password")
                    }
                    (true, KeyCode::Char('b')) => {
                        self.quick_copy(terminal, "Username")
                    }
                    (true, KeyCode::Char('t')) => {
                        self.quick_copy(terminal, "TOTP")
                    }
                    (true, KeyCode::Char('r')) => self.sync(terminal),
                    _ => Ok(()),
                }
            };
            if let Err(e) = res {
                self.status = format!("error: {e:#}");
            }
        }
    }

    fn detail_key(&mut self, code: KeyCode) {
        let Some(detail) = self.detail.as_mut() else {
            return;
        };
        match code {
            KeyCode::Esc | KeyCode::Char('q' | 'h') | KeyCode::Left => {
                self.detail = None;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                detail.state.select_previous();
            }
            KeyCode::Down | KeyCode::Char('j') => detail.state.select_next(),
            KeyCode::Char('s') => detail.reveal = !detail.reveal,
            KeyCode::Enter | KeyCode::Char('y') => {
                if let Some(row) =
                    detail.state.selected().and_then(|i| detail.rows.get(i))
                {
                    let (label, value) = (row.label.clone(), row.current());
                    self.copy(&label, &value);
                }
            }
            _ => {}
        }
    }

    fn draw(&mut self, f: &mut Frame) {
        let [top, main, bottom] = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .areas(f.area());
        let highlight = Style::default().add_modifier(Modifier::REVERSED);

        let help = if let Some(detail) = &mut self.detail {
            f.render_widget(
                Paragraph::new(detail.title.as_str())
                    .block(Block::bordered().title("Entry")),
                top,
            );
            let items: Vec<Line> = detail
                .rows
                .iter()
                .map(|r| {
                    let value = if r.secret && !detail.reveal {
                        "********".to_string()
                    } else {
                        r.current().replace('\n', " | ")
                    };
                    Line::from(format!("{:<16} {value}", r.label))
                })
                .collect();
            f.render_stateful_widget(
                List::new(items)
                    .block(Block::bordered())
                    .highlight_style(highlight),
                main,
                &mut detail.state,
            );
            "Enter/y copy  s show/hide  Esc back  Ctrl-c quit"
        } else {
            f.render_widget(
                Paragraph::new(format!("{}_", self.query)).block(
                    Block::bordered().title(format!(
                        "Search ({}/{})",
                        self.filtered.len(),
                        self.items.len()
                    )),
                ),
                top,
            );
            let items: Vec<Line> = self
                .filtered
                .iter()
                .map(|&i| Line::from(self.items[i].label.as_str()))
                .collect();
            f.render_stateful_widget(
                List::new(items)
                    .block(Block::bordered())
                    .highlight_style(highlight),
                main,
                &mut self.list,
            );
            "Enter open  ^y password  ^b user  ^t totp  ^r sync  ^u clear  Esc quit"
        };
        let footer = if self.status.is_empty() {
            help
        } else {
            self.status.as_str()
        };
        f.render_widget(Paragraph::new(footer), bottom);
    }
}

fn rows(c: &DecryptedCipher) -> Vec<Row> {
    let mut rows = vec![];
    let mut push = |label: &str, value: Option<&String>, secret: bool| {
        if let Some(v) = value {
            rows.push(Row::new(label, v, secret));
        }
    };
    match &c.data {
        DecryptedData::Login {
            username,
            password,
            totp,
            uris,
        } => {
            push("Username", username.as_ref(), false);
            push("Password", password.as_ref(), true);
            if let Some(totp) = totp {
                rows.push(Row {
                    totp: true,
                    ..Row::new("TOTP", totp, false)
                });
            }
            for uri in uris.iter().flatten() {
                rows.push(Row::new("URI", &uri.uri, false));
            }
        }
        DecryptedData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => {
            push("Cardholder", cardholder_name.as_ref(), false);
            push("Number", number.as_ref(), true);
            push("Brand", brand.as_ref(), false);
            push("Exp month", exp_month.as_ref(), false);
            push("Exp year", exp_year.as_ref(), false);
            push("CVV", code.as_ref(), true);
        }
        DecryptedData::Identity {
            title,
            first_name,
            middle_name,
            last_name,
            address1,
            address2,
            address3,
            city,
            state,
            postal_code,
            country,
            phone,
            email,
            ssn,
            license_number,
            passport_number,
            username,
        } => {
            push("Title", title.as_ref(), false);
            push("First name", first_name.as_ref(), false);
            push("Middle name", middle_name.as_ref(), false);
            push("Last name", last_name.as_ref(), false);
            push("Username", username.as_ref(), false);
            push("Email", email.as_ref(), false);
            push("Phone", phone.as_ref(), false);
            push("Address", address1.as_ref(), false);
            push("Address 2", address2.as_ref(), false);
            push("Address 3", address3.as_ref(), false);
            push("City", city.as_ref(), false);
            push("State", state.as_ref(), false);
            push("Postal code", postal_code.as_ref(), false);
            push("Country", country.as_ref(), false);
            push("SSN", ssn.as_ref(), true);
            push("License", license_number.as_ref(), true);
            push("Passport", passport_number.as_ref(), true);
        }
        DecryptedData::SecureNote => {}
        DecryptedData::SshKey {
            public_key,
            fingerprint,
            private_key,
        } => {
            push("Public key", public_key.as_ref(), false);
            push("Fingerprint", fingerprint.as_ref(), false);
            push("Private key", private_key.as_ref(), true);
        }
    }
    for field in &c.fields {
        let hidden = field.ty == Some(rbw::api::FieldType::Hidden);
        rows.push(Row::new(
            field.name.as_deref().unwrap_or("(field)"),
            field.value.as_deref().unwrap_or(""),
            hidden,
        ));
    }
    if let Some(notes) = &c.notes {
        rows.push(Row::new("Notes", notes, false));
    }
    rows
}
