use crate::commands::{
    resolve_folder, save_db, DecryptedCipher, DecryptedData, DecryptedUri,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Login,
    Note,
    Card,
    Identity,
    SshKey,
}

impl Kind {
    pub const ALL: [Self; 5] = [
        Self::Login,
        Self::Note,
        Self::Card,
        Self::Identity,
        Self::SshKey,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Login => "Login",
            Self::Note => "Secure note",
            Self::Card => "Card",
            Self::Identity => "Identity",
            Self::SshKey => "SSH key",
        }
    }

    pub const fn of(data: &DecryptedData) -> Self {
        match data {
            DecryptedData::Login { .. } => Self::Login,
            DecryptedData::SecureNote => Self::Note,
            DecryptedData::Card { .. } => Self::Card,
            DecryptedData::Identity { .. } => Self::Identity,
            DecryptedData::SshKey { .. } => Self::SshKey,
        }
    }

    pub const fn specs(self) -> &'static [Spec] {
        match self {
            Self::Login => LOGIN,
            Self::Note => &[],
            Self::Card => CARD,
            Self::Identity => IDENTITY,
            Self::SshKey => SSH_KEY,
        }
    }
}

pub struct Spec {
    pub key: &'static str,
    pub label: &'static str,
    pub secret: bool,
    pub multiline: bool,
}

const fn spec(key: &'static str, label: &'static str) -> Spec {
    Spec {
        key,
        label,
        secret: false,
        multiline: false,
    }
}

const fn secret(key: &'static str, label: &'static str) -> Spec {
    Spec {
        key,
        label,
        secret: true,
        multiline: false,
    }
}

const LOGIN: &[Spec] = &[
    spec("username", "Username"),
    secret("password", "Password"),
    secret("totp", "TOTP secret"),
    Spec {
        key: "uris",
        label: "URIs",
        secret: false,
        multiline: true,
    },
];

const CARD: &[Spec] = &[
    spec("cardholder_name", "Cardholder"),
    secret("number", "Number"),
    spec("brand", "Brand"),
    spec("exp_month", "Exp month"),
    spec("exp_year", "Exp year"),
    secret("code", "CVV"),
];

const IDENTITY: &[Spec] = &[
    spec("title", "Title"),
    spec("first_name", "First name"),
    spec("middle_name", "Middle name"),
    spec("last_name", "Last name"),
    spec("username", "Username"),
    spec("email", "Email"),
    spec("phone", "Phone"),
    spec("address1", "Address"),
    spec("address2", "Address 2"),
    spec("address3", "Address 3"),
    spec("city", "City"),
    spec("state", "State"),
    spec("postal_code", "Postal code"),
    spec("country", "Country"),
    secret("ssn", "SSN"),
    secret("license_number", "License"),
    secret("passport_number", "Passport"),
];

const SSH_KEY: &[Spec] = &[
    Spec {
        key: "private_key",
        label: "Private key",
        secret: true,
        multiline: true,
    },
    spec("public_key", "Public key"),
    spec("fingerprint", "Fingerprint"),
];

// plaintext value of one of the keys from `Kind::specs`
pub fn data_value(data: &DecryptedData, key: &str) -> Option<String> {
    let v = match (data, key) {
        (
            DecryptedData::Login { username, .. }
            | DecryptedData::Identity { username, .. },
            "username",
        ) => username,
        (DecryptedData::Login { password, .. }, "password") => password,
        (DecryptedData::Login { totp, .. }, "totp") => totp,
        (DecryptedData::Login { uris, .. }, "uris") => {
            return uris.as_ref().map(|uris| {
                uris.iter()
                    .map(|u| u.uri.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        (
            DecryptedData::Card {
                cardholder_name, ..
            },
            "cardholder_name",
        ) => cardholder_name,
        (DecryptedData::Card { number, .. }, "number") => number,
        (DecryptedData::Card { brand, .. }, "brand") => brand,
        (DecryptedData::Card { exp_month, .. }, "exp_month") => exp_month,
        (DecryptedData::Card { exp_year, .. }, "exp_year") => exp_year,
        (DecryptedData::Card { code, .. }, "code") => code,
        (DecryptedData::Identity { title, .. }, "title") => title,
        (DecryptedData::Identity { first_name, .. }, "first_name") => {
            first_name
        }
        (DecryptedData::Identity { middle_name, .. }, "middle_name") => {
            middle_name
        }
        (DecryptedData::Identity { last_name, .. }, "last_name") => last_name,
        (DecryptedData::Identity { email, .. }, "email") => email,
        (DecryptedData::Identity { phone, .. }, "phone") => phone,
        (DecryptedData::Identity { address1, .. }, "address1") => address1,
        (DecryptedData::Identity { address2, .. }, "address2") => address2,
        (DecryptedData::Identity { address3, .. }, "address3") => address3,
        (DecryptedData::Identity { city, .. }, "city") => city,
        (DecryptedData::Identity { state, .. }, "state") => state,
        (DecryptedData::Identity { postal_code, .. }, "postal_code") => {
            postal_code
        }
        (DecryptedData::Identity { country, .. }, "country") => country,
        (DecryptedData::Identity { ssn, .. }, "ssn") => ssn,
        (
            DecryptedData::Identity { license_number, .. },
            "license_number",
        ) => license_number,
        (
            DecryptedData::Identity {
                passport_number, ..
            },
            "passport_number",
        ) => passport_number,
        (DecryptedData::SshKey { private_key, .. }, "private_key") => {
            private_key
        }
        (DecryptedData::SshKey { public_key, .. }, "public_key") => {
            public_key
        }
        (DecryptedData::SshKey { fingerprint, .. }, "fingerprint") => {
            fingerprint
        }
        _ => return None,
    };
    v.clone()
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RowKey {
    Name,
    Folder,
    Data(&'static str),
    Custom {
        ty: Option<rbw::api::FieldType>,
        linked_id: Option<rbw::api::LinkedIdType>,
    },
    Notes,
}

pub struct FormRow {
    pub label: String,
    pub key: RowKey,
    pub value: String,
    pub secret: bool,
    pub multiline: bool,
}

pub struct Form {
    // None when creating a new entry
    pub id: Option<String>,
    pub kind: Kind,
    pub rows: Vec<FormRow>,
    pub selected: usize,
    // cursor position in the selected row, in chars
    pub cursor: usize,
    pub reveal: bool,
    pub dirty: bool,
    orig_password: Option<String>,
    orig_folder: Option<String>,
    orig_uris: Vec<DecryptedUri>,
}

impl Form {
    pub fn new(kind: Kind, folder: Option<&str>) -> Self {
        let mut form = Self {
            id: None,
            kind,
            rows: vec![],
            selected: 0,
            cursor: 0,
            reveal: false,
            dirty: false,
            orig_password: None,
            orig_folder: None,
            orig_uris: vec![],
        };
        form.push(RowKey::Name, "Name", "", false, false);
        form.push(
            RowKey::Folder,
            "Folder",
            folder.unwrap_or(""),
            false,
            false,
        );
        for s in kind.specs() {
            form.push(
                RowKey::Data(s.key),
                s.label,
                "",
                s.secret,
                s.multiline,
            );
        }
        form.push(RowKey::Notes, "Notes", "", false, true);
        form
    }

    pub fn edit(c: &DecryptedCipher, entry: &rbw::db::Entry) -> Self {
        let kind = Kind::of(&c.data);
        let mut form = Self::new(kind, c.folder.as_deref());
        form.id = Some(c.id.clone());
        form.orig_folder.clone_from(&c.folder);
        form.rows[0].value.clone_from(&c.name);
        for row in &mut form.rows {
            match &row.key {
                RowKey::Data(key) => {
                    row.value = data_value(&c.data, key).unwrap_or_default();
                }
                RowKey::Notes => {
                    row.value = c.notes.clone().unwrap_or_default();
                }
                _ => {}
            }
        }
        if let DecryptedData::Login { password, uris, .. } = &c.data {
            form.orig_password.clone_from(password);
            form.orig_uris = uris.clone().unwrap_or_default();
        }
        // decrypted fields are in the same order as the stored ones
        let notes = form.rows.len() - 1;
        for (i, field) in c.fields.iter().enumerate() {
            form.rows.insert(
                notes + i,
                FormRow {
                    label: field.name.clone().unwrap_or_default(),
                    key: RowKey::Custom {
                        ty: field.ty,
                        linked_id: entry
                            .fields
                            .get(i)
                            .and_then(|f| f.linked_id),
                    },
                    value: field.value.clone().unwrap_or_default(),
                    secret: field.ty == Some(rbw::api::FieldType::Hidden),
                    multiline: false,
                },
            );
        }
        form.cursor = form.rows[0].value.chars().count();
        form
    }

    fn push(
        &mut self,
        key: RowKey,
        label: &str,
        value: &str,
        secret: bool,
        multiline: bool,
    ) {
        self.rows.push(FormRow {
            label: label.to_string(),
            key,
            value: value.to_string(),
            secret,
            multiline,
        });
    }

    pub fn add_field(&mut self, name: &str, hidden: bool) {
        let at = self.rows.len() - 1;
        self.rows.insert(
            at,
            FormRow {
                label: name.to_string(),
                key: RowKey::Custom {
                    ty: Some(if hidden {
                        rbw::api::FieldType::Hidden
                    } else {
                        rbw::api::FieldType::Text
                    }),
                    linked_id: None,
                },
                value: String::new(),
                secret: hidden,
                multiline: false,
            },
        );
        self.select(at);
        self.dirty = true;
    }

    pub fn remove_selected_field(&mut self) -> bool {
        if !matches!(self.rows[self.selected].key, RowKey::Custom { .. }) {
            return false;
        }
        self.rows.remove(self.selected);
        self.select(self.selected);
        self.dirty = true;
        true
    }

    pub fn select(&mut self, i: usize) {
        self.selected = i.min(self.rows.len() - 1);
        self.cursor = self.rows[self.selected].value.chars().count();
    }

    pub fn row(&self) -> &FormRow {
        &self.rows[self.selected]
    }

    fn byte_at(&self, cursor: usize) -> usize {
        let value = &self.rows[self.selected].value;
        value
            .char_indices()
            .nth(cursor)
            .map_or(value.len(), |(i, _)| i)
    }

    pub fn insert(&mut self, text: &str) {
        if self.row().multiline {
            return;
        }
        // single line rows never hold a newline, pasted ones included
        let text: String =
            text.chars().filter(|c| *c != '\n' && *c != '\r').collect();
        let at = self.byte_at(self.cursor);
        self.rows[self.selected].value.insert_str(at, &text);
        self.cursor += text.chars().count();
        self.dirty = true;
    }

    pub fn backspace(&mut self) {
        if self.cursor == 0 || self.row().multiline {
            return;
        }
        self.cursor -= 1;
        let at = self.byte_at(self.cursor);
        self.rows[self.selected].value.remove(at);
        self.dirty = true;
    }

    pub fn delete(&mut self) {
        if self.cursor >= self.row().value.chars().count()
            || self.row().multiline
        {
            return;
        }
        let at = self.byte_at(self.cursor);
        self.rows[self.selected].value.remove(at);
        self.dirty = true;
    }

    pub fn set_value(&mut self, value: String) {
        let i = self.selected;
        if self.rows[i].value != value {
            self.rows[i].value = value;
            self.dirty = true;
        }
        self.cursor = self.rows[i].value.chars().count();
    }

    pub fn move_cursor(&mut self, delta: isize) {
        let len = self.row().value.chars().count();
        self.cursor = self.cursor.saturating_add_signed(delta).min(len);
    }

    pub fn cursor_end(&mut self) {
        self.cursor = self.row().value.chars().count();
    }

    // row a generated password goes into
    pub fn password_row(&self) -> Option<usize> {
        if self.row().secret && !self.row().multiline {
            return Some(self.selected);
        }
        self.rows
            .iter()
            .position(|r| r.key == RowKey::Data("password"))
    }

    fn value(&self, key: &str) -> &str {
        self.rows
            .iter()
            .find(|r| matches!(r.key, RowKey::Data(k) if k == key))
            .map_or("", |r| r.value.as_str())
    }

    pub fn name(&self) -> &str {
        self.rows[0].value.trim()
    }

    pub fn save(&self, db: &mut rbw::db::Db) -> anyhow::Result<()> {
        if self.name().is_empty() {
            anyhow::bail!("name can't be empty");
        }
        let entry = self
            .id
            .as_ref()
            .map(|id| {
                db.entries
                    .iter()
                    .find(|e| &e.id == id)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("entry {id} disappeared"))
            })
            .transpose()?;
        let key = entry.as_ref().and_then(|e| e.key.clone());
        let org_id = entry.as_ref().and_then(|e| e.org_id.clone());
        let encrypt = |plaintext: &str| {
            crate::actions::encrypt_with_key(
                plaintext,
                key.as_deref(),
                org_id.as_deref(),
            )
        };
        let opt = |plaintext: &str| -> anyhow::Result<Option<String>> {
            if plaintext.is_empty() {
                Ok(None)
            } else {
                encrypt(plaintext).map(Some)
            }
        };
        let v = |key: &str| opt(self.value(key));

        let name = encrypt(self.name())?;
        let data = match self.kind {
            Kind::Login => rbw::db::EntryData::Login {
                username: v("username")?,
                password: v("password")?,
                totp: v("totp")?,
                uris: self
                    .value("uris")
                    .lines()
                    .map(str::trim)
                    .filter(|uri| !uri.is_empty())
                    .map(|uri| {
                        Ok(rbw::db::Uri {
                            uri: encrypt(uri)?,
                            match_type: self
                                .orig_uris
                                .iter()
                                .find(|o| o.uri == uri)
                                .and_then(|o| o.match_type),
                        })
                    })
                    .collect::<anyhow::Result<_>>()?,
            },
            Kind::Note => rbw::db::EntryData::SecureNote,
            Kind::Card => rbw::db::EntryData::Card {
                cardholder_name: v("cardholder_name")?,
                number: v("number")?,
                brand: v("brand")?,
                exp_month: v("exp_month")?,
                exp_year: v("exp_year")?,
                code: v("code")?,
            },
            Kind::Identity => rbw::db::EntryData::Identity {
                title: v("title")?,
                first_name: v("first_name")?,
                middle_name: v("middle_name")?,
                last_name: v("last_name")?,
                address1: v("address1")?,
                address2: v("address2")?,
                address3: v("address3")?,
                city: v("city")?,
                state: v("state")?,
                postal_code: v("postal_code")?,
                country: v("country")?,
                phone: v("phone")?,
                email: v("email")?,
                ssn: v("ssn")?,
                license_number: v("license_number")?,
                passport_number: v("passport_number")?,
                username: v("username")?,
            },
            Kind::SshKey => rbw::db::EntryData::SshKey {
                private_key: v("private_key")?,
                public_key: v("public_key")?,
                fingerprint: v("fingerprint")?,
            },
        };
        let fields = self
            .rows
            .iter()
            .filter_map(|row| match row.key {
                RowKey::Custom { ty, linked_id } => {
                    Some((row, ty, linked_id))
                }
                _ => None,
            })
            .map(|(row, ty, linked_id)| {
                Ok(rbw::db::Field {
                    ty,
                    name: opt(&row.label)?,
                    // linked fields point at another field and hold no value
                    value: if ty == Some(rbw::api::FieldType::Linked) {
                        None
                    } else {
                        opt(&row.value)?
                    },
                    linked_id,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let notes = self
            .rows
            .iter()
            .find(|r| r.key == RowKey::Notes)
            .map_or(Ok(None), |r| opt(r.value.trim_end()))?;

        let folder = self.rows[1].value.trim();
        let folder_id = match &entry {
            Some(entry)
                if self.orig_folder.as_deref().unwrap_or("") == folder =>
            {
                entry.folder_id.clone()
            }
            _ if folder.is_empty() => None,
            _ => Some(resolve_folder(db, folder)?),
        };

        // unwrap is safe here because the vault is unlocked, which is
        // guaranteed to populate these
        let access_token = db.access_token.clone().unwrap();
        let refresh_token = db.refresh_token.clone().unwrap();
        let new_access_token = if let Some(entry) = &entry {
            let mut history = entry.history.clone();
            if let Some(old) = &self.orig_password {
                if !old.is_empty() && old != self.value("password") {
                    history.insert(
                        0,
                        rbw::db::HistoryEntry {
                            last_used_date: format!(
                                "{}",
                                humantime::format_rfc3339(
                                    std::time::SystemTime::now()
                                )
                            ),
                            password: encrypt(old)?,
                        },
                    );
                    // the official clients keep the last five passwords
                    history.truncate(5);
                }
            }
            rbw::actions::edit(
                &access_token,
                &refresh_token,
                &entry.id,
                entry.org_id.as_deref(),
                entry.key.as_deref(),
                &name,
                &data,
                &fields,
                notes.as_deref(),
                folder_id.as_deref(),
                &history,
            )?
            .0
        } else {
            rbw::actions::add(
                &access_token,
                &refresh_token,
                &name,
                &data,
                &fields,
                notes.as_deref(),
                folder_id.as_deref(),
            )?
            .0
        };
        if let Some(access_token) = new_access_token {
            db.access_token = Some(access_token);
            save_db(db)?;
        }
        crate::actions::sync()?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_form_editing() {
        let mut form = Form::new(Kind::Login, None);
        form.insert("zażółć");
        form.move_cursor(-2);
        form.backspace();
        form.insert("X");
        form.delete();
        assert_eq!(form.rows[0].value, "zażXć");
        form.insert("a\nb");
        assert_eq!(form.rows[0].value, "zażXabć");
        assert_eq!(form.name(), "zażXabć");
        assert!(form.dirty);

        // the password row is the target of a generated password
        assert_eq!(form.rows[form.password_row().unwrap()].label, "Password");

        let notes = form.rows.len() - 1;
        form.add_field("pin", true);
        assert_eq!(form.selected, notes);
        assert!(form.row().secret);
        assert!(form.remove_selected_field());
        assert_eq!(form.rows.len(), notes + 1);
        form.select(0);
        assert!(!form.remove_selected_field());
    }
}
