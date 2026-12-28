use crate::prelude::*;

pub async fn register(
    email: &str,
    apikey: crate::locked::ApiKey,
) -> Result<()> {
    let (client, config) = api_client_async().await?;

    client
        .register(email, &crate::config::device_id(&config).await?, &apikey)
        .await?;

    Ok(())
}

pub async fn login(
    email: &str,
    password: crate::locked::Password,
    two_factor_token: Option<&str>,
    two_factor_provider: Option<crate::api::TwoFactorProviderType>,
    new_device_otp: Option<&str>,
) -> Result<(
    String,
    String,
    crate::api::KdfType,
    u32,
    Option<u32>,
    Option<u32>,
    String,
)> {
    let (client, config) = api_client_async().await?;
    let (kdf, iterations, memory, parallelism) =
        client.prelogin(email).await?;

    let identity = crate::identity::Identity::new(
        email,
        &password,
        kdf,
        iterations,
        memory,
        parallelism,
    )?;
    let (access_token, refresh_token, protected_key) = client
        .login(
            email,
            config.sso_id.as_deref(),
            &crate::config::device_id(&config).await?,
            &identity.master_password_hash,
            two_factor_token,
            two_factor_provider,
            new_device_otp,
        )
        .await?;

    Ok((
        access_token,
        refresh_token,
        kdf,
        iterations,
        memory,
        parallelism,
        protected_key,
    ))
}

pub async fn send_two_factor_email(
    email: &str,
    sso_email_2fa_session_token: &str,
) -> Result<()> {
    let (client, config) = api_client_async().await?;
    client
        .send_email_login(
            email,
            &crate::config::device_id(&config).await?,
            sso_email_2fa_session_token,
        )
        .await
}

pub fn unlock<S: std::hash::BuildHasher>(
    email: &str,
    password: &crate::locked::Password,
    kdf: crate::api::KdfType,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
    protected_key: &str,
    protected_private_key: &str,
    protected_org_keys: &std::collections::HashMap<String, String, S>,
) -> Result<(
    crate::locked::Keys,
    std::collections::HashMap<String, crate::locked::Keys>,
)> {
    let identity = crate::identity::Identity::new(
        email,
        password,
        kdf,
        iterations,
        memory,
        parallelism,
    )?;

    let protected_key =
        crate::cipherstring::CipherString::new(protected_key)?;
    let key = match protected_key.decrypt_locked_symmetric(&identity.keys) {
        Ok(master_keys) => crate::locked::Keys::new(master_keys),
        Err(Error::InvalidMac) => {
            return Err(Error::IncorrectPassword {
                message: "Password is incorrect. Try again.".to_string(),
            })
        }
        Err(e) => return Err(e),
    };

    let protected_private_key =
        crate::cipherstring::CipherString::new(protected_private_key)?;
    let private_key = crate::locked::PrivateKey::new(
        protected_private_key.decrypt_locked_symmetric(&key)?,
    );

    let mut org_keys = std::collections::HashMap::new();
    for (org_id, protected_org_key) in protected_org_keys {
        let protected_org_key =
            crate::cipherstring::CipherString::new(protected_org_key)?;
        let org_key = crate::locked::Keys::new(
            protected_org_key.decrypt_locked_asymmetric(&private_key)?,
        );
        org_keys.insert(org_id.clone(), org_key);
    }

    Ok((key, org_keys))
}

pub async fn sync(
    access_token: &str,
    refresh_token: &str,
) -> Result<(
    Option<RefreshedTokens>,
    Result<(
        String,
        String,
        std::collections::HashMap<String, String>,
        Vec<crate::db::Entry>,
        String,
    )>,
)> {
    with_exchange_refresh_token_async(
        access_token,
        refresh_token,
        |access_token| {
            let access_token = access_token.to_string();
            Box::pin(async move { sync_once(&access_token).await })
        },
    )
    .await
}

async fn sync_once(
    access_token: &str,
) -> Result<(
    String,
    String,
    std::collections::HashMap<String, String>,
    Vec<crate::db::Entry>,
    String,
)> {
    let (client, _) = api_client_async().await?;
    client.sync(access_token).await
}

pub fn add_sealed(
    access_token: &str,
    refresh_token: &str,
    user_id: &str,
    folder_id: Option<&str>,
    key: &str,
    data: &str,
) -> Result<(Option<RefreshedTokens>, Result<()>)> {
    let (client, _) = api_client()?;
    let body = serde_json::json!({"type":1,"key":key,"data":data,"encryptedFor":user_id,"folderId":folder_id,"favorite":false,"reprompt":0});
    with_exchange_refresh_token(access_token, refresh_token, |token| {
        client.post_cipher(token, &body)
    })
}

/// All item strings here are already encrypted by the agent.
pub fn add_secure_note(
    access_token: &str,
    refresh_token: &str,
    user_id: &str,
    name: &str,
    notes: &str,
    field: &str,
    value: &str,
) -> Result<(Option<RefreshedTokens>, Result<()>)> {
    let (client, _) = api_client()?;
    let body = serde_json::json!({
        "type": 2, "secureNote": {"type": 0}, "encryptedFor": user_id,
        "name": name, "notes": notes, "favorite": false, "reprompt": 0,
        "fields": [{"type": crate::api::FieldType::Hidden, "name": field, "value": value}],
    });
    with_exchange_refresh_token(access_token, refresh_token, |token| {
        client.post_cipher(token, &body)
    })
}

pub fn add(
    access_token: &str,
    refresh_token: &str,
    user_id: &str,
    name: &str,
    data: &crate::db::EntryData,
    notes: Option<&str>,
    folder_id: Option<&str>,
) -> Result<(Option<RefreshedTokens>, Result<()>)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        add_once(access_token, user_id, name, data, notes, folder_id)
    })
}

fn add_once(
    access_token: &str,
    user_id: &str,
    name: &str,
    data: &crate::db::EntryData,
    notes: Option<&str>,
    folder_id: Option<&str>,
) -> Result<()> {
    let (client, _) = api_client()?;
    client.add(access_token, user_id, name, data, notes, folder_id)?;
    Ok(())
}

pub fn edit(
    access_token: &str,
    refresh_token: &str,
    user_id: &str,
    entry: &crate::db::Entry,
) -> Result<(Option<RefreshedTokens>, Result<()>)> {
    let (client, _) = api_client()?;
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        client.edit(access_token, user_id, entry)
    })
}

pub fn remove(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> Result<(Option<RefreshedTokens>, Result<()>)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        remove_once(access_token, id)
    })
}

fn remove_once(access_token: &str, id: &str) -> Result<()> {
    let (client, _) = api_client()?;
    client.remove(access_token, id)?;
    Ok(())
}

pub fn list_folders(
    access_token: &str,
    refresh_token: &str,
) -> Result<(Option<RefreshedTokens>, Result<Vec<(String, String)>>)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        list_folders_once(access_token)
    })
}

fn list_folders_once(access_token: &str) -> Result<Vec<(String, String)>> {
    let (client, _) = api_client()?;
    client.folders(access_token)
}

pub fn create_folder(
    access_token: &str,
    refresh_token: &str,
    name: &str,
) -> Result<(Option<RefreshedTokens>, Result<String>)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        create_folder_once(access_token, name)
    })
}

fn create_folder_once(access_token: &str, name: &str) -> Result<String> {
    let (client, _) = api_client()?;
    client.create_folder(access_token, name)
}

/// Tokens returned by a successful refresh.
///
/// `refresh_token` is `None` against servers that do not rotate it, in which
/// case the stored one stays valid and should be left alone.
#[derive(Debug, Clone)]
pub struct RefreshedTokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
}

fn with_exchange_refresh_token<F, T>(
    access_token: &str,
    refresh_token: &str,
    f: F,
) -> Result<(Option<RefreshedTokens>, Result<T>)>
where
    F: Fn(&str) -> Result<T>,
{
    match f(access_token) {
        Ok(t) => Ok((None, Ok(t))),
        Err(Error::RequestUnauthorized) => {
            let tokens = exchange_refresh_token(refresh_token)?;
            let t = f(&tokens.access_token);
            Ok((Some(tokens), t))
        }
        Err(e) => Err(e),
    }
}

async fn with_exchange_refresh_token_async<F, T>(
    access_token: &str,
    refresh_token: &str,
    f: F,
) -> Result<(Option<RefreshedTokens>, Result<T>)>
where
    F: Fn(
            &str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T>> + Send>,
        > + Send
        + Sync,
    T: Send,
{
    match f(access_token).await {
        Ok(t) => Ok((None, Ok(t))),
        Err(Error::RequestUnauthorized) => {
            let tokens = exchange_refresh_token_async(refresh_token).await?;
            let t = f(&tokens.access_token).await;
            Ok((Some(tokens), t))
        }
        Err(e) => Err(e),
    }
}

fn exchange_refresh_token(refresh_token: &str) -> Result<RefreshedTokens> {
    let (client, _) = api_client()?;
    let (access_token, refresh_token) =
        client.exchange_refresh_token(refresh_token)?;
    Ok(RefreshedTokens {
        access_token,
        refresh_token,
    })
}

async fn exchange_refresh_token_async(
    refresh_token: &str,
) -> Result<RefreshedTokens> {
    let (client, _) = api_client()?;
    let (access_token, refresh_token) =
        client.exchange_refresh_token_async(refresh_token).await?;
    Ok(RefreshedTokens {
        access_token,
        refresh_token,
    })
}

fn api_client() -> Result<(crate::api::Client, crate::config::Config)> {
    let config = crate::config::Config::load()?;
    let client = crate::api::Client::new(
        &config.base_url(),
        &config.identity_url(),
        &config.ui_url(),
        config.client_cert_path(),
    );
    Ok((client, config))
}

async fn api_client_async(
) -> Result<(crate::api::Client, crate::config::Config)> {
    let config = crate::config::Config::load_async().await?;
    let client = crate::api::Client::new(
        &config.base_url(),
        &config.identity_url(),
        &config.ui_url(),
        config.client_cert_path(),
    );
    Ok((client, config))
}
