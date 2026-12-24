//! The `credential_process` helper of an AWS profile, run by Box in place of the AWS SDK.
//!
//! | Step | Owner |
//! |---|---|
//! | Name the files of a profile's helper, and keep the folders where it finds programs | [`aws_helper_files`] |
//! | Put a Box provider where the SDK would run a profile's helper | [`profile_provider`] |
//! | Run the helper under `/bin/sh` from `/`, with its time and output bounded | [`Helper::credentials`] |
//! | Read the credentials that the helper printed | [`read`] |

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use aws_config::profile::{Profile, ProfileFileCredentialsProvider, ProfileSet};
use aws_config::provider_config::ProviderConfig;
use aws_credential_types::Credentials;
use aws_credential_types::provider::error::CredentialsError;
use aws_credential_types::provider::{self, ProvideCredentials, future};
use serde_json::Value;

use super::aws::AwsSource;
use super::command::{Bounds, ChildVariable, FIXED_PATH, STDOUT_LIMIT, run};
use super::helper_line::{found_only_in, named_files};
use crate::{CredentialError, Locator};

/// The shell that reads a `credential_process` value, as every AWS SDK has one read it.
const SHELL: &str = "/bin/sh";

/// A helper's stderr is shown as the AWS SDK shows it, because it says what the operator must do.
const NOTHING_HIDDEN: [&[u8]; 0] = [];

/// The keys of a profile that the SDK reads credentials from before `credential_process`.
const READ_FIRST: [&str; 8] = [
    "credential_source",
    "web_identity_token_file",
    "sso_account_id",
    "sso_region",
    "sso_role_name",
    "sso_start_url",
    "sso_session",
    "login_session",
];

/// The `PATH` of each helper that [`aws_helper_files`] answered for, by its profile and its line, or
/// `None` before the first call, when every helper may run with the operator's own.
static ANSWERED: Mutex<Option<BTreeMap<(String, String), OsString>>> = Mutex::new(None);

/// The AWS profile whose `credential_process` helper gives the `aws://` reference its credentials,
/// with each file that the helper's line names, or `None` when no helper does.
///
/// The helper finds a program by name in `folders` alone, and an error about a name that only a folder
/// of `left_out` holds gives the reason beside that folder. From the first call on, this process runs
/// a helper only when a call answered for it, so a helper that the AWS configuration gains later does
/// not start.
pub fn aws_helper_files(
    reference: &Locator,
    folders: &[PathBuf],
    left_out: &[(PathBuf, String)],
) -> crate::Result<Option<(String, Vec<PathBuf>)>> {
    let profile = AwsSource::parse_profile(reference)?;
    let mut answered = ANSWERED.lock().unwrap_or_else(|poison| poison.into_inner());
    let answered = answered.get_or_insert_default();
    let Some((profile, line)) = read_helper(profile.as_deref())? else {
        return Ok(None);
    };
    let files = named_files(&line, folders).ok_or_else(|| {
        CredentialError::Credential(format!(
            "Box can't tell which files the credential_process of profile {profile:?} runs, \
             because only a shell can read its line. It holds a command substitution, a file pattern \
             such as `*` or `{{a,b}}`, a `~user`, a `${{…}}` form, a variable that is not set or that \
             the line sets, a new `PATH`, or `cd` or a path that starts with `./` or `../`. Put the \
             line in a script, and write the full path of the script there"
        ))
    })?;
    if let Some((name, (folder, reason))) = found_only_in(&line, folders, left_out) {
        return Err(CredentialError::Credential(format!(
            "the credential_process of profile {profile:?} names {name:?}, which only {} holds. Box \
             leaves that folder out of the `PATH` of the helper, because {reason}. Install {name:?} \
             in a folder of `PATH` that no process of the box can write",
            folder.display()
        )));
    }
    answered.insert((profile.clone(), line), joined(folders));
    Ok(Some((profile, files)))
}

/// The profile whose helper gives `profile` its first credentials, and the line of that helper.
fn read_helper(profile: Option<&str>) -> crate::Result<Option<(String, String)>> {
    let read = || {
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        // a file that does not load names no helper, and the first resolve reports its error
        let profiles = runtime.block_on(load_profiles()).ok();
        Ok(profiles.and_then(|profiles| helper_of(&profiles, profile)))
    };
    // a thread of its own, because the caller can be in an async runtime
    std::thread::scope(|scope| scope.spawn(read).join())
        .unwrap_or_else(|_| Err(std::io::Error::other("the reader stopped")))
        .map_err(|error| {
            CredentialError::Credential(format!("could not read the AWS profile files: {error}"))
        })
}

/// The profile that [`read_helper`] looks for in `profiles`, found through each `source_profile`.
fn helper_of(profiles: &ProfileSet, profile: Option<&str>) -> Option<(String, String)> {
    let mut name = profile.unwrap_or_else(|| profiles.selected_profile());
    // as many links as profiles, because the links can form a loop
    for _ in profiles.profiles() {
        let found = profiles.get_profile(name)?;
        if let (Some(line), Some(_)) = (
            found.get("credential_process"),
            helper_source(found, "helper"),
        ) {
            return Some((name.to_string(), line.to_string()));
        }
        found.get("role_arn")?;
        name = found.get("source_profile")?;
    }
    None
}

/// The operator's profile files, as the SDK reads them.
#[allow(deprecated)]
async fn load_profiles()
-> std::result::Result<ProfileSet, aws_config::profile::ProfileFileLoadError> {
    let files = aws_config::profile::profile_file::ProfileFiles::default();
    aws_config::profile::load(&Default::default(), &Default::default(), &files, None).await
}

/// The provider of `profile`, or of the profile that `AWS_PROFILE` selects, in which Box runs each
/// `credential_process` helper for at most `timeout`.
///
/// The SDK reads the operator's profile files, then one in-memory file that names a Box provider
/// as the `credential_source` of each profile with a helper.
// `ProfileFiles` and `ProfileFileKind` are the only names of these types without a dependency on
// `aws-runtime`
#[allow(deprecated)]
pub(super) async fn profile_provider(
    config: &ProviderConfig,
    profile: Option<&str>,
    timeout: Duration,
) -> ProfileFileCredentialsProvider {
    use aws_config::profile::profile_file::{ProfileFileKind, ProfileFiles};

    let mut provider = ProfileFileCredentialsProvider::builder().configure(config);
    if let Some(profile) = profile {
        provider = provider.profile_name(profile);
    }
    // the SDK reads the same files and reports the same error
    let Ok(profiles) = load_profiles().await else {
        return provider.build();
    };
    let mut sources = String::new();
    // a source can become a profile, which must not merge with one of the operator's
    let unused = (0..)
        .map(|index| format!("strands-box-helper-{index}"))
        .filter(|name| profiles.get_profile(name).is_none());
    let helpers = profiles.profiles().filter_map(|name| {
        let profile = profiles.get_profile(name)?;
        Some((profile, profile.get("credential_process")?))
    });
    for ((profile, command), source) in helpers.zip(unused) {
        let Some(lines) = helper_source(profile, &source) else {
            continue;
        };
        sources.push_str(&lines);
        let helper = Helper {
            profile: profile.name().to_string(),
            command: command.to_string(),
            timeout,
        };
        provider = provider.with_custom_provider(source, helper);
    }
    let files = ProfileFiles::builder()
        .include_default_config_file(true)
        .include_default_credentials_file(true)
        .with_contents(ProfileFileKind::Credentials, sources)
        .build();
    provider.profile_files(files).build()
}

/// The lines that make `source` answer where the SDK would run the helper of `profile`, or `None`
/// where the SDK runs no helper.
fn helper_source(profile: &Profile, source: &str) -> Option<String> {
    if READ_FIRST.iter().any(|key| profile.get(key).is_some()) {
        return None;
    }
    let name = profile.name();
    if profile.get("role_arn").is_none() {
        return Some(format!("[{name}]\ncredential_source = {source}\n"));
    }
    // A role takes its first credentials from `source_profile`, and a profile that names itself
    // there runs its own helper. The SDK refuses `source_profile` beside `credential_source`.
    (profile.get("source_profile") == Some(name)).then(|| {
        format!("[{name}]\nsource_profile = {source}\n[{source}]\ncredential_source = {source}\n")
    })
}

/// The `credential_process` helper of one profile.
struct Helper {
    profile: String,
    command: String,
    timeout: Duration,
}

impl Helper {
    /// The `PATH` that this helper runs with, or `None` when callers asked for the files of helpers
    /// and not for the ones of this helper.
    fn search_path(&self) -> Option<OsString> {
        let answered = ANSWERED.lock().unwrap_or_else(|poison| poison.into_inner());
        let Some(answered) = answered.as_ref() else {
            let own = std::env::var_os("PATH").unwrap_or_default();
            return Some(joined(&std::env::split_paths(&own).collect::<Vec<_>>()));
        };
        let this = (self.profile.clone(), self.command.clone());
        answered.get(&this).cloned()
    }

    /// Run the helper and read its credentials.
    fn credentials(&self) -> provider::Result {
        let refusal = |reason: String| {
            CredentialsError::provider_error(format!(
                "the credential_process of profile {:?} {reason}",
                self.profile
            ))
        };
        let search_path = self.search_path().ok_or_else(|| {
            refusal(
                "is not the one that the AWS configuration held when the box started, so it does \
                 not run. Start the box again"
                    .to_string(),
            )
        })?;
        let environment: Vec<_> = std::env::vars_os()
            .filter(|(name, _)| name != "PATH")
            .chain([("PATH".into(), search_path)])
            .map(|(name, value)| ChildVariable {
                name,
                value,
                secret: false,
            })
            .collect();
        let arguments = ["-c".to_string(), self.command.clone()];
        let bounds = Bounds {
            timeout: self.timeout,
            stdout: STDOUT_LIMIT,
            // a sign-in that takes longer finishes, and the next request then succeeds
            stops: false,
        };
        let stdout = run(Path::new(SHELL), &arguments, &environment, bounds)
            .map_err(|failure| refusal(failure.describe(&NOTHING_HIDDEN)))?;
        read(&stdout).map_err(refusal)
    }
}

impl std::fmt::Debug for Helper {
    // the command can hold a secret argument
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Helper")
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

impl ProvideCredentials for Helper {
    fn provide_credentials<'a>(&'a self) -> future::ProvideCredentials<'a>
    where
        Self: 'a,
    {
        // blocks the worker thread, which drives this one resolve
        future::ProvideCredentials::ready(self.credentials())
    }
}

/// The `PATH` of the full paths in `folders`, or of the system's folders when it holds none.
///
/// The helper starts in `/`, where a relative entry would name another folder.
fn joined(folders: &[PathBuf]) -> OsString {
    std::env::join_paths(folders.iter().filter(|folder| folder.is_absolute()))
        .ok()
        .filter(|folders| !folders.is_empty())
        .unwrap_or_else(|| FIXED_PATH.into())
}

/// The credentials in the JSON object that a helper printed, whose keys match in any letter case.
fn read(stdout: &[u8]) -> std::result::Result<Credentials, String> {
    let Ok(Value::Object(printed)) = serde_json::from_slice(stdout) else {
        return Err("printed no JSON object".to_string());
    };
    let mut printed: HashMap<String, Value> = printed
        .into_iter()
        .map(|(key, value)| (key.to_ascii_lowercase(), value))
        .collect();
    match printed.get("version") {
        Some(version) if version.as_f64() == Some(1.0) => {}
        Some(_) => return Err("printed a Version that is not 1".to_string()),
        None => return Err("printed no Version".to_string()),
    }
    let mut text = |key: &str| match printed.remove(&key.to_ascii_lowercase()) {
        Some(Value::String(value)) => Some(value),
        _ => None,
    };
    let access_key_id = text("AccessKeyId").ok_or("printed no AccessKeyId")?;
    let secret_access_key = text("SecretAccessKey").ok_or("printed no SecretAccessKey")?;
    let session_token = text("SessionToken");
    let expiry = text("Expiration")
        .map(|at| chrono::DateTime::parse_from_rfc3339(&at))
        .transpose()
        .map_err(|_| "printed an Expiration that is not an RFC 3339 time")?;
    Ok(Credentials::new(
        access_key_id,
        secret_access_key,
        session_token,
        expiry.map(Into::into),
        "CredentialProcess",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The command line can hold a secret argument, so no debug text shows it.
    #[test]
    fn a_debug_text_leaves_out_the_command() {
        let helper = Helper {
            profile: "dev".to_string(),
            command: "helper --pin hunter22".to_string(),
            timeout: Duration::ZERO,
        };
        let shown = format!("{helper:?}");
        assert!(
            shown.contains("dev") && !shown.contains("hunter22"),
            "{shown}"
        );
    }

    /// A helper's output is read as the AWS SDK reads it: any letter case, `Version` 1 alone however
    /// the number is written, and an optional token and expiry.
    #[test]
    fn a_helpers_output_is_read_as_the_sdk_reads_it() {
        let read_all = |text: &str| {
            read(text.as_bytes()).map(|found| {
                (
                    found.access_key_id().to_string(),
                    found.secret_access_key().to_string(),
                    found.session_token().map(str::to_string),
                    found.expiry(),
                )
            })
        };
        let at = |seconds| Some(std::time::UNIX_EPOCH + Duration::from_secs(seconds));
        assert_eq!(
            read_all(
                r#"{"version":1,"ACCESSKEYID":"A","secretAccessKey":"S","SessionToken":"T","Expiration":"1970-01-01T01:00:01+01:00"}"#
            ),
            Ok(("A".into(), "S".into(), Some("T".into()), at(1)))
        );
        assert_eq!(
            read_all(
                r#"{"Version":1.0,"AccessKeyId":"A","SecretAccessKey":"S","Expiration":null,"More":[1]}"#
            ),
            Ok(("A".into(), "S".into(), None, None))
        );
        for (text, reason) in [
            ("", "printed no JSON object"),
            ("[1]", "printed no JSON object"),
            (
                r#"{"AccessKeyId":"A","SecretAccessKey":"S"}"#,
                "printed no Version",
            ),
            (
                r#"{"Version":2,"AccessKeyId":"A","SecretAccessKey":"S"}"#,
                "printed a Version that is not 1",
            ),
            (
                r#"{"Version":1,"SecretAccessKey":"S"}"#,
                "printed no AccessKeyId",
            ),
            (
                r#"{"Version":1,"AccessKeyId":"A"}"#,
                "printed no SecretAccessKey",
            ),
            (
                r#"{"Version":1,"AccessKeyId":"A","SecretAccessKey":"S","Expiration":"soon"}"#,
                "printed an Expiration that is not an RFC 3339 time",
            ),
        ] {
            assert_eq!(read_all(text), Err(reason.to_string()), "{text}");
        }
    }
}
