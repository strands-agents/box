//! The `credential_process` helper of an AWS profile, run by Box in place of the AWS SDK.
//!
//! | Step | Owner |
//! |---|---|
//! | Put a Box provider where the SDK would run a profile's helper | [`profile_provider`] |
//! | Fix the folders that a helper's programs come from, before the workload starts | [`search_path`] |
//! | Run the helper under `/bin/sh` from `/`, with its time and output bounded | [`Helper::credentials`] |
//! | Read the credentials that the helper printed | [`read`] |

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use aws_config::profile::{Profile, ProfileFileCredentialsProvider};
use aws_config::provider_config::ProviderConfig;
use aws_credential_types::Credentials;
use aws_credential_types::provider::error::CredentialsError;
use aws_credential_types::provider::{self, ProvideCredentials, future};
use serde_json::Value;

use super::command::{Bounds, ChildVariable, FIXED_PATH, STDOUT_LIMIT, identity, run};

/// The shell that reads a `credential_process` value, as every AWS SDK has one read it.
const SHELL: &str = "/bin/sh";

/// A helper's stderr is shown as the AWS SDK shows it, because it says what the operator must do.
const NOTHING_HIDDEN: [&[u8]; 0] = [];

/// How many links the way to one `PATH` folder can have, as on Linux.
const MOST_LINKS: usize = 40;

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
    let files = ProfileFiles::default();
    let loaded =
        aws_config::profile::load(&Default::default(), &Default::default(), &files, None).await;
    // the SDK reads the same files and reports the same error
    let Ok(profiles) = loaded else {
        return provider.build();
    };
    let mut sources = String::new();
    for (index, name) in profiles.profiles().enumerate() {
        let source = format!("strands-box-helper-{index}");
        let Some((command, lines)) = profiles.get_profile(name).and_then(|profile| {
            Some((
                profile.get("credential_process")?,
                helper_source(profile, &source)?,
            ))
        }) else {
            continue;
        };
        sources.push_str(&lines);
        let helper = Helper {
            profile: name.to_string(),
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
    /// Run the helper and read its credentials.
    fn credentials(&self) -> provider::Result {
        let refusal = |reason: String| {
            CredentialsError::provider_error(format!(
                "the credential_process of profile {:?} {reason}",
                self.profile
            ))
        };
        let environment: Vec<_> = std::env::vars_os()
            .filter(|(name, _)| name != "PATH")
            .chain([("PATH".into(), search_path().into())])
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

/// The `PATH` of every helper, fixed by the first call, which comes before the workload starts.
pub(super) fn search_path() -> &'static OsStr {
    static SEARCH_PATH: OnceLock<OsString> = OnceLock::new();
    SEARCH_PATH.get_or_init(|| {
        let home = std::env::var_os("HOME");
        std::env::current_dir()
            .ok()
            .zip(std::env::var_os("PATH"))
            .and_then(|(start, path)| {
                folders_outside(&start, &path, home.as_deref().map(Path::new))
            })
            .unwrap_or_else(|| FIXED_PATH.into())
    })
}

/// The real paths of the folders in `path` that [`real_path_outside`] finds outside the `start`
/// folder, or `None` when no folder is left or `start` cannot be read.
///
/// The box starts in the project, which its processes can often write. A `start` that holds `home`
/// is no project.
fn folders_outside(start: &Path, path: &OsStr, home: Option<&Path>) -> Option<OsString> {
    let start = identity(start.metadata())?;
    let home = home
        .and_then(|home| home.canonicalize().ok())
        .unwrap_or_else(|| "/".into());
    let holds_home = home
        .ancestors()
        .any(|above| identity(above.metadata()) == Some(start));
    let project = (!holds_home).then_some(start);
    let folders = std::env::split_paths(path)
        .filter(|folder| folder.is_absolute())
        .filter_map(|folder| real_path_outside(&folder, project))
        // no `PATH` can name a folder with `:` in its name
        .filter(|folder| std::env::join_paths([folder]).is_ok());
    std::env::join_paths(folders)
        .ok()
        .filter(|folders| !folders.is_empty())
}

/// The path of `folder` with each link followed, or `None` when it cannot be read or when the way
/// to it goes through the folder that `project` identifies.
///
/// A link in the project can point out of it, so each folder on the way counts, not only the last.
fn real_path_outside(folder: &Path, project: Option<(u64, u64)>) -> Option<PathBuf> {
    let mut real = PathBuf::new();
    let mut ahead = folder.to_path_buf();
    let mut links = 0;
    loop {
        let mut parts = ahead.components();
        let Some(part) = parts.next() else {
            return Some(real);
        };
        let rest = parts.as_path().to_path_buf();
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                real.pop();
            }
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                let next = real.join(part);
                let found = next.symlink_metadata().ok()?;
                if found.is_symlink() {
                    links += 1;
                    if links > MOST_LINKS {
                        return None;
                    }
                    ahead = next.read_link().ok()?.join(rest);
                    continue;
                }
                if project.is_some() && identity(Ok(found)) == project {
                    return None;
                }
                real = next;
            }
        }
        ahead = rest;
    }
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

    /// A relative entry of `PATH` is no folder of the helper, which starts in `/`. With a start folder
    /// that cannot be read, no folder of `PATH` is known to be outside it.
    #[test]
    fn a_relative_entry_and_an_unreadable_start_folder_are_left_out() {
        let folders = |start| folders_outside(Path::new(start), OsStr::new("src:/usr/bin"), None);
        assert!(Path::new("src").is_dir());
        assert_eq!(folders("/dev"), Some("/usr/bin".into()));
        assert_eq!(folders("/dev/absent"), None);
    }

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
