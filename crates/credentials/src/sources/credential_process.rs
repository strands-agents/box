//! The `credential_process` helper of an AWS profile, run by Box in place of the AWS SDK, and the AWS
//! CLI as the helper of a profile that signs in with SSO or `aws login`.
//!
//! | Step | Owner |
//! |---|---|
//! | Name the files of a profile's helper, and keep the folders where it finds programs | [`aws_helper_files`] |
//! | Put a Box provider where the SDK would run a profile's helper | [`profile_provider`] |
//! | Run the helper under `/bin/sh` from `/`, with its time and output bounded | [`Helper::credentials`] |
//! | Read the credentials that the helper printed | [`read`] |

use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use aws_config::environment::EnvironmentVariableCredentialsProvider;
use aws_config::profile::{Profile, ProfileFileCredentialsProvider, ProfileSet};
use aws_config::provider_config::ProviderConfig;
use aws_credential_types::Credentials;
use aws_credential_types::provider::error::CredentialsError;
use aws_credential_types::provider::{self, ProvideCredentials, future};
use serde_json::Value;

use super::aws::AwsSource;
use super::command::{Bounds, ChildVariable, STDOUT_LIMIT, run};
use super::helper_line::{found_only_in, named_files};
use crate::{CredentialError, Locator};

/// The shell that reads a `credential_process` value, as every AWS SDK has one read it.
const SHELL: &str = "/bin/sh";

/// The AWS CLI as the operator's `PATH` finds it, and what it reads in `~/.aws` for a sign-in, by each name
/// that can be a link: tokens, kept credentials, aliases, which start programs, and service addresses.
const AWS_CLI: &str =
    "aws ~/.aws ~/.aws/cli ~/.aws/cli/alias ~/.aws/cli/cache ~/.aws/models ~/.aws/sso/cache";

/// A helper's stderr is shown as the AWS SDK shows it, because it says what the operator must do.
const NOTHING_HIDDEN: [&[u8]; 0] = [];

/// The keys of a profile that the SDK reads credentials from before a sign-in and `credential_process`.
const READ_FIRST: [&str; 2] = ["credential_source", "web_identity_token_file"];

/// The keys of a sign-in with SSO or `aws login`, which the SDK reads before `credential_process`. This
/// build's SDK has neither, so the AWS CLI, which made the sign-in, gives its credentials and renews it.
const SIGN_IN: [&str; 6] = [
    "sso_account_id",
    "sso_role_name",
    "sso_session",
    "sso_start_url",
    "sso_region",
    "login_session",
];

/// What the AWS CLI reads for a sign-in where a variable can name another path: the two profile files, the
/// tokens of `aws login`, and the certificates that it trusts.
const NAMED_CLI_FILES: [(&str, &str); 4] = [
    ("AWS_CONFIG_FILE", "~/.aws/config"),
    ("AWS_SHARED_CREDENTIALS_FILE", "~/.aws/credentials"),
    ("AWS_LOGIN_CACHE_DIRECTORY", "~/.aws/login/cache"),
    ("AWS_CA_BUNDLE", "~/.aws"), // no default of its own
];

/// Each other variable that the AWS CLI gets for a sign-in. It takes folders of service addresses, code and
/// sources of credentials from many more, such as `AWS_DATA_PATH`.
const CLI_VARIABLES: [&str; 11] = [
    "HOME",
    "LANG",
    "LC_ALL",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
];

/// The `PATH` of each helper that [`aws_helper_files`] answered for, by its profile and its line; no
/// other helper runs.
static ANSWERED: Mutex<BTreeMap<(String, String), OsString>> = Mutex::new(BTreeMap::new());

/// The AWS profile whose helper gives the `aws://` reference its credentials, with the shell that reads
/// the helper's line and each file that the line names, or `None` when no helper does.
///
/// The helper is the profile's `credential_process`, or the AWS CLI for an SSO or `aws login` sign-in.
/// The files that decide what the CLI does are then among the files.
/// The helper finds a program by name in `folders` alone, and an error about a name that only a folder
/// of `left_out` holds gives the reason beside that folder. This process runs a helper only when a call
/// answered for it, so a helper that the AWS configuration gains later does not start.
pub fn aws_helper_files(
    reference: &Locator,
    folders: &[PathBuf],
    left_out: &[(PathBuf, String)],
) -> crate::Result<Option<(String, Vec<PathBuf>)>> {
    let profile = AwsSource::parse_profile(reference)?;
    let Some((profile, (line, sign_in))) = read_helper(profile.as_deref())? else {
        return Ok(None);
    };
    // a profile's name can look like a path, and names no file there
    let (helper, names) = if sign_in.is_some() {
        ("the AWS CLI sign-in", AWS_CLI)
    } else {
        ("the credential_process", line.as_str())
    };
    let mut files = named_files(names, folders).ok_or_else(|| {
        CredentialError::Credential(format!(
            "Box can't tell which files the credential_process of profile {profile:?} runs, \
             because its line is more than a program with its arguments. It holds shell syntax such as \
             `|`, `>`, `$` or `*`, sets a variable before the program, or names a path below \
             `./`, `../` or `~user`. Put the line in a script, and write the full path of the script \
             there"
        ))
    })?;
    if let Some((name, (folder, reason))) = found_only_in(names, folders, left_out) {
        return Err(CredentialError::Credential(format!(
            "{helper} of profile {profile:?} names {name:?}, which only {} holds. Box \
             leaves that folder out of the `PATH` of the helper, because {reason}. Install {name:?} \
             in a folder of `PATH` that no process of the box can write",
            folder.display()
        )));
    }
    files.push(SHELL.into());
    if sign_in.is_some() {
        files.extend(NAMED_CLI_FILES.map(named_or_default));
    }
    let mut answered = ANSWERED.lock().unwrap_or_else(|poison| poison.into_inner());
    answered.insert((profile.clone(), line), joined(folders));
    Ok(Some((profile, files)))
}

/// The profile whose helper gives `profile` its first credentials, and that helper.
fn read_helper(profile: Option<&str>) -> crate::Result<Option<(String, HelperLine)>> {
    let read = || {
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        // without a profile, keys in the environment answer first, and no helper runs
        let own_keys = EnvironmentVariableCredentialsProvider::new();
        if profile.is_none() && runtime.block_on(own_keys.provide_credentials()).is_ok() {
            return Ok(None);
        }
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
fn helper_of(profiles: &ProfileSet, profile: Option<&str>) -> Option<(String, HelperLine)> {
    let first = profile.unwrap_or_else(|| profiles.selected_profile());
    let mut name = first;
    // as many links as profiles, because the links can form a loop
    for _ in profiles.profiles() {
        let found = profiles.get_profile(name)?;
        // the SDK takes the keys of a source before anything else that it holds
        if name != first && has_keys(found) {
            return None;
        }
        if let (Some(helper), Some(_)) =
            (helper_line(profiles, found), helper_source(found, "helper"))
        {
            return Some((name.to_string(), helper));
        }
        found.get("role_arn")?;
        name = found.get("source_profile")?;
    }
    None
}

/// A helper's line, and the command that signs in where the helper is the AWS CLI.
type HelperLine = (String, Option<&'static str>);

/// The helper that gives `profile` credentials of its own.
fn helper_line(profiles: &ProfileSet, profile: &Profile) -> Option<HelperLine> {
    if !SIGN_IN.iter().any(|key| profile.get(key).is_some()) {
        return Some((profile.get("credential_process")?.to_string(), None));
    }
    let sign_in = sign_in(profiles, profile)?;
    // a CLI that does not know `aws login` goes on to the keys of Boto and the machine's own role, one that
    // the system's Python runs loads code from the home's `site-packages`, and the SDK accepts no name with a
    // character that a shell reads in another way
    let line = format!(
        "BOTO_CONFIG=/dev/null AWS_EC2_METADATA_DISABLED=true PYTHONNOUSERSITE=1 \
         aws configure export-credentials --profile {} --format process --no-cli-auto-prompt",
        profile.name()
    );
    Some((line, Some(sign_in)))
}

/// The command that signs in as `profile`, where the AWS CLI gives the credentials of that sign-in and of
/// nothing else: for a sign-in that lacks a key it goes on to other sources, as it does for a `login`
/// beside another source of the profile, and it assumes the role of a `role_arn`, which is left to the SDK.
fn sign_in(profiles: &ProfileSet, profile: &Profile) -> Option<&'static str> {
    let has = |key: &str| profile.get(key).is_some();
    if has("role_arn") || !cli_reads_as_the_sdk(profile.name(), profile.get("sso_session")) {
        return None;
    }
    if has("sso_account_id") && has("sso_role_name") {
        let held = |key| match profile.get("sso_session") {
            Some(session) => profiles.sso_session(session)?.get(key),
            None => profile.get(key),
        };
        return held("sso_start_url")
            .and(held("sso_region"))
            .and(Some("aws sso login"));
    }
    let is_alone = SIGN_IN.iter().filter(|key| has(key)).count() == 1
        && !has("credential_process")
        && !has_keys(profile);
    (has("login_session") && is_alone).then_some("aws login")
}

/// Whether `profile` holds keys of its own.
fn has_keys(profile: &Profile) -> bool {
    profile.get("aws_access_key_id").is_some() && profile.get("aws_secret_access_key").is_some()
}

/// Whether the AWS CLI reads `profile` and its `session` from the sections that the SDK reads, and no more
/// into them.
fn cli_reads_as_the_sdk(profile: &str, session: Option<&str>) -> bool {
    // the CLI puts the value of a `$NAME` into these paths, and starts from another folder
    if NAMED_CLI_FILES.iter().any(|(variable, _)| {
        std::env::var_os(variable).is_some_and(|path| {
            let path = path.to_string_lossy();
            path.contains('$') || !(path.starts_with('/') || path.starts_with("~/"))
        })
    }) {
        return false;
    }
    let [config, credentials, ..] = NAMED_CLI_FILES.map(|file| {
        section_names(&std::fs::read_to_string(named_or_default(file)).unwrap_or_default())
    });
    // of two, such as `[default]` and `[profile default]`, the CLI and the SDK each take their own
    let is_once = |kind: &str, name: &str| {
        let named = config
            .iter()
            .filter(|section| match section.split_once(' ') {
                Some((prefix, of)) => prefix.starts_with(kind) && of == name,
                None => kind == "profile" && *section == "default" && name == "default",
            });
        named.count() < 2
    };
    let keys = credentials.iter().filter(|section| *section == profile);
    // Python gives the keys of a `[DEFAULT]` section to every other one in the file, and the CLI loads the
    // code that a `[plugins]` section names
    let mut sections = config.iter().chain(&credentials);
    is_once("profile", profile)
        && session.is_none_or(|session| is_once("sso-session", session))
        && keys.count() < 2
        && !sections.any(|section| section == "DEFAULT" || section == "plugins")
}

/// The name of each section of `text`, with its words as Python and a shell split them.
fn section_names(text: &str) -> Vec<String> {
    let names = text.lines().filter_map(|line| {
        let (name, _) = line.trim().strip_prefix('[')?.split_once(']')?;
        let name = name.replace(['"', '\'', '\\'], "");
        Some(name.split_whitespace().collect::<Vec<_>>().join(" "))
    });
    names.collect()
}

/// The path that `variable` names, or `path`, where `~/` is the home as the SDK and the AWS CLI read it.
fn named_or_default((variable, path): (&str, &str)) -> PathBuf {
    let path = std::env::var_os(variable).map_or_else(|| path.into(), PathBuf::from);
    match (path.strip_prefix("~"), std::env::var_os("HOME")) {
        (Ok(below), Some(home)) => Path::new(&home).join(below),
        _ => path,
    }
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
        Some((profile, helper_line(&profiles, profile)?))
    });
    for ((profile, (command, sign_in)), source) in helpers.zip(unused) {
        let Some(lines) = helper_source(profile, &source) else {
            continue;
        };
        sources.push_str(&lines);
        let helper = Helper {
            profile: profile.name().to_string(),
            command,
            sign_in,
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

/// The helper of one profile.
struct Helper {
    profile: String,
    command: String,
    /// The command that signs in again, where the helper is the AWS CLI.
    sign_in: Option<&'static str>,
    timeout: Duration,
}

impl Helper {
    /// The `PATH` that this helper runs with, or `None` when no caller asked for its files.
    fn search_path(&self) -> Option<OsString> {
        let answered = ANSWERED.lock().unwrap_or_else(|poison| poison.into_inner());
        let this = (self.profile.clone(), self.command.clone());
        answered.get(&this).cloned()
    }

    /// Run the helper and read its credentials.
    fn credentials(&self) -> provider::Result {
        let profile = &self.profile;
        let refusal = |reason: String| {
            CredentialsError::provider_error(match self.sign_in {
                None => format!("the credential_process of profile {profile:?} {reason}"),
                Some(sign_in) => format!(
                    "the AWS CLI gives the credentials of profile {profile:?}, and `aws configure \
                     export-credentials` {reason}. If the sign-in ended, run `{sign_in} --profile \
                     {profile}` outside the box and try again"
                ),
            })
        };
        let search_path = self.search_path().ok_or_else(|| {
            let helper = match self.sign_in {
                None => "credential_process",
                Some(_) => "AWS CLI sign-in",
            };
            CredentialsError::provider_error(format!(
                "the {helper} of profile {profile:?} is not the one that the AWS configuration held \
                 when the box started, so it does not run. Start the box again"
            ))
        })?;
        let for_the_cli = |name: &OsStr| {
            let mut named = NAMED_CLI_FILES.iter().map(|(variable, _)| variable);
            named.any(|variable| name == *variable) || CLI_VARIABLES.iter().any(|one| name == *one)
        };
        let environment: Vec<_> = std::env::vars_os()
            .filter(|(name, _)| name != "PATH" && (self.sign_in.is_none() || for_the_cli(name)))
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

/// The `PATH` of the full paths in `folders`, or one that holds no program when there is none.
///
/// A relative or an empty `PATH` would name the folder that the helper changes to.
fn joined(folders: &[PathBuf]) -> OsString {
    std::env::join_paths(folders.iter().filter(|folder| folder.is_absolute()))
        .ok()
        .filter(|folders| !folders.is_empty())
        .unwrap_or_else(|| "/dev/null".into())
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
            sign_in: None,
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
