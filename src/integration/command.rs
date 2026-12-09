use std::path::Path;

use ::laravel::console::{Console, command};

use crate::integration::config::WebPushConfig;
use crate::vapid::VapidKeys;

const PUBLIC: &str = "VAPID_PUBLIC_KEY";
const PRIVATE: &str = "VAPID_PRIVATE_KEY";

/// Generate VAPID keys and write `VAPID_PUBLIC_KEY` and `VAPID_PRIVATE_KEY` into `.env`.
///
/// When keys are already set, the command asks before replacing them, because every stored
/// subscription is bound to the old public key; `--force` replaces them without asking, and a run
/// without a terminal keeps them.
#[command("webpush:vapid")]
pub async fn webpush_vapid(
    /// Display the keys instead of modifying files.
    #[arg(long)]
    show: bool,
    /// Replace keys that are already set without asking.
    #[arg(long)]
    force: bool,
    console: &mut Console,
) -> ::laravel::Result<u8> {
    let keys = VapidKeys::generate()?;

    if show {
        console.line(format!("{PUBLIC}={}", keys.public_key()));
        console.line(format!("{PRIVATE}={}", keys.private_key()));

        return Ok(0);
    }

    let config = ::laravel::config();
    let path = config.app.base_path.join(".env");
    let contents = read_env_file(&path, &config.app.base_path.join(".env.example"))?;
    let configured = config
        .get::<WebPushConfig>()
        .and_then(|section| section.public_key.clone())
        .is_some_and(|key| !key.trim().is_empty());

    if (configured || has_value(&contents, PUBLIC)) && !force {
        let replace = console
            .confirm("VAPID keys are already set. Replace them? Existing push subscriptions will stop working.")
            .default(false)
            .await?;

        if !replace {
            console.warn("The VAPID keys were not changed. Pass --force to replace them.");

            return Ok(1);
        }
    }

    let contents = with_value(&contents, PUBLIC, &keys.public_key());
    let contents = with_value(&contents, PRIVATE, &keys.private_key());

    std::fs::write(&path, contents)
        .map_err(|error| ::laravel::Error::msg(format!("failed to write {}: {error}", path.display())))?;

    console.info("VAPID keys set successfully.");

    Ok(0)
}

fn read_env_file(path: &Path, example: &Path) -> ::laravel::Result<String> {
    let read = |path: &Path| match std::fs::read_to_string(path) {
        Ok(contents) => Ok(Some(contents)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(::laravel::Error::msg(format!(
            "failed to read {}: {error}",
            path.display()
        ))),
    };

    Ok(match read(path)? {
        Some(contents) => contents,
        None => read(example)?.unwrap_or_default(),
    })
}

/// Whether `line` assigns `key`, as in `KEY=value`, `KEY = value` or `export KEY=value`.
fn assigns(line: &str, key: &str) -> bool {
    let line = line.trim_start();
    let line = line.strip_prefix("export ").map_or(line, str::trim_start);

    line.strip_prefix(key)
        .is_some_and(|rest| rest.trim_start().starts_with('='))
}

/// Whether `contents` assigns `key` a non-empty value.
fn has_value(contents: &str, key: &str) -> bool {
    contents.lines().any(|line| {
        assigns(line, key)
            && line
                .split_once('=')
                .is_some_and(|(_, value)| !value.trim().trim_matches(['"', '\'']).is_empty())
    })
}

/// `contents` with every line that assigns `key` replaced by `key=value`, or the line appended.
fn with_value(contents: &str, key: &str, value: &str) -> String {
    let line = format!("{key}={value}");
    let contents = contents.strip_prefix('\u{feff}').unwrap_or(contents);

    if contents.lines().any(|existing| assigns(existing, key)) {
        let mut replaced: String = contents
            .lines()
            .map(|existing| {
                if assigns(existing, key) {
                    line.as_str()
                } else {
                    existing
                }
            })
            .collect::<Vec<_>>()
            .join("\n");

        replaced.push('\n');
        replaced
    } else if contents.is_empty() || contents.ends_with('\n') {
        format!("{contents}{line}\n")
    } else {
        format!("{contents}\n{line}\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_replaced_or_appended() {
        let contents =
            "APP_NAME=Demo\nVAPID_PUBLIC_KEY=old\nexport VAPID_PRIVATE_KEY = secret\nVAPID_PUBLIC_KEY_X=keep";

        assert!(has_value(contents, PUBLIC));
        assert!(!has_value("VAPID_PUBLIC_KEY=\"\"\n", PUBLIC));

        let updated = with_value(contents, PUBLIC, "new");
        let updated = with_value(&updated, PRIVATE, "fresh");

        assert_eq!(
            updated,
            "APP_NAME=Demo\nVAPID_PUBLIC_KEY=new\nVAPID_PRIVATE_KEY=fresh\nVAPID_PUBLIC_KEY_X=keep\n"
        );
        assert_eq!(with_value("A=1", PUBLIC, "k"), "A=1\nVAPID_PUBLIC_KEY=k\n");
        assert_eq!(with_value("", PUBLIC, "k"), "VAPID_PUBLIC_KEY=k\n");
    }
}
