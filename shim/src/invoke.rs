//! Invoke a host command from inside a sandbox.
//!
//! The generated command shims exec this with the command's declared argument
//! names, so all parsing happens here rather than in shell script.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};

use heel_shim::{IpcClient, TcpIpcEndpoint};
use serde_json::Value;

use crate::args::IpcArgs;
use crate::error::{CliError, CliResult};

/// Environment variable carrying the sandbox's IPC socket path.
const ENDPOINT_VAR: &str = "HEEL_IPC_ENDPOINT";

/// Send the request and print whatever the handler returned.
pub fn execute(args: IpcArgs) -> CliResult<()> {
    let endpoint = std::env::var_os(ENDPOINT_VAR).ok_or(CliError::MissingIpcEndpoint)?;
    let params = rmp_serde::to_vec_named(&build_params(&args, read_stdin)?)?;
    let payload = match endpoint
        .to_str()
        .filter(|value| value.starts_with("tcp://"))
    {
        Some(value) => {
            let peer =
                futures_lite::future::block_on(TcpIpcEndpoint::resolve(value, args.timeout))?;
            IpcClient::connect_tcp(peer.address(), peer.timeout())?
                .call_raw(&args.command, &params)?
        }
        None => IpcClient::connect(&endpoint)?.call_raw(&args.command, &params)?,
    };
    let rendered = render(&payload)?;
    if !rendered.is_empty() {
        write_rendered(&mut io::stdout().lock(), &rendered)?;
    }
    Ok(())
}

/// Turn command-line arguments into the named parameters the handler expects.
///
/// Leading bare words fill the declared positional names in order; the rest are
/// `--name value` pairs, where a flag with no value is `true`.
fn build_params(
    args: &IpcArgs,
    stdin: impl FnOnce() -> CliResult<String>,
) -> CliResult<BTreeMap<String, Value>> {
    let mut params = BTreeMap::new();

    // Raw-args commands own their own parser on the host side; the words are
    // delivered untouched for it to interpret.
    if args.raw_args {
        if let Some(name) = &args.stdin_arg
            && !asks_for_help(&args.args)
        {
            if args.stdin_explicit {
                let (forwarded, wants_stdin) = extract_explicit_stdin(&args.args, name);
                params.insert(
                    "args".to_string(),
                    Value::Array(forwarded.into_iter().map(Value::String).collect()),
                );
                if wants_stdin {
                    let content = stdin()?;
                    params.insert(name.clone(), Value::String(content));
                }
                return Ok(params);
            }
            let content = stdin()?;
            if !content.is_empty() {
                params.insert(name.clone(), Value::String(content));
            }
        }
        params.insert(
            "args".to_string(),
            Value::Array(
                args.args
                    .iter()
                    .map(|word| Value::String(word.clone()))
                    .collect(),
            ),
        );
        return Ok(params);
    }

    let mut positional = args.positional.iter();
    let mut rest = args.args.iter().peekable();
    let mut explicit_stdin_requested = false;
    let stdin_name = args.stdin_arg.as_deref();

    // Positional values must come first, so stop at the first flag.
    while let Some(value) = rest.peek() {
        if args.stdin_explicit && *value == "-" && !explicit_stdin_requested {
            explicit_stdin_requested = true;
            rest.next();
            continue;
        }
        if value.starts_with('-') {
            break;
        }
        let Some(name) = positional.next() else {
            return Err(CliError::UnexpectedPositional {
                command: args.command.clone(),
                value: (*value).clone(),
            });
        };
        params.insert(name.clone(), Value::String((*value).clone()));
        rest.next();
    }

    while let Some(flag) = rest.next() {
        if args.stdin_explicit && flag == "-" && !explicit_stdin_requested {
            explicit_stdin_requested = true;
            continue;
        }
        let Some(name) = flag.strip_prefix("--").filter(|name| !name.is_empty()) else {
            return Err(CliError::UnexpectedArgument {
                command: args.command.clone(),
                value: flag.clone(),
            });
        };

        // `--name=value` and `--name value` are both accepted; a flag followed
        // by another flag or nothing at all is a boolean.
        if let Some((name, value)) = name.split_once('=') {
            if args.stdin_explicit
                && !explicit_stdin_requested
                && value == "-"
                && stdin_name.is_some_and(|declared| flag_matches_arg(name, declared))
            {
                explicit_stdin_requested = true;
                continue;
            }
            params.insert(name.to_string(), Value::String(value.to_string()));
            continue;
        }

        if args.stdin_explicit
            && !explicit_stdin_requested
            && stdin_name.is_some_and(|declared| flag_matches_arg(name, declared))
            && rest.peek().is_some_and(|next| *next == "-")
        {
            rest.next();
            explicit_stdin_requested = true;
            continue;
        }

        let takes_value = rest.peek().is_some_and(|next| !next.starts_with('-'));
        let value = match takes_value.then(|| rest.next()).flatten() {
            Some(value) => Value::String(value.clone()),
            None => Value::Bool(true),
        };
        params.insert(name.to_string(), value);
    }

    // Reading standard input would block a `--help` invocation whose caller
    // leaves the pipe open, and help never needs the piped data anyway.
    if let Some(name) = &args.stdin_arg
        && !params.contains_key(name)
        && !asks_for_help(&args.args)
    {
        if args.stdin_explicit {
            if explicit_stdin_requested {
                let content = stdin()?;
                params.insert(name.clone(), Value::String(content));
            }
        } else {
            let content = stdin()?;
            if !content.is_empty() {
                params.insert(name.clone(), Value::String(content));
            }
        }
    }

    Ok(params)
}

/// Whether `flag` (already stripped of `--`) names `declared`, treating `-` and `_`
/// equivalently so `--prompt-body` matches `prompt_body`.
fn flag_matches_arg(flag: &str, declared: &str) -> bool {
    flag == declared
        || (flag.len() == declared.len()
            && flag
                .bytes()
                .zip(declared.bytes())
                .all(|(a, b)| a == b || (matches!(a, b'-' | b'_') && matches!(b, b'-' | b'_'))))
}

/// Strip the first explicit `-` placeholder (bare `-`, `--<name> -`, or `--<name>=-`)
/// before `--`, returning the remaining words and whether stdin was requested.
fn extract_explicit_stdin(raw_args: &[String], name: &str) -> (Vec<String>, bool) {
    let mut forwarded = Vec::with_capacity(raw_args.len());
    let mut wants_stdin = false;
    let mut i = 0;

    while i < raw_args.len() {
        let word = &raw_args[i];
        if word == "--" {
            forwarded.extend(raw_args[i..].iter().cloned());
            break;
        }
        if !wants_stdin {
            if word == "-" {
                wants_stdin = true;
                i += 1;
                continue;
            }
            if let Some(flag) = word.strip_prefix("--") {
                if let Some((flag_name, value)) = flag.split_once('=')
                    && value == "-"
                    && flag_matches_arg(flag_name, name)
                {
                    wants_stdin = true;
                    i += 1;
                    continue;
                }
                if flag_matches_arg(flag, name)
                    && raw_args.get(i + 1).is_some_and(|next| next == "-")
                {
                    wants_stdin = true;
                    i += 2;
                    continue;
                }
            }
        }
        forwarded.push(word.clone());
        i += 1;
    }

    (forwarded, wants_stdin)
}

/// Whether the invocation is asking for help rather than doing work.
fn asks_for_help(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--help" || arg == "-h")
}

/// Read piped standard input, if any.
fn read_stdin() -> CliResult<String> {
    // A terminal means nothing was piped in, and reading would just hang.
    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Ok(String::new());
    }

    let mut content = String::new();
    std::io::stdin().read_to_string(&mut content)?;
    Ok(content)
}

/// Write the rendered response followed by a newline.
///
/// A reader that exits before taking the whole response (`... | head`) has
/// nobody left to deliver to, so a broken pipe ends the write like the
/// default SIGPIPE disposition instead of failing the command.
fn write_rendered(out: &mut impl Write, rendered: &str) -> CliResult<()> {
    match writeln!(out, "{rendered}").and_then(|()| out.flush()) {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => Ok(result?),
    }
}

/// Render a MessagePack payload for a terminal.
///
/// A string response is printed as-is; anything else is printed as JSON.
fn render(payload: &[u8]) -> CliResult<String> {
    let value: Value = rmp_serde::from_slice(payload)?;
    Ok(match value {
        Value::Null => String::new(),
        Value::String(text) => text,
        other => serde_json::to_string_pretty(&other)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer whose reader has already gone away.
    struct ClosedPipe;

    impl Write for ClosedPipe {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn write_rendered_appends_a_newline() {
        let mut out = Vec::new();
        write_rendered(&mut out, "hello").expect("write to a buffer");
        assert_eq!(out, b"hello\n");
    }

    #[test]
    fn write_rendered_ends_quietly_when_the_reader_is_gone() {
        write_rendered(&mut ClosedPipe, "hello").expect("a broken pipe is not a failure");
    }

    fn args(command: &str, positional: &[&str], stdin_arg: Option<&str>, rest: &[&str]) -> IpcArgs {
        IpcArgs {
            timeout: std::time::Duration::from_secs(30),
            command: command.to_string(),
            positional: positional.iter().map(|s| s.to_string()).collect(),
            raw_args: false,
            stdin_arg: stdin_arg.map(str::to_string),
            stdin_explicit: false,
            args: rest.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn no_stdin() -> CliResult<String> {
        Ok(String::new())
    }

    #[test]
    fn positional_values_fill_declared_names_in_order() {
        let params = build_params(
            &args("run", &["subagent", "prompt"], None, &["research", "do it"]),
            no_stdin,
        )
        .expect("builds");

        assert_eq!(params["subagent"], Value::String("research".into()));
        assert_eq!(params["prompt"], Value::String("do it".into()));
    }

    #[test]
    fn missing_positional_values_are_omitted_rather_than_blank() {
        // A declared name with nothing to fill it must not become an empty
        // string, which the handler could not distinguish from a real value.
        let params =
            build_params(&args("run", &["a", "b"], None, &["only"]), no_stdin).expect("builds");

        assert_eq!(params["a"], Value::String("only".into()));
        assert!(!params.contains_key("b"));
    }

    #[test]
    fn named_flags_are_parsed_in_both_forms() {
        let params = build_params(
            &args("q", &[], None, &["--limit", "3", "--format=json"]),
            no_stdin,
        )
        .expect("builds");

        assert_eq!(params["limit"], Value::String("3".into()));
        assert_eq!(params["format"], Value::String("json".into()));
    }

    #[test]
    fn valueless_flags_are_booleans() {
        let params = build_params(
            &args("q", &[], None, &["--verbose", "--limit", "3"]),
            no_stdin,
        )
        .expect("builds");

        assert_eq!(params["verbose"], Value::Bool(true));
        assert_eq!(params["limit"], Value::String("3".into()));
    }

    #[test]
    fn stdin_fills_the_declared_argument() {
        let params = build_params(&args("sum", &["prompt"], Some("input"), &["brief"]), || {
            Ok("piped text".to_string())
        })
        .expect("builds");

        assert_eq!(params["prompt"], Value::String("brief".into()));
        assert_eq!(params["input"], Value::String("piped text".into()));
    }

    #[test]
    fn help_never_reads_stdin() {
        // Reading here would hang whenever the caller keeps the pipe open,
        // which is the normal case for agent-driven shells.
        let params = build_params(&args("sum", &[], Some("input"), &["--help"]), || {
            panic!("stdin must not be read for --help")
        })
        .expect("builds");

        assert_eq!(params["help"], Value::Bool(true));
        assert!(!params.contains_key("input"));
    }

    #[test]
    fn flags_containing_h_are_not_mistaken_for_help() {
        let mut read = false;
        let params = build_params(
            &args("sum", &[], Some("input"), &["--host", "example"]),
            || {
                read = true;
                Ok("piped".to_string())
            },
        )
        .expect("builds");

        assert_eq!(params["host"], Value::String("example".into()));
        assert_eq!(params["input"], Value::String("piped".into()));
    }

    #[test]
    fn explicit_values_beat_piped_input() {
        let params = build_params(
            &args("sum", &[], Some("input"), &["--input", "explicit"]),
            || panic!("stdin must not override an explicit value"),
        )
        .expect("builds");

        assert_eq!(params["input"], Value::String("explicit".into()));
    }

    #[test]
    fn raw_args_deliver_every_word_verbatim() {
        let mut invocation = args(
            "browser",
            &[],
            None,
            &["read", "https://x", "--detail", "full"],
        );
        invocation.raw_args = true;

        let params = build_params(&invocation, no_stdin).expect("builds");

        assert_eq!(
            params["args"],
            Value::Array(vec![
                Value::String("read".into()),
                Value::String("https://x".into()),
                Value::String("--detail".into()),
                Value::String("full".into()),
            ])
        );
    }

    #[test]
    fn raw_args_still_bind_piped_stdin_to_the_declared_name() {
        let mut invocation = args("sum", &[], Some("input"), &["brief"]);
        invocation.raw_args = true;

        let params = build_params(&invocation, || Ok("piped text".to_string())).expect("builds");

        assert_eq!(
            params["args"],
            Value::Array(vec![Value::String("brief".into())])
        );
        assert_eq!(params["input"], Value::String("piped text".into()));
    }

    fn explicit_raw(stdin_arg: &str, rest: &[&str]) -> IpcArgs {
        let mut invocation = args("subagent", &[], Some(stdin_arg), rest);
        invocation.raw_args = true;
        invocation.stdin_explicit = true;
        invocation
    }

    #[test]
    fn raw_args_explicit_stdin_reads_on_bare_dash_and_after_flags() {
        let params = build_params(&explicit_raw("prompt", &["general", "-"]), || {
            Ok("brief text".to_string())
        })
        .expect("builds");
        assert_eq!(
            params["args"],
            Value::Array(vec![Value::String("general".into())])
        );
        assert_eq!(params["prompt"], Value::String("brief text".into()));

        let params = build_params(&explicit_raw("prompt", &["--async", "-"]), || {
            Ok("steered".to_string())
        })
        .expect("builds");
        assert_eq!(
            params["args"],
            Value::Array(vec![Value::String("--async".into())])
        );
        assert_eq!(params["prompt"], Value::String("steered".into()));
    }

    #[test]
    fn raw_args_explicit_stdin_accepts_named_flag_dash_forms() {
        for rest in [
            &["general", "--prompt-body", "-"][..],
            &["general", "--prompt_body", "-"][..],
            &["general", "--prompt-body=-"][..],
            &["general", "--prompt_body=-"][..],
        ] {
            let params = build_params(&explicit_raw("prompt_body", rest), || {
                Ok("from stdin".to_string())
            })
            .expect("builds");
            assert_eq!(
                params["args"],
                Value::Array(vec![Value::String("general".into())]),
                "{rest:?}"
            );
            assert_eq!(
                params["prompt_body"],
                Value::String("from stdin".into()),
                "{rest:?}"
            );
        }
    }

    #[test]
    fn raw_args_explicit_stdin_preserves_empty_stdin() {
        let params =
            build_params(&explicit_raw("prompt", &["general", "-"]), no_stdin).expect("builds");
        assert_eq!(
            params["args"],
            Value::Array(vec![Value::String("general".into())])
        );
        assert_eq!(params["prompt"], Value::String(String::new()));
    }

    #[test]
    fn raw_args_explicit_stdin_never_reads_without_dash_or_after_terminator_or_help() {
        let inline = build_params(
            &explicit_raw("prompt", &["general", "inline brief"]),
            || panic!("stdin must not be read without `-`"),
        )
        .expect("builds");
        assert_eq!(
            inline["args"],
            Value::Array(vec![
                Value::String("general".into()),
                Value::String("inline brief".into()),
            ])
        );
        assert!(!inline.contains_key("prompt"));

        let literal_dash = build_params(&explicit_raw("prompt", &["general", "--", "-"]), || {
            panic!("stdin must not be read for `-` after `--`")
        })
        .expect("builds");
        assert_eq!(
            literal_dash["args"],
            Value::Array(vec![
                Value::String("general".into()),
                Value::String("--".into()),
                Value::String("-".into()),
            ])
        );
        assert!(!literal_dash.contains_key("prompt"));

        let help = build_params(&explicit_raw("prompt", &["general", "-", "--help"]), || {
            panic!("stdin must not be read when help is requested")
        })
        .expect("builds");
        assert!(!help.contains_key("prompt"));
    }

    #[test]
    fn raw_args_explicit_stdin_only_consumes_first_dash() {
        let params = build_params(&explicit_raw("prompt", &["general", "-", "-"]), || {
            Ok("brief".to_string())
        })
        .expect("builds");
        assert_eq!(
            params["args"],
            Value::Array(vec![
                Value::String("general".into()),
                Value::String("-".into()),
            ])
        );
        assert_eq!(params["prompt"], Value::String("brief".into()));
    }

    #[test]
    fn undeclared_positional_values_are_rejected() {
        let error = build_params(&args("q", &[], None, &["stray"]), no_stdin).expect_err("fails");
        assert!(matches!(error, CliError::UnexpectedPositional { .. }));
    }

    #[test]
    fn single_dash_arguments_are_rejected() {
        let error = build_params(&args("q", &[], None, &["-x"]), no_stdin).expect_err("fails");
        assert!(matches!(error, CliError::UnexpectedArgument { .. }));
    }

    #[test]
    fn responses_render_by_shape() {
        let text = rmp_serde::to_vec_named(&"plain output").unwrap();
        assert_eq!(render(&text).unwrap(), "plain output");

        let structured = rmp_serde::to_vec_named(&serde_json::json!({ "items": [1, 2] })).unwrap();
        assert_eq!(
            render(&structured).unwrap(),
            "{\n  \"items\": [\n    1,\n    2\n  ]\n}"
        );

        let empty = rmp_serde::to_vec_named(&Option::<()>::None).unwrap();
        assert_eq!(render(&empty).unwrap(), "");
    }
}
