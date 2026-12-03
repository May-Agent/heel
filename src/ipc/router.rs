//! Dispatch of IPC requests to registered command handlers.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use heel_shim::{CommandMeta, IpcError};

use crate::ipc::command::{IpcCommand, IpcContext};

/// A registered handler, erased so that commands of different types can share
/// one dispatch table.
type ErasedHandler = Arc<
    dyn Fn(IpcContext, Vec<u8>) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, IpcError>> + Send>>
        + Send
        + Sync,
>;

/// Whether a name is usable as a command or argument name.
///
/// Names become file names and command-line flags, so they are restricted to a
/// shape that needs no quoting anywhere it is used.
fn is_valid_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
}

fn check_identifier(kind: &str, value: &str) -> Result<(), String> {
    if is_valid_identifier(value) {
        Ok(())
    } else {
        Err(format!(
            "invalid IPC {kind} '{value}': expected [A-Za-z][A-Za-z0-9_-]*"
        ))
    }
}

/// Check that `name` and `meta` describe a command a shim can be written for.
fn check_command(name: &str, meta: &CommandMeta) -> Result<(), String> {
    check_identifier("command name", name)?;
    if name == "heel-shim" {
        return Err("heel-shim is reserved for the shim executable".to_owned());
    }
    for arg in meta.positional_args.iter() {
        check_identifier("positional argument name", arg)?;
    }
    if let Some(arg) = &meta.stdin_arg {
        check_identifier("stdin argument name", arg)?;
    } else if meta.stdin_explicit {
        return Err(format!(
            "IPC command '{name}' cannot set stdin_explicit without stdin_arg"
        ));
    }
    if meta.raw_args && !meta.positional_args.is_empty() {
        return Err(format!(
            "IPC command '{name}' cannot declare positional arguments with raw_args"
        ));
    }
    Ok(())
}

/// The commands a router serves, each with how its arguments may be written.
///
/// A sandbox's command shims are written from this. It serializes as a map
/// from command name to [`CommandMeta`], so a process that serves a router can
/// hand its commands to a `heel` running elsewhere — `heel shims` inside a
/// container, with the `shim` feature — as one value. Deserializing checks every name and argument the
/// way [`IpcRouter::register`] does, so a value of this type always describes
/// shims that can be written.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[serde(transparent)]
pub struct IpcCommands(BTreeMap<Cow<'static, str>, CommandMeta>);

impl IpcCommands {
    /// The commands and how their arguments may be written, by name.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&str, &CommandMeta)> {
        self.0.iter().map(|(name, meta)| (name.as_ref(), meta))
    }
}

impl<'de> serde::Deserialize<'de> for IpcCommands {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let commands = BTreeMap::<String, CommandMeta>::deserialize(deserializer)?;
        for (name, meta) in &commands {
            check_command(name, meta).map_err(serde::de::Error::custom)?;
        }
        Ok(Self(
            commands
                .into_iter()
                .map(|(name, meta)| (Cow::Owned(name), meta))
                .collect(),
        ))
    }
}

/// Routes IPC requests to registered [`IpcCommand`] handlers.
///
/// Registration is type-safe; dispatch is by name.
#[derive(Default)]
pub struct IpcRouter {
    handlers: BTreeMap<Cow<'static, str>, ErasedHandler>,
    commands: IpcCommands,
}

impl IpcRouter {
    /// Create an empty router.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a command.
    ///
    /// The command value is shared across requests, so handler state is set up
    /// once rather than rebuilt per call.
    ///
    /// # Panics
    ///
    /// Panics if the command's name or any of its argument names is not a valid
    /// identifier, or if the name is already registered. Both are mistakes in
    /// the program rather than runtime conditions, and both would otherwise
    /// produce a broken wrapper script inside the sandbox.
    pub fn register<C: IpcCommand>(mut self, command: C) -> Self {
        let name = command.name();
        let (stdin_arg, stdin_explicit) = match command.stdin_arg() {
            Some(spec) => {
                let (arg, explicit) = spec.into_parts();
                (Some(arg), explicit)
            }
            None => (None, false),
        };
        let meta = CommandMeta {
            positional_args: command.positional_args(),
            stdin_arg,
            stdin_explicit,
            raw_args: command.raw_args(),
        };
        if let Err(message) = check_command(&name, &meta) {
            panic!("{message}");
        }
        assert!(
            !self.handlers.contains_key(&name),
            "IPC command '{name}' is already registered"
        );

        let command = Arc::new(command);
        let handler: ErasedHandler = Arc::new(move |context: IpcContext, params: Vec<u8>| {
            let command = Arc::clone(&command);
            Box::pin(async move {
                let args = rmp_serde::from_slice::<C::Args>(&params)?;
                let response = command.handle(args, context).await?;
                Ok(rmp_serde::to_vec_named(&response)?)
            })
        });

        self.commands.0.insert(name.clone(), meta);
        self.handlers.insert(name, handler);
        self
    }

    /// Dispatch one request. Called by the IPC server.
    pub async fn handle(
        &self,
        method: &str,
        context: IpcContext,
        params: Vec<u8>,
    ) -> Result<Vec<u8>, IpcError> {
        let handler = self
            .handlers
            .get(method)
            .ok_or_else(|| IpcError::UnknownMethod(method.to_string()))?;

        handler(context, params).await
    }

    /// The registered commands and how their arguments may be written.
    pub fn methods(&self) -> impl Iterator<Item = (&str, &CommandMeta)> {
        self.commands.iter()
    }

    /// The registered commands, as the value their shims are written from.
    pub fn commands(&self) -> &IpcCommands {
        &self.commands
    }
}

impl std::fmt::Debug for IpcRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcRouter")
            .field("commands", &self.commands.0.keys().collect::<Vec<_>>())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::NoArgs;
    use serde::{Deserialize, Serialize};

    struct Doubler;

    #[derive(Deserialize)]
    struct DoublerArgs {
        value: i32,
    }

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct DoublerResponse {
        doubled: i32,
    }

    impl IpcCommand for Doubler {
        fn name(&self) -> Cow<'static, str> {
            "double".into()
        }
        fn positional_args(&self) -> Cow<'static, [Cow<'static, str>]> {
            Cow::Borrowed(&[Cow::Borrowed("value")])
        }

        type Args = DoublerArgs;
        type Response = DoublerResponse;

        async fn handle(
            &self,
            args: DoublerArgs,
            _context: IpcContext,
        ) -> Result<DoublerResponse, IpcError> {
            Ok(DoublerResponse {
                doubled: args.value * 2,
            })
        }
    }

    /// A command whose handler keeps state across requests.
    struct Counter {
        greeting: String,
    }

    #[derive(Deserialize)]
    struct CounterArgs {
        name: String,
    }

    impl IpcCommand for Counter {
        fn name(&self) -> Cow<'static, str> {
            "greet".into()
        }

        type Args = CounterArgs;
        type Response = String;

        async fn handle(
            &self,
            args: CounterArgs,
            _context: IpcContext,
        ) -> Result<String, IpcError> {
            Ok(format!("{}, {}!", self.greeting, args.name))
        }
    }

    #[test]
    fn dispatches_to_the_registered_handler() {
        smol::block_on(async {
            let router = IpcRouter::new().register(Doubler);
            let params = rmp_serde::to_vec_named(&serde_json::json!({ "value": 21 })).unwrap();

            let response = router
                .handle("double", IpcContext::new("/"), params)
                .await
                .unwrap();
            let response: DoublerResponse = rmp_serde::from_slice(&response).unwrap();

            assert_eq!(response, DoublerResponse { doubled: 42 });
        });
    }

    /// A command whose words go to the host-side parser untouched.
    struct Tool;

    #[derive(Deserialize)]
    struct ToolArgs {
        args: Vec<String>,
    }

    impl IpcCommand for Tool {
        fn name(&self) -> Cow<'static, str> {
            "tool".into()
        }

        fn raw_args(&self) -> bool {
            true
        }

        type Args = ToolArgs;
        type Response = Vec<String>;

        async fn handle(
            &self,
            args: ToolArgs,
            _context: IpcContext,
        ) -> Result<Vec<String>, IpcError> {
            Ok(args.args)
        }
    }

    #[test]
    fn raw_args_commands_receive_argv_verbatim() {
        smol::block_on(async {
            let router = IpcRouter::new().register(Tool);
            let params = rmp_serde::to_vec_named(
                &serde_json::json!({ "args": ["open", "--detail", "full"] }),
            )
            .unwrap();

            let response = router
                .handle("tool", IpcContext::new("/"), params)
                .await
                .unwrap();
            let response: Vec<String> = rmp_serde::from_slice(&response).unwrap();

            assert_eq!(response, ["open", "--detail", "full"]);
            assert!(router.methods().next().unwrap().1.raw_args);
        });
    }

    /// A command that opts into raw argv may not also declare positionals.
    struct BothBindings;

    impl IpcCommand for BothBindings {
        fn name(&self) -> Cow<'static, str> {
            "both".into()
        }
        fn positional_args(&self) -> Cow<'static, [Cow<'static, str>]> {
            Cow::Borrowed(&[Cow::Borrowed("query")])
        }
        fn raw_args(&self) -> bool {
            true
        }

        type Args = NoArgs;
        type Response = ();

        async fn handle(&self, _args: NoArgs, _context: IpcContext) -> Result<(), IpcError> {
            Ok(())
        }
    }

    #[test]
    #[should_panic(expected = "cannot declare positional arguments with raw_args")]
    fn raw_args_rejects_declared_positionals() {
        let _ = IpcRouter::new().register(BothBindings);
    }

    #[test]
    fn handler_state_is_shared_across_requests() {
        smol::block_on(async {
            let router = IpcRouter::new().register(Counter {
                greeting: "Hello".to_string(),
            });

            for name in ["ada", "grace"] {
                let params = rmp_serde::to_vec_named(&serde_json::json!({ "name": name })).unwrap();
                let response = router
                    .handle("greet", IpcContext::new("/"), params)
                    .await
                    .unwrap();
                let response: String = rmp_serde::from_slice(&response).unwrap();
                assert_eq!(response, format!("Hello, {name}!"));
            }
        });
    }

    #[test]
    fn unknown_methods_are_reported() {
        smol::block_on(async {
            let router = IpcRouter::new();
            let result = router
                .handle("unknown", IpcContext::new("/"), Vec::new())
                .await;
            assert!(matches!(result, Err(IpcError::UnknownMethod(_))));
        });
    }

    #[test]
    fn malformed_arguments_are_reported() {
        smol::block_on(async {
            let router = IpcRouter::new().register(Doubler);
            let params = rmp_serde::to_vec_named(&serde_json::json!({ "wrong": 1 })).unwrap();
            let result = router.handle("double", IpcContext::new("/"), params).await;
            assert!(matches!(result, Err(IpcError::Deserialization(_))));
        });
    }

    #[test]
    fn metadata_comes_from_the_command_type() {
        let router = IpcRouter::new().register(Doubler);
        let methods: Vec<_> = router.methods().collect();
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].0, "double");
        assert_eq!(
            methods[0].1.positional_args.as_ref(),
            &[Cow::Borrowed("value")]
        );
        assert_eq!(methods[0].1.stdin_arg, None);
    }

    struct BadName;

    impl IpcCommand for BadName {
        fn name(&self) -> Cow<'static, str> {
            "bad/name".into()
        }

        type Args = NoArgs;
        type Response = ();

        async fn handle(&self, _args: NoArgs, _context: IpcContext) -> Result<(), IpcError> {
            Ok(())
        }
    }

    #[test]
    #[should_panic(expected = "invalid IPC command name")]
    fn invalid_command_names_are_rejected() {
        let _ = IpcRouter::new().register(BadName);
    }

    #[test]
    #[should_panic(expected = "already registered")]
    fn duplicate_registration_is_rejected() {
        let _ = IpcRouter::new().register(Doubler).register(Doubler);
    }

    #[test]
    fn commands_survive_serialization() {
        let router = IpcRouter::new().register(Doubler).register(Tool);
        let text = serde_json::to_string(router.commands()).unwrap();
        let commands: IpcCommands = serde_json::from_str(&text).unwrap();
        assert_eq!(&commands, router.commands());
    }

    #[test]
    fn deserialized_commands_are_checked_like_registered_ones() {
        for (text, expected) in [
            (
                r#"{"bad/name":{"positional_args":[],"stdin_arg":null}}"#,
                "invalid IPC command name 'bad/name'",
            ),
            (
                r#"{"heel-shim":{"positional_args":[],"stdin_arg":null}}"#,
                "heel-shim is reserved for the shim executable",
            ),
            (
                r#"{"search":{"positional_args":["$(id)"],"stdin_arg":null}}"#,
                "invalid IPC positional argument name '$(id)'",
            ),
            (
                r#"{"search":{"positional_args":[],"stdin_arg":"a b"}}"#,
                "invalid IPC stdin argument name 'a b'",
            ),
            (
                r#"{"both":{"positional_args":["query"],"stdin_arg":null,"raw_args":true}}"#,
                "cannot declare positional arguments with raw_args",
            ),
            (
                r#"{"dangling":{"positional_args":[],"stdin_arg":null,"stdin_explicit":true}}"#,
                "cannot set stdin_explicit without stdin_arg",
            ),
        ] {
            let error = serde_json::from_str::<IpcCommands>(text).unwrap_err();
            assert!(
                error.to_string().contains(expected),
                "{text}: unexpected error {error}"
            );
        }
    }
}
