//! The trait host-side IPC commands implement.

use std::borrow::Cow;
use std::future::Future;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::ipc::IpcError;

/// Arguments for a command that takes none.
///
/// The wire format is always a map of named arguments, so a command without
/// arguments still needs a type to decode that map into. Passing an argument to
/// such a command is an error rather than something silently ignored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoArgs {}

/// Facts about one request that are not part of its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcContext {
    working_dir: PathBuf,
}

impl IpcContext {
    /// A context for a caller whose working directory is `working_dir`.
    pub fn new(working_dir: impl Into<PathBuf>) -> Self {
        Self {
            working_dir: working_dir.into(),
        }
    }

    /// The working directory of the calling process when it made the request.
    ///
    /// It is the caller's own view of the path: a relative argument such as
    /// `./brief.md` resolves against it, so a command invoked after `cd` sees
    /// the directory the shell changed to.
    pub fn working_dir(&self) -> &Path {
        &self.working_dir
    }
}

/// How an IPC command reads standard input into a named argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StdinArg {
    /// Read piped standard input whenever stdin is not a terminal (and the
    /// invocation is not asking for help).
    Piped(Cow<'static, str>),
    /// Read standard input only when `-` is passed explicitly (`-`,
    /// `--<name> -`, or `--<name>=-`) before `--`.
    Explicit(Cow<'static, str>),
}

impl StdinArg {
    /// Declare an argument filled whenever standard input is piped.
    pub fn piped(name: impl Into<Cow<'static, str>>) -> Self {
        Self::Piped(name.into())
    }

    /// Declare an argument filled from standard input only when `-` is passed.
    pub fn explicit(name: impl Into<Cow<'static, str>>) -> Self {
        Self::Explicit(name.into())
    }

    /// The declared argument name.
    pub fn name(&self) -> &str {
        match self {
            Self::Piped(name) | Self::Explicit(name) => name.as_ref(),
        }
    }

    /// Consume into the declared argument name and whether `-` is required.
    pub(crate) fn into_parts(self) -> (Cow<'static, str>, bool) {
        match self {
            Self::Piped(name) => (name, false),
            Self::Explicit(name) => (name, true),
        }
    }
}

/// A command a sandboxed process can invoke on the host.
///
/// The command value itself holds whatever state the handler needs (API
/// clients, registries, configuration); the per-request data arrives as a
/// separate, typed [`IpcCommand::Args`]. Keeping the two apart means the router
/// never has to clone handler state, and implementations never have to write
/// deserialization glue.
///
/// # Example
///
/// ```rust,ignore
/// use serde::Deserialize;
/// use heel::ipc::{IpcCommand, IpcContext, IpcError};
///
/// struct Search {
///     client: SearchClient,
/// }
///
/// #[derive(Deserialize)]
/// struct SearchArgs {
///     query: String,
/// }
///
/// impl IpcCommand for Search {
///     fn name(&self) -> Cow<'static, str> {
///         "search".into()
///     }
///
///     // Enables `search "rust"` in the sandbox, mapped to `--query rust`.
///     fn positional_args(&self) -> Cow<'static, [Cow<'static, str>]> {
///         Cow::Borrowed(&[Cow::Borrowed("query")])
///     }
///
///     type Args = SearchArgs;
///     type Response = Vec<String>;
///
///     async fn handle(
///         &self,
///         args: SearchArgs,
///         context: IpcContext,
///     ) -> Result<Self::Response, IpcError> {
///         let scope = context.working_dir();
///         self.client.search(&args.query, scope).await.map_err(IpcError::remote)
///     }
/// }
/// ```
pub trait IpcCommand: Send + Sync + 'static {
    /// The name sandboxed processes invoke.
    ///
    /// This is also the file name of the generated wrapper script, so it must
    /// match `[A-Za-z][A-Za-z0-9_-]*`.
    ///
    /// Taken from the value rather than the type so that one command type can
    /// serve many names: a host exposing tools it discovered at runtime cannot
    /// know them at compile time. Return a `Cow::Borrowed` for a fixed name and
    /// nothing is allocated.
    fn name(&self) -> Cow<'static, str>;

    /// Names for arguments that may be passed positionally.
    ///
    /// `["query"]` lets `search "foo"` stand in for `search --query foo`;
    /// `["subagent", "prompt"]` maps `run a "b"` to `--subagent a --prompt b`.
    fn positional_args(&self) -> Cow<'static, [Cow<'static, str>]> {
        Cow::Borrowed(&[])
    }

    /// Whether the invocation's arguments reach the handler verbatim.
    ///
    /// Declared names bind words to `Args` fields on the client side, which
    /// only works when the command line's shape is fixed here. A command whose
    /// arguments are defined by a schema on the host — subcommands, per-variant
    /// fields, anything the client cannot know — returns `true`: the generated
    /// shim forwards every word untouched, `heel ipc` delivers them in
    /// `params["args"]`, and the host-side parser interprets them. `Args` is
    /// then a map or a struct with an `args` field, not a declaration the
    /// client can pre-bind. Declaring positional arguments alongside raw
    /// arguments is a registration error.
    fn raw_args(&self) -> bool {
        false
    }

    /// How the command receives standard input, if at all.
    ///
    /// With `Some(StdinArg::piped("input"))`, `cat file | summarize "brief"`
    /// arrives as `--input <file contents> --prompt brief`. With
    /// `Some(StdinArg::explicit("prompt"))`, standard input is read only when
    /// `-` (or `--prompt -` / `--prompt=-`) is passed before `--`, so inline
    /// calls and other subcommands never block on an open stdin pipe. Standard
    /// input is never read when the invocation asks for help.
    fn stdin_arg(&self) -> Option<StdinArg> {
        None
    }

    /// Per-request arguments, deserialized from the wire.
    type Args: DeserializeOwned + Send;

    /// The value returned to the sandboxed caller.
    type Response: Serialize + Send;

    /// Handle one request.
    ///
    /// An error becomes the failure half of the wire response, so `heel ipc`
    /// prints it on standard error and exits non-zero instead of reporting a
    /// successful call that happened to serialize a failure.
    ///
    /// `context` carries the caller's working directory, read when the request
    /// was made.
    fn handle(
        &self,
        args: Self::Args,
        context: IpcContext,
    ) -> impl Future<Output = Result<Self::Response, IpcError>> + Send;
}
