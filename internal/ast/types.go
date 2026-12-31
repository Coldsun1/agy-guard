package ast

// ShellDialect identifies the syntax parsed for a command.
type ShellDialect string

const (
	DialectPowerShell ShellDialect = "powershell"
	DialectBash       ShellDialect = "bash"
	DialectCmd        ShellDialect = "cmd"
)

// Redirect describes a file/stream redirection on a command.
type Redirect struct {
	Op     string `json:"op"`
	Target string `json:"target"`
	Write  bool   `json:"write"`
}

// InlineScript captures code passed inline to an interpreter (python -c, node -e, bash -c, piped here-string, etc.).
type InlineScript struct {
	Interpreter string `json:"interpreter"`
	Code        string `json:"code"`
	Encoded     bool   `json:"encoded,omitempty"`
	FromStdin   bool   `json:"from_stdin,omitempty"`
}

// SSHCall holds structured metadata extracted from ssh / scp / rsync / sftp invocations.
type SSHCall struct {
	Tool          string   `json:"tool"` // ssh, scp, rsync, sftp
	Host          string   `json:"host"`
	User          string   `json:"user,omitempty"`
	RemoteCommand string   `json:"remote_command,omitempty"`
	PortForward   bool     `json:"port_forward,omitempty"`
	ProxyCommand  bool     `json:"proxy_command,omitempty"`
	Direction     string   `json:"direction,omitempty"` // exec, upload, download, remote_copy
	LocalPaths    []string `json:"local_paths,omitempty"`
	RemotePaths   []string `json:"remote_paths,omitempty"`
}

// Atom is a single decomposed executable invocation inside a shell command.
type Atom struct {
	Raw            string        `json:"raw"`
	Dialect        ShellDialect  `json:"dialect"`
	Binary         string        `json:"binary"`          // normalized lowercase binary / canonical PS cmdlet name
	OrigBinary     string        `json:"orig_binary"`     // original token before alias normalization
	Args           []string      `json:"args"`
	Redirects      []Redirect    `json:"redirects,omitempty"`
	HasDynamicExec bool          `json:"has_dynamic_exec,omitempty"`
	Wrapper        string        `json:"wrapper,omitempty"`      // e.g. sudo, env, xargs, docker_exec, wsl
	HostContext    string        `json:"host_context"`           // "local" or SSH host alias
	Depth          int           `json:"depth"`
	InlineScript   *InlineScript `json:"inline_script,omitempty"`
	SSH            *SSHCall      `json:"ssh,omitempty"`
	DotNetCalls    []string      `json:"dotnet_calls,omitempty"` // PowerShell [Type]::Method or .Method() calls
}

// ParseResult is the complete structural decomposition of a shell command string.
type ParseResult struct {
	Raw            string       `json:"raw"`
	Dialect        ShellDialect `json:"dialect"`
	Atoms          []Atom       `json:"atoms"`
	ParseError     string       `json:"parse_error,omitempty"`
	HasSubshell    bool         `json:"has_subshell,omitempty"`
	HasObfuscation bool         `json:"has_obfuscation,omitempty"`
	HasPipeToShell bool         `json:"has_pipe_to_shell,omitempty"`
	DotNetCalls    []string     `json:"dotnet_calls,omitempty"`
}
