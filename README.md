# MMA: "May my agent?"

A human-approval layer between AI agents and root on Linux servers. The agent
asks, a human sees exactly what it asked for and says yes or no, MMA runs it and
writes it to an audit log.

- **One static Go binary**, `mma`, run by the agent through **one sudoers entry**.
  sudo stays the privilege boundary: MMA decides *whether* a command may run and
  then `exec`s it, so stdin, stdout, TTYs, signals and exit codes work as with
  plain sudo.
- **No predefined actions.** Every request carries a label the agent writes
  itself, and the approver always sees that label next to the exact commands or
  patterns it covers, because the label can be wrong.
- **Two kinds of request:**
  - **Sessions** (the normal way to work): root for a few minutes, either scoped
    by argv patterns such as `docker restart *`, or unscoped.
  - **One-shot requests**: exact commands, approved by hash, run once as listed.
- **The agent can never approve its own request.** Decisions come from root (or
  a listed approver) on the command line, or as a decision signed with an
  approver key that never is on the server.
- **Modular.** Identity providers, approval channels and notifications plug in
  through documented interfaces: an event hook and a decision API. Nothing is tied
  to Amp, Tailscale or one server.

## Contents

- [Install](#install)
- [Agent side](#agent-side)
- [Approver side](#approver-side)
- [Pattern syntax](#pattern-syntax)
- [Configuration](#configuration)
- [Identity](#identity)
- [Integrations: events and decisions](#integrations-events-and-decisions)
- [Security model](#security-model)
- [Coming from amp-sudo](#coming-from-amp-sudo)
- [Development](#development)
- [License](#license)

## Install

Build a static binary (Go 1.27 or later) and install it as root. The binary and
every directory above it must be owned by root and not writable by anyone else:

```sh
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o mma ./cmd/mma
install -o root -g root -m 0755 mma /usr/local/bin/mma
```

Allow the agent's user (here `agent`) to run it as root, and nothing else:

```sh
cat > /etc/sudoers.d/mma <<'EOF'
Defaults!/usr/local/bin/mma env_reset, !setenv
agent ALL=(root) NOPASSWD: /usr/local/bin/mma
EOF
chmod 0440 /etc/sudoers.d/mma
visudo -c
```

Keep the default `env_reset`, and never add `SETENV` or `env_keep` to this entry:
MMA uses the `SUDO_UID` that sudo sets to tell the agent from an approver.
Through sudo, MMA runs only the agent's subcommands (`session`, `once`,
`request`, `wait`, `status`, `exec`, `run`, `close`) and the approver's `grant`
and `decide`, which check the caller themselves (see
[Security model](#security-model)). `keygen`, `sign` and `check-config` refuse
to run through sudo.

Optionally write `/etc/mma/config.toml`; without it MMA uses the defaults. See
[`examples/config.toml`](examples/config.toml) and check it with
`mma check-config`. The audit log goes to `/var/lib/mma/audit.log`, not
`/var/log`: MMA refuses a log under a directory that group or others can write,
and `/var/log` on Debian and Ubuntu is `root:syslog 0775`. State lives in
`/run/mma`, so a reboot ends every session.

## Agent side

The agent runs `mma` as its own user; `mma` runs itself again through `sudo -n`.

```sh
# A session scoped to two command shapes, for 10 minutes:
mma session -m 10 --allow 'docker restart *' --allow 'docker logs --tail=* *' Restart and check the Ente containers
mma wait                     # blocks: 0 approved, 3 rejected, 4 expired/withdrawn/gone
mma exec docker restart ente-museum
mma exec docker logs --tail=50 ente-museum
mma close                    # end the session when done

# An unscoped session: any command as root, for work such as an upgrade.
mma session -m 15 Upgrade the system packages
mma exec apt-get upgrade -y

# A one-shot request: exactly this command, once.
mma once Restart the Ente container -- docker restart ente-museum
mma wait && mma run K7Q2

# Several commands in one one-shot request, as JSON on standard input:
echo '{"kind":"once","label":"Rotate logs","commands":[["logrotate","-f","/etc/logrotate.conf"],["systemctl","reload","nginx"]]}' | mma request --json
```

| Command | What it does |
|---|---|
| `mma session [-m MIN] [--allow PATTERN]... LABEL...` | Ask for a root session (default 5, max 30 minutes) in the current directory. Without `--allow` it is unscoped. |
| `mma once LABEL... -- COMMAND [ARG...]` | Ask to run one exact command once, in the current directory. |
| `mma request --json` | Ask with a JSON request on stdin: `{"kind":"session"\|"once","label":…,"minutes":…,"allow":[[…]],"commands":[[…]]}`. |
| `mma wait [CODE]` | Block until the request is approved (exit 0), rejected (3) or gone (4: expired, withdrawn, ended). Without a code: the pending request, else the newest. |
| `mma status` | The caller's requests and sessions, with what each session allows. |
| `mma exec COMMAND [ARG...]` | Run a command as root in an open session, from the directory the session was approved for (`exec`, so stdio, TTY, signals and exit code are the command's). Exit 77 when no session allows it. |
| `mma run CODE` | Run an approved one-shot request. It is marked used before it starts; one command is `exec`ed, several run in order and stop at the first failure, with its exit code. |
| `mma close` | End the caller's sessions and approved one-shot requests and withdraw its pending request. Needs no approval. |

Every request records the directory it was made in. The approver sees it, the
hash covers it, and commands run there: `mma exec` refuses to run from any other
directory, because programs such as `make` and `git` run files they find in their
working directory.

Each caller has at most one pending request; a new one withdraws the previous.
Program names are resolved with MMA's own `path` setting, never the caller's
`PATH`, and symlinks are resolved; the approver sees the real file's absolute
path.

Commands run as root get a fixed environment: `PATH` (MMA's `path`),
`HOME=/root`, `USER` and `LOGNAME=root`, `SHELL=/bin/sh`. Nothing of the
caller's environment is kept, because variables such as `GIT_CONFIG_GLOBAL`,
`PAGER`, `MAKEFILES` or `APT_CONFIG` make ordinary commands run the caller's
code, and the approver would not see them. The old `--keep-env` is refused.

Global flags go before the subcommand: `--thread T-…` (default
`$AMP_THREAD_ID` or `$AMP_CURRENT_THREAD_ID`) and `--as NAME` (default
`$MMA_AGENT`). Both are optional, self-declared labels, shown to the approver as
such; they do not separate callers (see [Identity](#identity)).

## Approver side

```sh
mma grant [--json]               # pending requests (full approval text) and open grants
mma grant show K7Q2 [--json]
mma grant ok K7Q2                # shows the request, asks you to type "yes"
mma grant ok K7Q2 5 --hash sha256:…   # non-interactive: name the hash you were shown; 5 = minutes
mma grant no K7Q2 not now
mma grant revoke [K7Q2]          # end one approved request, or all; running commands keep running
mma grant log [LINES]            # the audit log
```

`CODE` may be left out when exactly one request is pending. The approval text
starts with the status and the agent's label, then what runs, then the details:

```
Pending    Restart and check the Ente containers
  allows /usr/bin/docker restart *
         /usr/bin/docker logs --tail=* *
  K7Q2 · root session for 10 min · in /srv/ente
  by user agent · unverified: label, thread T-01a24b0d-…
  sha256:3481aa…
```

`by` lists what MMA checked itself: the Unix user and verified
attributes such as a Tailscale node; everything under `unverified`, the label
included, is the agent's word. Every other command's output (`status`, `wait`, `close`, the
rest of `grant`, `decide`) uses the same layout. On a terminal the label is
bold, the status colored, an unscoped session's "ANY command" red and the
details dim. For scripts, `--json` prints the full request records instead.

### Warning rules

MMA ships without warnings. To have it point at commands you want to look at
twice, add rules to `/etc/mma/config.toml`. `match` is a pattern in the
[pattern syntax](#pattern-syntax), with the program resolved through `path`:

```toml
[[warnings]]
match = "docker volume rm **"
warning = "deletes the volume and its data"
```

The approval text shows each warning right under the command or pattern it
matches (yellow on a terminal):

```
Pending    Clean up old volumes
  allows /usr/bin/docker volume ls
         /usr/bin/docker **
         ⚠ deletes the volume and its data
```

A rule applies to a one-shot command it matches, and to a session pattern that
allows at least one command it matches. So `docker **` and `docker volume rm *`
get the warning above, while `docker volume ls` and `docker *` (one argument
only) do not: a warning means this grant can run what the rule describes.
Unscoped sessions get no rule warnings; "ANY command" already says it all.

Warnings are fixed when the request is made and stored with it (`warnings` in
the JSON, one list per command or pattern). They are not part of the hash and
change nothing that runs: an approval covers the same request with or without
them. A rule whose program is not installed matches nothing.

Commands are shown as POSIX shell would read them. Control characters, escape
sequences, bidirectional and invisible Unicode characters appear as `$'\x1b'` or
`$'\u202e'`, so the text cannot hide what runs. Labels with such characters are
refused.

Approvers are `root` by default. To let another user approve with
`sudo mma grant …`, list them in `approvers` and give them a sudoers entry (see
[`examples/sudoers`](examples/sudoers)).

## Pattern syntax

A session pattern is matched against the command's **argument vector**, one
element per argument, never against a shell string. `;`, `&&`, `$(…)` and
spaces are ordinary characters inside one argument, and nothing is split.

- The **first element is the program**, literal (no wildcards). MMA resolves it
  to an absolute path when the request is made, and the command must resolve to
  the same path.
- Every other element is a **glob for exactly one argument**: `*` matches any run
  of characters, `?` one character, `\` makes the next character literal. `/` is
  an ordinary character, so `/var/log/*` also matches `/var/log/../../etc/shadow`.
- An element that **starts with a wildcard never matches an argument that starts
  with `-`**. `docker restart *` allows `docker restart web` but not
  `docker restart --help`. To allow an option, spell it: `docker logs --tail=* *`.
- **`**` as the last element** matches any number of further arguments,
  including none and including options.
- Without a trailing `**`, the command must have **exactly** as many arguments as
  the pattern has elements.

On the command line a pattern is one string split at whitespace
(`--allow 'docker logs --tail=* *'`); there is no quoting. To match an argument
with a space, use `?` or send the pattern as a JSON array with `mma request --json`.

| Pattern | Allows | Refuses |
|---|---|---|
| `docker restart *` | `docker restart web` | `docker restart --help`, `docker restart a b`, `docker restart` |
| `docker logs --tail=* *` | `docker logs --tail=50 web` | `docker logs web` |
| `journalctl -u * **` | `journalctl -u nginx -n 50 --no-pager` | `journalctl -n 50` |
| `systemctl restart nginx` | exactly that | anything else |

MMA itself can never be the program of a pattern or a one-shot
command.

## Configuration

`/etc/mma/config.toml` is TOML; every setting is optional. Unknown settings are
errors. The file and every directory above it must be root's and not writable by
group or others, and `--config` is refused through sudo.

| Setting | Default | Meaning |
|---|---|---|
| `state_dir` | `/run/mma` | Requests and grants, one JSON file each, root only. It, its `requests` directory, its `.lock` and every directory above them must be root's and not writable by group or others, also after resolving symlinks. |
| `log` | `/var/lib/mma/audit.log` | Audit log, one JSON object per line. MMA creates its directory (root, 0700). It and every directory above it must be root's and not writable by group or others, so `/var/log` on Debian and Ubuntu (`root:syslog 0775`) is refused. |
| `path` | `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` | PATH for resolving programs and for the commands. |
| `request_ttl` | `15m` | How long a request waits for a decision. |
| `once_ttl` | `15m` | How long an approved one-shot request may be run. |
| `default_session`, `max_session` | `5m`, `30m` | Session lengths. |
| `max_pending` | `8` | Pending requests across all callers. |
| `allow_unscoped` | `true` | Whether sessions without patterns may be requested. |
| `approvers` | `["root"]` | Users (names or UIDs) who may decide on the command line. |
| `approver_keys` | `/etc/mma/approver-keys` | Directory of `NAME.pub` keys for signed decisions. |
| `approve_hint` | `mma grant ok {code}` | Shown to the agent after a request. |
| `identity` | `["amp-thread", "label"]` | Identity providers, in order. |
| `units` | `[]` | systemd units for the `unit` identity provider. |
| `[tailscale]` | | `tailscaled` path, `amp_thread_hostname` regex. |
| `[[hooks]]` | | `events`, `command`, `user`, `timeout`; see below. |
| `[[warnings]]` | none | `match`, `warning`; see [Warning rules](#warning-rules). |

## Identity

The Unix user that sudo reports (`SUDO_UID`) is always the first attribute.
Providers add more, in the configured order:

| Provider | Attribute | Verified? |
|---|---|---|
| `amp-thread` | Amp thread ID from `--thread` or `$AMP_THREAD_ID` | Self-declared |
| `label` | Agent name from `--as` or `$MMA_AGENT` | Self-declared |
| `tailscale` | The peer node's stable ID of a Tailscale SSH session, from the process tree and `tailscale whois`. The peer's host name is added as `tailscale-host`, self-declared, because the peer chooses it. If `amp_thread_hostname` matches the host name, its first group becomes a **verified** thread ID that overrides a declared one; use it only when the tailnet lets just that thread's device take that name. A session whose peer whois cannot name is refused. | Verified (node ID) |
| `unit` | The systemd unit (from `units`) whose main PID is an ancestor of the caller, such as an agent runner service | Verified |

Requests and sessions belong to the caller's key: the Unix user plus the
**verified** attributes. Self-declared values are not part of it, because any
process of the same Unix user can declare any thread ID or label. So every
process of one Unix user without a verified attribute is the same caller: it
sees, uses, runs and closes the same requests and sessions, whatever thread it
claims to be. To keep agents apart, give each its own Unix user, or use a
verified provider (`tailscale` with one device per agent, or `unit`).
Self-declared attributes are labels: they are shown to the approver, marked as
such, and never give a caller more than one pending request.

New providers implement `identity.Provider` (`Name()` and
`Identify(Caller, *Identity) error`) in [`internal/identity`](internal/identity).

## Integrations: events and decisions

MMA has two integration points. Together they let any approval channel (a push
notification, a web page, a chat bot, an Amp plugin that shows a confirmation
in the requesting thread) attach without changes to the core.

### Event hook (out)

Each `[[hooks]]` entry runs a command with one event as JSON on stdin and
`MMA_EVENT` set. Hooks run one after the other, each with a timeout (default
10 s), outside MMA's lock; a failing hook is logged as `hook.failed` and never
blocks the request. Use `user` to run a hook without root.

| Event | When |
|---|---|
| `request.created` | A request waits for a decision. |
| `request.decided` | Approved or rejected. |
| `request.expired` | Nobody decided in time. |
| `request.withdrawn` | The agent withdrew it or replaced it with a new one. |
| `grant.ended` | A session or one-shot grant ended: closed, revoked, ran out, used, lapsed. |
| `command.started` | A command starts as root (also written to the log before it starts). |
| `command.finished` | A command of a multi-command one-shot request finished, with `exit`. |

```json
{
  "event": "request.created",
  "time": "2026-12-06T12:15:18Z",
  "request": {
    "code": "K7Q2", "kind": "session", "label": "Restart and check the Ente containers",
    "identity": {"uid": 1001, "user": "agent", "attrs": [{"kind": "amp-thread", "value": "T-…", "verified": false}]},
    "allow": [["/usr/bin/docker", "restart", "*"]], "minutes": 10,
    "created": 1796559318, "expires": 1796560218,
    "hash": "sha256:…", "status": "pending", "…": "…"
  },
  "prompt": "Pending    Restart and check the Ente containers\n  allows /usr/bin/docker restart *\n  …"
}
```

Show `prompt` as it is: it is the same approval text as on the command line,
with the exact commands or patterns. A hook that only notifies
is in [`examples/hooks/ntfy`](examples/hooks/ntfy).

### Decision API (in)

An adapter submits a decision as JSON on stdin of `mma decide`, signed with an
approver's ed25519 key:

```json
{"code": "K7Q2", "hash": "sha256:…", "decision": "approve", "minutes": 10,
 "reason": "", "approver": "phone", "signature": "base64…"}
```

The signature covers this exact byte string:

```
mma-decision-v1\n<code>\n<hash>\n<decision>\n<minutes>\n<approver>\n<reason>\n
```

The hash covers everything the approver is shown (kind, label, caller, cwd,
commands or patterns, minutes, times) plus a random nonce, so a signature
approves exactly one request as it was shown and cannot be replayed on another.
`minutes` is `0` to keep what the agent asked for.

Set up a key:

```sh
mma keygen phone                 # as yourself, not through sudo: writes phone.key (private) and phone.pub
install -o root -g root -m 0644 phone.pub /etc/mma/approver-keys/phone.pub
```

Keep `phone.key` with the approver (a phone, a plugin backend, a hardware
token), **never on a machine the agent can read**. Because the agent cannot sign,
anyone may submit a signed decision, including the agent itself; that is what
lets an adapter run anywhere. `mma sign KEYFILE NAME approve|reject [MINUTES]`
reads a request or event JSON on stdin, checks that its hash matches its
contents, prints the approval text to stderr and the signed decision to stdout;
it is a reference for adapter authors.

### Example: an Amp plugin

Not part of MMA, but this is the path it is built for:

1. A `request.created` hook forwards the event to the plugin's webhook. The
   event names the requesting thread (`amp-thread`, verified with Tailscale or
   self-declared).
2. The plugin shows `prompt` as a confirmation modal in that thread, to the
   human, not to the agent.
3. On "Approve", the plugin's backend signs the decision with its approver key
   and submits it with `mma decide` (over SSH, or through the agent's own
   session, which is safe because it cannot forge the signature).
4. The agent, blocked in `mma wait`, continues.

## Security model

What MMA guarantees:

- **No self-approval.** Command-line decisions need root and a caller listed in
  `approvers`; through sudo the caller is `SUDO_UID`, which for the agent is the
  agent. A decision by the requesting Unix user is refused again in the core.
  Signed decisions need a key the server only has the public half of.
- **Approval is bound to what was shown.** Every decision names the request's
  hash; `mma grant ok` shows the text and asks for "yes", or needs `--hash` when
  not on a terminal. One-shot requests run exactly the approved argv, in the
  approved directory, once; session commands run only in the session's approved
  directory.
- **Programs can't change after approval.** Programs of patterns and one-shot
  commands are resolved to the real file behind any symlink; that path is what
  the approver sees, what the hash covers and what runs. It must be root-owned
  and not writable by group or others, along the whole path as written and as
  resolved; scoped sessions check again before each command. Paths under
  `/proc` and `/dev` (such as `/proc/self/fd/0` or `/dev/stdin`, root's links to
  the caller's files) are refused. A program reached through a symlink runs
  under its target's name, so name multi-call programs by their target (for
  example `systemctl reboot`, not `reboot`).
- **Patterns match argv, not shell strings.** Wildcards never match options
  unless the pattern says so.
- **The environment is fixed.** Commands run as root never see the caller's
  environment variables.
- **Fail closed.** Nothing is created, decided or run unless its audit log entry
  was written and synced first. Configuration, approver keys, the state
  directory and the audit log must be root's.
- **Only the agent and approver subcommands run through sudo.** `keygen` and
  `sign` refuse when `SUDO_UID` is set, and `keygen` creates new files only: it
  never overwrites a file and never writes through a symlink.
- **Expiry.** Pending requests expire after `request_ttl`, sessions at their end,
  approved one-shot requests after `once_ttl`. A reboot clears every grant.

What it does not:

- **An unscoped session is root.** The agent can do anything during it,
  including changing MMA, its state or its configuration. That is what
  unscoped means; the approval text says so.
- **Some patterns are root in disguise** (`docker *`, `systemctl edit *`, an
  editor, an interpreter). MMA does not judge commands; the approver reads the
  exact commands and patterns and decides. Warning rules show only what the
  approver configured; a command without a warning is not thereby safe.
- **Labels and self-declared identity are claims.** They are shown, marked as
  such, never trusted, and never keep one caller from another: threads of the
  same Unix user share their sessions unless a verified provider tells them
  apart.
- **Revoking does not stop running commands**, as with sudo.

## Coming from amp-sudo

| amp-sudo / amp-grant | mma |
|---|---|
| `amp-sudo request 5 REASON` | `mma session -m 5 LABEL` (optionally `--allow …`) |
| `amp-sudo wait` (0/3/4) | `mma wait` (0/3/4) |
| `amp-sudo status`, `close` | `mma status`, `mma close` |
| `amp-sudo [--keep-env] CMD` | `mma exec CMD` (no `--keep-env`: the environment is fixed) |
| `amp-grant`, `ok`, `no`, `revoke`, `log` | `mma grant`, `ok`, `no`, `revoke`, `log` |
| `amp-ro`, `amp-do` fixed actions | a scoped session (`--allow 'docker logs --tail=* *'`) or a one-shot request |
| orb detection in `amp-sudo-root` | `identity = ["tailscale", …]` with `amp_thread_hostname` |
| `/var/log/amp-sudo.log` | `/var/lib/mma/audit.log` (JSON lines) |

## Development

```sh
go test ./...
go vet ./...
```

The tests cover pattern matching and validation, the approval text (escapes,
warning rules),
argument and label validation, the decision path (self-approval,
hash binding, signed decisions, replay, tampering), expiry of requests,
sessions and one-shot grants, run-once, per-caller scoping, the Tailscale
identity against a forged process tree, and that nothing happens without an
audit entry.

## License

MIT, see [LICENSE](LICENSE).
