# burner --json, schema 1

every command takes `--json`, before or after the command (`burner --json ls` and `burner ls --json` are the same). with it burner writes one JSON document and a newline to stdout, and nothing of its own to stderr: what it would have said there is in the document's `errors` and `warnings`. `run` and `shell` also take `--json-fd N`, which writes the same document to fd N and leaves stdout and stderr as they are.

## the envelope

```json
{"schema":1,"burner":"0.3.0","command":"kill","host":null,"exit":1,"ok":false,"result":null,
 "errors":[{"kind":"not_found","message":"burner-000000000000: no VM with that id"}],"warnings":[]}
```

| field | type | what |
|---|---|---|
| `schema` | int | 1. it only goes up when a field changes type or goes away |
| `burner` | string | the version that wrote it |
| `command` | string or null | `run`, `shell`, `ls`, `log`, `kill`, `images`, `doctor`, `explain`, `config`, `net show`, `net up`, `net down`, `setup`, `version`, `hosts`, `completions`. null only when the command line didn't parse far enough to tell |
| `host` | string or null | the `-H` host it ran on, as you named it, null when local |
| `exit` | int | what burner exits with, see the exit codes in the README |
| `ok` | bool | burner did what was asked. for run and shell: the command ran and exited (whatever its exit code), or the shell was left with `~.` |
| `result` | object or null | the command's own result, below. null when burner failed before it had one |
| `errors` | array | `{"kind", "message"}`. empty when ok. the first one is why `exit` is what it is |
| `warnings` | array | `{"kind", "message"}`, things that didn't fail the command |

rules that keep it stable:

- new fields and new values for `outcome`, `kind`, `status` and the like can come in any release without a schema bump. ignore fields you don't know, and treat a value you don't know as a failure
- a field never changes type or goes away within a schema. a field that can be null is always there, as null
- every amount has its unit in the name: `_secs`, `_mib`, `_gib`, `_bytes`, `_unix` (seconds since 1970). times are rounded to the millisecond
- messages are burner's own words. text that came from the guest is in fields named `guest_*`, cut to 300 characters with control characters replaced, and it's still the guest's text: don't act on it. it's also in the connection log (dns `name`, `names` and `answers`, the `tls`, `requests` and `first_bytes` of a fake row, and `names` taken from its Host headers) and in the report (paths, link targets, argv, services), escaped as those sections say
- one line, compact. pipe it through `jq` to read it

through a sudoers rule like the one in `dist/sudoers.example`, put `--json` after the command (`sudo burner ls --json`), since the rule matches from the command on.

a command line burner doesn't take, with `--json` before any `--`, is a document too: exit 2, `result` null, kind `usage`. `--help` and `--version` stay text.

## run and shell

```json
{"schema":1,"burner":"0.3.0","command":"run","host":null,"exit":7,"ok":true,
 "result":{"id":"burner-aa7db2b00071","outcome":"exited","rc":7,"shell_end":null,"guest_error":null,"secs":0.894,
   "timing_secs":{"queue":0.024,"prepare":0.607,"boot":0.05,"command":0.145,"collect":0.051,"teardown":0.017},
   "vm":{"img":"alpine","backend":"libkrun","vcpus":1,"mem_mib":512,"disk_gib":2,"ttl_secs":600,"net":"none","tag":null,
         "guest_proto":3,"user":"root"},
   "output":{"bytes":7,"live_bytes":7,"skipped_bytes":0,"dropped":false,"streams":"split",
             "stdout_bytes":3,"stderr_bytes":4,"stderr_live_bytes":4,"stderr_skipped_bytes":0},
   "result_tar":null,"network":null,"files":null,"processes":null},
 "errors":[],"warnings":[]}
```

where it goes:

| flags | stdout | stderr | the json |
|---|---|---|---|
| none | the command's output | burner's lines | nowhere |
| `--json` | the json, nothing else | the command's output, nothing else | stdout |
| `--json-fd 3` | the command's output | burner's lines | fd 3 |
| `--json-fd 2` | the command's output | burner's lines, then the json as the last line | stderr |
| `--result tar --json-fd 2` | the tar | the command's output, burner's lines, then the json | stderr |
| `--result tar --json` | refused, exit 2: the tar has stdout, use `--json-fd 2` | | |

sudo closes fds above 2, so through sudo use `--json-fd 2`. the fd is checked before a VM starts: one that isn't open for writing (stdout or stderr redirected from a file included) is exit 2, kind `usage`. `shell` refuses `--json` (the terminal has stdout) and takes `--json-fd`. with `--status-fd` on the same fd, the status line comes first and the json last.

`--json-mark NONCE` writes the json as one line, `burner-NONCE status ` and then the document, the same record the far end of `-H` sends its client. NONCE is 16 to 64 letters, digits and dashes (`openssl rand -hex 16`). the VM never sees it, so a line the guest printed can't pass for burner's, even when burner was killed before it wrote its own, and with `--result tar` (where the command's output is on stderr too). the marker can come right after guest output that didn't end in a newline, so look for it anywhere in a line. it needs `--json-fd` or `--json`; over `-H` the client marks the json it writes here, and the nonce never goes to the far end.

`result` is null for a usage error (bad flags, unknown image, not root, no terminal) and when burner failed before the run had an id (a config that didn't load, the reaper not running). otherwise:

| field | what |
|---|---|
| `id` | the VM's id |
| `outcome` | `exited`, `timeout`, `killed` (burner kill), `interrupted` (a signal), `busy` (no free slot), `sandbox_error`, `input_error` (the `--in tar` didn't unpack, the command never ran), `poweroff` and `reboot` (the command did that before it exited), `detached` (a shell left with `~.`). over `-H`: `unreachable` (no address answered, or ssh failed before running anything), `remote_error` (ssh worked but burner there didn't start: not installed, no sudo rule, a version that didn't take the arguments, a broken answer), `lost` (the connection went after the run started; the VM's id is in `id` when burner there had said it) |
| `rc` | the command's exit code, only when `outcome` is `exited`, else null. a shell whose VM was powered off is `exited` with rc null |
| `shell_end` | shell only: `exit`, `poweroff`, `reboot`, `no_start`, `lost`, or `legacy` for an image whose guest init doesn't say. null for run |
| `guest_error` | what guest init wrote to result/error, guest text |
| `guest_result` | what was wrong with the result disk the guest left (a name twice, an entry burner drops), in the parser's words, which can quote names the guest chose. guest text too |
| `secs` | the whole run |
| `timing_secs` | `queue` (waiting for a slot), `prepare` (input, disks, network), `boot` (to the job starting, for a shell to its prompt), `command`, `collect` (reading the result, delivering output), `teardown`, `inspect` (the inspector VM, with `--report`), `net_capped` (seconds the network ran at `net.rate`; null without a network or where it wasn't measured, on a mac until macnet counts it). null for a part the run never got to |
| `vm` | `img`, `backend` (`firecracker` or `libkrun`), `vcpus`, `mem_mib`, `disk_gib`, `ttl_secs`, `net`, `tag`, `guest_proto` (1 for an image from before 0.4, 3 after), `user` (`root`, or `burner` with `--user`). the last two are null in a record from before 0.4 |
| `output` | run only. `bytes` the command wrote in all (null when no result came back), `live_bytes` written while it ran, `skipped_bytes` past the log's cap (stdout, or both streams when merged, keeps the first 64K and the last 16M and drops what's between), `dropped` when a slow reader lost some, each both streams together. `streams` is `split` when stdout and stderr came back apart (an image from 0.4 on, without `--merge-output`), `merged` when they were one stream; missing (read it as `merged`) from a burner before 0.4. split only: `stdout_bytes`, `stderr_bytes`, `stderr_live_bytes`, `stderr_skipped_bytes` (stderr past its cap: the first 64K and the last 4M are kept), null when merged |
| `result_tar` | with `--result tar`: `bytes` and `delivered` |
| `network` | the connection log, below. null for `--net none` |
| `files`, `processes` | what `--report` saw, null without it. see [the report](#the-report) |

`outcome`, `rc` and `guest_*` are the guest's word. the job runs as root in the VM and can write what guest init reports back, so it can make a poweroff look like a clean exit or pick its own exit code. burner checks what it can from the host: a `timeout` only counts once the host's clock got to the guest's limit, and `killed`, `interrupted`, `busy` and the `-H` outcomes are burner's own.

on debian-systemd a command's `poweroff -f`, `reboot -f` or `halt -f` ends the VM with no result, `sandbox_error`, on macOS too: an arm64 kernel's halt tells libkrun nothing, so a watcher guest init starts before systemd powers the VM off in its place.

where each stream's print after the live view starts is the guest's word too: guest init says how much of the first 64K its console took. on debian-systemd a root job can rewrite that (it reaches init's state through `/proc`), and on any image the job's own output is its to write. so burner never goes by it alone: the print never starts past 64K, or past what burner itself showed of the stream live, and stderr goes on from burner's own count of its frames. those bounds are burner's, so whatever the guest says, a stream repeats or misses at most 64K where the print picks up. anything but a whole view that agrees with burner's count is said in a warning of kind `output`. that holds for a job that isn't root (`--user`, as long as it doesn't take root through sudo, or through the docker socket on the docker image) and for any job that only writes its output or the console, with one exception: a line that is `BURNER-TOKEN-END`, with the token from the kernel command line (or the same with `ENDN` for `END`), ends burner's live view early. burner's count then stops short of the guest's, and the warning of kind `output` says bytes may be repeated or missing when none are. the print still starts from burner's own count, so nothing is lost or repeated. nothing else a job writes moves the count. a root job that gets the frames' key (from the guest's memory, or on debian-systemd from the processes that hold it), or leaves a program guest init runs after the job, can make the counts agree while a stream repeats or misses up to 64K, and then nothing says so.

stderr's frames on the console carry a key guest init makes for the run and says before the job starts, not the token on the kernel command line, which the job can read. the processes that write the frames get it in their environment, which only root can read, never in their argv. so nothing a job writes, to its output or to the console, passes for a frame unless it got the key. where the job has a pid and mount namespace of its own (alpine, debian, docker) only a root job can get it, by reading the guest's memory raw or through a program guest init runs after the job (below), so that count is exact for a job that isn't root and for a root job that does neither. on debian-systemd, where it shares systemd's, or on an image that couldn't give it a namespace, a root job can read the key and init's state, so there `stderr_live_bytes`, which live bytes were stderr and where each stream goes on are the guest's word: that holds for every run there, so each one with live output has a warning of kind `output` here, and burner prints it only when something it saw itself doesn't agree with the guest (a count that differs, a frame the console cut). a `poweroff` or `reboot` outcome gets one of kind `result`, printed too, since a root job there can change what guest init reads to tell (it can replace `systemctl`). a root job that reads the guest's memory raw (`/proc/kcore`) can find the key on any image, as it can write the result disk raw, or put a program of its own where guest init runs one after the job: root in the VM is past what guest init can keep from it, which is why all of this stays the guest's word against a root job.


### the report

with `--report`, `result.files` is what the job left on its scratch disk, as an inspector VM listed it after the run, and `result.processes` what ran, as the VM's own exec listener saw it, with every call to the systemctl stand-in. both are bounded objects with counts. every string in them that came from the guest (paths, link targets, argv) is guest text, escaped as [guest text](#the-envelope) says: bytes that aren't utf-8, controls, DEL, `\` and the invisible characters (bidi, zero-width, line and paragraph separators, the soft hyphen, the unicode tags and the like, but not variation selectors) become `\xHH` or `\u{HHHH}`, the rest stays as it is. the escaping is the parser's, and burner checks it again before it keeps a row.

```json
"files":{"seen":true,"by":"inspector","why":null,"complete":true,"created":214,"changed":6,"deleted":0,"written_bytes":64278112,
  "listed":220,"not_listed":0,"hashed":204,"not_hashed":16,"rows_cut":0,
  "dirs":[{"path":"/usr/share/doc","created":61,"changed":0,"deleted":0,"bytes":402113}],
  "entries":[{"path":"/usr/bin/tailscale","change":"created","kind":"file","mode":"0755","uid":0,"gid":0,"size_bytes":28417848,
              "mtime_unix":1795301263,"sha256":"1c9e...","target":null,"what":[],"was":null,"notable":"path"}]},
"processes":{"seen":true,"by":"guest","why":null,"complete":true,"started":412,"programs":29,"lost":0,"not_listed":0,"rows_cut":0,
  "execs":[{"t":0.081,"exe":"/usr/bin/curl","argv":["curl","-fsSL","https://example.com"],"uid":0,"pid":233,"ppid":231,"count":3,"exit":0}],
  "left_running":[],
  "services":[{"t":31.402,"tool":"systemctl","argv":["enable","--now","tailscaled"],"uid":0,"source":"stand-in","states":["asked"]}]}
```

| field | what |
|---|---|
| `seen` | false when nothing was listed: `why` says why, and the counts and lists are null (`processes.services` can still have the stand-in's calls) |
| `by` | `inspector` (files) or `guest` (processes): whose word it is. null when not seen |
| `why` | `image_proto` (an image from before 0.4), `no_helper` (an image without the burner-guest helper), `stopped` (burner kill, ctrl-c, or the host's time limit), `no_vm`, `scratch_unreadable`, `inspector_failed`, `inspector_timeout`, `remote_old` (a -H far end older than 0.4), `no_listener` (processes only). read a word you don't know as not seen |
| `complete` | false when anything may be missing: a cap was hit, the inspector ran out of time, rows were cut, the listener lost events |
| `created`, `changed`, `deleted`, `written_bytes` | over every entry listed, before rows are cut. `written_bytes` is what's created and changed |
| `listed`, `not_listed`, `hashed`, `not_hashed`, `rows_cut` | entries the inspector sent and the ones past its caps (50,000 listed); regular files with and without a sha256 (over 64 MiB, or past 2 GiB or 60 s of hashing); entries left out of `entries` to keep `files` under 2,000 rows and 512 KiB |
| `not_inspected` | files only, left out when there's none: the dirs this image keeps on the scratch disk outside the overlay (`images/NAME/scratch-dirs`, like `/var/lib/docker` on the docker image), which the inspector can't list. `complete` is false whenever it's there |
| `dirs` | rollups, at most 200: the deepest dir at depth 3 or less above each entry. `/work` and `/out` always have their own, and are only ever rollups |
| `entries[]` | `change` (`created`, `changed`, `deleted`, `replaced`: the kind changed, or a dir whose old contents went), `kind` (`file`, `dir`, `link`, `fifo`, `socket`, `device`, `other`), `mode` (octal with setuid, setgid and sticky), `uid`, `gid`, `size_bytes`, `mtime_unix`, `sha256` (regular files), `target` (a link's), `what` (for changed: `content`, `mode`, `owner`, `size`, `kind`), `was` (what the image had: `kind`, `mode`, `uid`, `gid`, `size_bytes`; null for created), `notable` (burner's word from where it is and its mode: `setuid`, `startup`, `login`, `preload`, `source`, `profile`, `cron`, `path`, or null). notable rows come first, then the rest by size |
| `started`, `programs`, `lost`, `not_listed` | exec events seen from the job's start (guest init's own setup and the image's start hook, like the docker image's dockerd coming up, are done before it and aren't counted; what the hook left running is in `left_running`) to its end (where the job has a pid namespace of its own, when that namespace is gone; on debian-systemd, where it shares systemd's, at the job's shell's exit message: where it sits in the listener's socket queue, and an exec message behind it isn't counted. guest init's cleanup waits for the listener to have read that message, so it's always behind it. something the job left in the background isn't held back that way, and the queue isn't quite the order things happened in: linux sends a process's exit message only after it has told the parent the process is gone, and with 2 or more vcpus each cpu sends its own messages, so two sent at about the same time can reach the queue in either order. so a background exec just after the shell returned can be counted, and one from just before can land behind the exit message and not be. what's still running then is in `left_running`), distinct programs, events the guest kernel dropped, and execs the listener couldn't tie a read to: gone before it got to them, or read after their pid exited, exec'd again or may have lost an event to a drop (above 0 means `complete` is false), events past the listener's 20,000 |
| `execs[]` | folded by `exe` and `argv`: `t` is the first one's, in seconds since the job started by the guest's clock, `count` how many, `uid`, `pid`, `ppid` and `exit` the first one's (`exe` `?` with no argv, uid and ppid 0, for an exec that couldn't be read or tied to its read) (`exit` null when it was still running or the exit was lost). at most 1,000 rows, the first seen, plus up to 1,000 more that ran as a uid other than the job's (the job's uid is the guest's word). argv from the first 1 KiB of the command line, at most 64 arguments of 256 characters. a named row is what the guest's /proc showed for that exec's process, with nothing the listener saw after it (the process's exit, its next exec, a tracer on it, a drop) saying the process or its program may have changed by the read. two gaps stay. linux shows a new program in /proc a moment before it sends the exec event, so a read that lands in that moment of the same process's next exec gets the next program's name. and linux sends a process's exit event after its parent can reap it, so the pid can go to a new process before the exit is stamped, and a read in that gap is of the new process with nothing to mark it. a job can aim at the first by exec'ing again at once, and at the second by squeezing the pid space so a freed pid is taken again at once (forking until pids wrap). either way it can get a row that names another program or another process than the one that ran that exec, with `complete` still true. it's the guest's word either way, and a root job can rewrite its own argv |
| `left_running[]` | what guest init stopped after the job exited, `exe` and `argv`, at most 100 |
| `services[]` | every call to the stand-in (`systemctl` and `service` on a 0.4 image's PATH): `t`, `tool`, `argv` (after the tool), `uid`, `source` (`stand-in`, or `systemd` on an image with systemd as pid 1), `states` (`asked` for a call that would change something). at most 500 |

`timing_secs.inspect` is the inspector VM, boot to parse, null without one. a run whose stand-in got calls also says so without `--report`: one line on stderr and a warning of kind `services`. a report that couldn't see something is a warning of kind `report`, never a failure, and never changes the exit code.

`ls --json` shows `status` `inspecting` while a run's inspector VM is up.

## the connection log

`result.network` of a run or shell with a network, and `result` of `burner log ID --json` (with `run` added, see [the run log](#the-run-log)):

```json
{"id":"burner-3fa1c2b7d10e","net":"web","platform":"linux","owner":1000,"started_unix":1795301209,"secs":13.622,
 "complete":true,"lost":0,"not_itemized":0,"invalid":0,
 "summary":{"allowed":2,"blocked":5,"blocked_attempts":10,"dns":8},
 "events":[
  {"t":1.506,"last":1.539,"count":2,"dir":"out","kind":"dns","proto":"udp","dst":"172.29.217.1","port":53,"verdict":"allowed",
   "reason":null,"detail":null,"outcome":null,"names":[],"bytes_up":null,"bytes_down":null,
   "name":"github.com","qtype":"A","rcode":"NOERROR","answers":["140.82.114.3"],"malformed":false},
  {"t":1.539,"last":1.539,"count":1,"dir":"out","kind":"conn","proto":"tcp","dst":"140.82.114.3","port":443,"verdict":"allowed",
   "reason":null,"detail":null,"outcome":"answered","names":["github.com"],"bytes_up":null,"bytes_down":null,
   "name":null,"qtype":null,"rcode":null,"answers":[],"malformed":false},
  {"t":3.843,"last":4.859,"count":2,"dir":"out","kind":"conn","proto":"tcp","dst":"169.254.169.254","port":80,"verdict":"blocked",
   "reason":"special","detail":"cloud metadata and link-local (169.254.0.0/16)","outcome":null,"names":[],"bytes_up":null,"bytes_down":null,
   "name":null,"qtype":null,"rcode":null,"answers":[],"malformed":false}],
 "dns":{"via":"burner","source":"host","upstreams":["192.168.1.2"]}}
```

| field | what |
|---|---|
| `platform` | `linux` (the nft table's log) or `macos` (macnet's) |
| `owner` | the uid that ran it, the sudo caller on linux |
| `complete` | false when something may be missing: messages the kernel dropped (counted against the slot's counters, so a last message lost counts too), counters that couldn't be read, lines macnet couldn't write, any `unknown` row |
| `lost` | the gaps known of |
| `not_itemized` | blocked attempts counted but not listed (past 100 a second, past 10,000 rows, or dropped to keep the log under 1 MiB) |
| `invalid` | lines from the log's producer that weren't valid and were dropped |
| `summary` | `allowed` connection attempts, `blocked` destinations, `blocked_attempts` in all, `dns` questions, `unknown` attempts with no verdict, `faked` connections `--net fake` caught |
| `events` | one row per destination and verdict, attempts folded together |
| `fake` | `--net fake` only, else null: `tls` is `sni` (https shows the server name only) or `ca` (the run's own CA, the requests inside read), `ca_sha256` the CA's, null for `sni` |
| `dns` | how the VM's dns went, null without a network and in logs from before 0.4: `via` is `burner` (the VM asks its gateway, burner asks again in its own words), `source` is `host` (this host's resolvers) or `resolvers` (`net.resolvers`), `upstreams` the resolvers burner asked |

an event:

| field | what |
|---|---|
| `t`, `last` | seconds since the run's network came up, first and last time seen, host clock |
| `count` | attempts folded into the row |
| `dir` | `out`. `in` is kept for inbound ports later |
| `kind` | `conn`, `dns`, and with `--net fake` `http` and `tls`. skip kinds you don't know |
| `proto` | `tcp`, `udp`, `icmp` or `other` |
| `port` | null for icmp and protocols without ports |
| `verdict` | `allowed`, `blocked`, `faked` (`--net fake`: burner answered it, nothing left the machine), or `unknown`: the filter decided but what it decided never reached the log (a lost message), and nothing else on the host says. then `detail` has the model's guess and the log isn't complete. treat a value you don't know as unknown |
| `reason` | for blocked: `host`, `route`, `special`, `config`, `public_ip`, `vm_subnet`, `port`, `mail`, `not_resolver`, `rate`, `flows` (macOS: too many open), `proto`, `unknown` |
| `detail` | which range, interface or rule, in burner's words |
| `outcome` | allowed connections: `answered`, `refused`, `no_answer`, and on macOS `timeout` |
| `names` | names that resolved to `dst` earlier in the run, at most 3 |
| `bytes_up`, `bytes_down` | macOS fills them for a connection that closed before the VM stopped, and for a fake one still open at the end. null on linux except for a connection fake mode caught, and on macOS for a real one still open at the end |
| `name`, `qtype`, `rcode`, `answers` | dns: the question and what came back, at most 16 answers. a blocked dns row with reason `special` to the gateway is an answer that held an address a VM can't reach: burner took it out, and the answer beside it shows what the guest got |
| `malformed` | dns: the message didn't parse, so there's no name |
| `tls` | `--net fake`, else null: `sni` and `alpn` from the client's hello, `decrypted` whether burner read what came inside |
| `requests` | `--net fake`: the http requests on the row, at most 16, each `method`, `path`, `headers` (pairs, names lowercase, at most 32), `body_bytes`, `body_start` (its first 512 bytes) and `cut` (something didn't fit, or the guest stopped before the request ended: it closed or went quiet for 10s, and it got no answer). the guest's words, escaped like file names in the report |
| `first_bytes` | `--net fake`: what a connection that was neither http nor tls sent first, escaped, at most 512 bytes; empty when it sent nothing. on an http row, a request head that didn't read as one, or the start of what came after the last request burner reads on a connection (the 16th, or one that asked to close) |

a dns row whose `dst` is the VM's gateway is one burner answered itself: on linux its gateway process writes those rows, on a mac macnet. on linux every other verdict is the kernel's and the reason is burner's explanation of it, from the same model `explain` uses. on macOS both are macnet's own. `name`, `names` and `answers` come from dns the guest asked, and a server the guest runs can answer anything: every byte outside letters, digits, `-` and `_` is escaped as `\DDD`, but they're still the guest's words. the address and the verdict are the facts.

## the run log

`burner log ID --json` (or without an id, your newest run) has the connection log's fields above at the top of `result`, as 0.3.0 had them, and adds `run`, the run's record. a run without a log (`--net none`, or a `-H` run whose far end never said how it went) gets an empty one there: `events` empty, `complete` true for `--net none` and false otherwise, `platform` where it ran (`unknown` for a `-H` copy that doesn't say).

```json
"run":{"record":1,"burner":"0.3.1","id":"burner-3fa1c2b7d10e","host":null,"shell":false,"command":"curl -fsSL https://example.com | sh",
       "img":"alpine","net":"web","tag":null,"owner":1000,"started_unix":1795301209,"secs":14.2,"exit":0,"outcome":"exited","rc":0,
       "allowed":6,"blocked":2,"result":{"id":"burner-3fa1c2b7d10e","outcome":"exited","rc":0,...}}
```

| field | what |
|---|---|
| `record` | 1. it goes up when a field here changes or goes away |
| `burner` | the version that kept it |
| `host` | the `-H` host it ran on, as you named it, for the copy a client keeps. null for this machine's own runs |
| `shell` | true for a shell |
| `command` | the command as the VM's `sh` got it, control characters escaped (a newline is `\n`), cut to 300 characters. empty for a shell |
| `img`, `net`, `tag` | from `result.vm`, or as asked when the run never got that far |
| `owner` | the uid that ran it, the sudo caller on linux |
| `started_unix`, `secs` | when it started and how long it took, this machine's clock |
| `exit`, `outcome`, `rc` | what burner exited with, `result.outcome`, and the command's exit code when it exited. `refused` for a run that was refused, see below |
| `allowed`, `blocked` | the log's `summary.allowed` and `summary.blocked`, null without a log |
| `reason` | only on a refused run: `{"kind","message"}`, its `errors[0]` |
| `report` | only when true: the run asked for `--report` |
| `result` | the run's `result` as its `--json` had it, without `network` (that's the top level here). null when a `-H` client decided how it ended, and for a refused run. for a `-H` copy it's the far end's word, DEL and C1 controls made `?` |

a refused run is one that got past its flags and was turned down before it had a result: an unknown image, a size or `--net` past `[limits]`, `--user` on an image from before 0.4, `net.block_public_ip` with no address yet, a `--in` spool that went idle or past 10 min or 512M. its record has outcome `refused`, its `reason` and a null `result`. one refused before it had an id gets an id for the record only, which never named a VM; the run's own `--json` is as it always was, with a null `result`. bad flags, the fd checks, not root, a config that didn't load and a shell without a terminal never got that far, and aren't kept.

each owner's store keeps the newest `keep_runs` records, none older than `keep_days`, and the newest ones whose sizes add up to `keep_mib` MiB (100 by default, up to 10240; the newest record always). 0 in any of them keeps none. a record isn't written when the disk has under 1 GiB free (syslog says so).

`burner log --list --json`, newest first, `--limit` of them (50 by default):

```json
{"runs":[{"record":1,"burner":"0.3.1","id":"burner-3fa1c2b7d10e","host":"mini",...,"allowed":6,"blocked":2}],"this_machine":true}
```

each of `runs` is a `run` above without `result`. `this_machine` is false when this machine's own runs aren't in the list: on linux without sudo, where only your `-H` copies are.

## the other commands

```json
// ls: through sudo only the caller's VMs, root sees every one. max_vms and the mem totals are the machine's.
// expose is run --expose's forward while it's open (127.0.0.1's port, the VM's), null otherwise. the
// secret the address needs isn't here
{"vms":[{"id":"burner-3f9a1c2b7d10","tag":null,"img":"alpine","vcpus":1,"mem_mib":512,"disk_gib":2,"net":"web",
         "status":"running","owner":1000,"started_unix":1795000000,"age_secs":42,"ttl_secs":600,"ttl_left_secs":558,
         "expose":{"local_port":52817,"vm_port":8000}}],
 "max_vms":2,"total_mem_mib":3072,"used_mem_mib":512}

// kill: gone, or stopping with exit 1 and kind still_stopping
{"id":"burner-3f9a1c2b7d10","state":"gone"}

// kill --tag T and kill --mine: each VM of yours it stopped, the same way. none is exit 0 with an empty list
{"vms":[{"id":"burner-3f9a1c2b7d10","state":"gone"},{"id":"burner-0c2e4f6a8b1d","state":"gone"}]}

// images. guest_proto is what the image's init speaks: 1 is an image from before 0.4 (stdout and
// stderr merged, no --report or --user), 3 has them. 2 is an image built from a 0.4 tree before
// release, which run and shell refuse (kind old_image) and doctor warns about: rebuild it. stale
// is true whenever init_matches is false
{"images":[{"name":"alpine","rootfs_bytes":96468992,"init_matches":true,
            "defaults":{"vcpus":1,"mem_mib":512,"disk_gib":2,"ttl_secs":600},"guest_proto":3,"stale":false}]}

// doctor: a FAIL is exit 1 with kind doctor_failed. detail is for people and can change
{"root":true,"worst":"warn","checks":[{"name":"kvm","level":"ok","detail":"/dev/kvm usable"}, ...]}

// doctor --probe: exit 1 (doctor_failed) when a row isn't as expected, 125 (sandbox) when no VM ran.
// host_saw: blocked, answered, allowed_no_answer, leaked, not_tried, inconclusive (evidence missing: a lost
// log message, an unreadable witness counter; that's exit 1 too)
{"platform":"linux","internet":"burnervm.dev","ok":true,"runs":[{"mode":"web","id":"burner-9c01ee3a77b2","secs":11.8,
  "rows":[{"target":"gateway 10.1.0.1 tcp/53","kind":"gateway","dst":"10.1.0.1","port":53,"proto":"tcp","expect":"blocked",
           "host_saw":"blocked","guest_said":"blocked","leaked_packets":0,"ok":true}, ...],"warnings":[]}]}

// explain: exit 1 (net) when, as root, the filter isn't loaded or is stale
{"mode":"web","platform":"linux","ceiling":"open","refused":false,
 "uplink":{"dev":"eth0","gateway":"10.1.0.1","addrs":["10.1.0.138"]},
 "allowed":[{"what":"internet","detail":"the internet through eth0 (default route via 10.1.0.1), tcp 80 and 443, 20 new connections a second"}, ...],
 "blocked":[{"net":"10.1.0.0/24","group":"lan","why":"route","detail":"your lan (10.1.0.0/24 on eth0)"}, ...],
 "notes":["..."],
 "rules":{"loaded":true,"stale":false,"missing":[],"extra":[],"routing":true,"refreshed_secs":12,"text":null,"would_load":false}}

// config: the same tree burner config prints as toml

// net show, net up, net down (linux; on a mac exit 2, kind unsupported)
{"table":"inet burner","ruleset":"table inet burner { ... }"}
{"notes":["..."]}
{"stopped_vms":0}

// setup (mac): source is brew, release or from. images in the order they were named
{"source":"release","from":"https://github.com/patrickhere/burner/releases/download/v0.3.0","kernel_pinned":true,
 "kernel":".../kernel/vmlinux","images":[".../images/alpine/rootfs.ext4",".../images/debian/rootfs.ext4"]}
// setup --remove (mac): what it removed, and what's still in paths.root
{"dir":".../burner","removed":[".../kernel/vmlinux",".../images/alpine"],"left":["config.toml","logs"]}
// setup (linux): always this burner's release. sums is install (the SHA256SUMS install.sh kept) or release
{"source":"release","from":"https://github.com/patrickhere/burner/releases/download/v0.3.1","sums":"install",
 "images":["/var/lib/burner/images/alpine/rootfs.ext4"]}

// version: needs no config. guest_protos is every guest protocol it boots
{"version":"0.4.3","schema":1,"guest_proto":3,"guest_protos":[1,3],"backend":"firecracker","os":"linux","arch":"x86_64"}

// hosts: what ~/.config/burner/hosts.toml has. checks is null without --check
{"path":"/home/pat/.config/burner/hosts.toml","hosts":[{"name":"mini","addrs":["10.1.0.81","mini.tail1234.ts.net"],
  "user":null,"port":null,"connect_timeout_secs":3.0,"burner":null,
  "checks":[{"addr":"10.1.0.81","up":true,"proxied":false,"connect_ms":3,"why":null}, ...]}]}

// doctor over -H: the way there, then the far end's own doctor result in remote
{"host":"mini","worst":"ok","checks":[{"name":"address","level":"ok","detail":"..."}, ...],"remote":{"root":true,...}}
```

## over -H

`burner -H HOST CMD --json` asks the far end for its document and prints it again from what was parsed here, with `host` filled in, keys in sorted order and DEL and C1 control characters (which json doesn't escape) made `?`. run and shell get theirs back over ssh in a marked line instead, and `--json-fd` and `--status-fd` are written here. that document is the far end's word: the host ran the VM, and a compromised one can say anything in it. burner here checks only that it's schema 1 and that `exit` goes with `result.outcome`, and makes it 125 `remote_error` when it doesn't. when the far end never answered, the document is the client's own: exit 125, `result` null (or just the id and outcome `lost` when the run had started), and the first error says why with kind `unreachable`, `remote_error` or `lost`.

`ls --json` before 0.3 printed the ls object alone, with `mem`, `disk`, `age`, `ttl`, `ttl_left`, `total_mem` and `used_mem`. burner-tui reads both.

## kinds

errors: `usage`, `not_root`, `root`, `no_tty`, `unknown_image`, `config`, `unsupported` (not on this OS), `busy`, `no_reaper`, `no_public_ip`, `disk_full`, `sandbox`, `guest`, `input`, `timeout`, `interrupted`, `killed`, `poweroff`, `reboot`, `result_lost` (the result tar didn't get to you, or over `-H` didn't check out when it was parsed again here), `not_found`, `not_owner`, `old_image` (the image is from before what was asked for: `--user` on one from before 0.4, or any run or shell on one built from a 0.4 tree before release), `still_stopping`, `doctor_failed`, `net`, `io` (anything else), and over `-H` `unreachable`, `remote_error`, `lost`, the same as the outcomes.

warnings: `queued` (waited for a slot), `output` (output cut or dropped), `vmm` (the VMM's own log, or a VM that stopped before the job), `oom` (memory ran out: the VM's cgroup on the host, or the guest's own oom killer killed a process), `image` (an image's guest init or defaults), `result` (something in the result was dropped), `shell` (how a shell ended when that wasn't a failure), `unverified` (setup: what wasn't checked), `no_net` (a run without `--net` whose command exited non-zero: it had no network), `services` (the systemctl stand-in was called: it answered and started nothing), `report` (`--report` couldn't see something it was asked for).

## --status-fd

the older one-line form, kept byte for byte: `{"exit":124,"id":"burner-3f9a1c2b7d10","outcome":"timeout","rc":null,"secs":10.4}`, keys sorted, secs to a tenth. its outcomes are the ones above minus `detached` (it's run only), plus `usage`, and the `-H` ones show as `sandbox_error`. new scripts should use `--json-fd`.
