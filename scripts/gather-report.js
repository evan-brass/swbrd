#!/usr/bin/env -S deno run --allow-run=ssh --allow-read=reports --allow-write=reports
// Snapshot who's using turn.evan-brass.net and how much they're moving, without the
// `netstat -WnutS` + paste-each-IP-into-bgp.he.net routine.
//
//   ./scripts/gather-report.js                 # append one snapshot to reports/turn-report.jsonl
//   ./scripts/gather-report.js --since=-24h    # client window (journalctl --since syntax); default: previous snapshot
//   ./scripts/gather-report.js --no-geoip       # skip the GeoLite2 lookups on turn
//   ./scripts/gather-report.js --quiet          # only errors on stderr, no summary
//
// Run this from the repo root (the default --out path, and the --allow-write permission above,
// are relative to it -- same assumption scripts/e2e.js makes about serving
// from ROOT).
//
// Pulls one bundle of read-only diagnostics over `ssh turn 'sudo -n sh -s'`:
//   - turnserver's `allocate` log lines since the previous snapshot: these decide who the clients
//     are, and which iceServers username each one authenticated with
//   - nginx's turns-sni.log, joined to those allocations on client address:port, for which name
//     (turn / stun / turn-4only) each TURNS client dialed
//   - `ss` sessions on :3478 (real client IP, since every client gets its own connected socket --
//     see etc/nftables.conf's turn_acct table for why byte accounting doesn't need conntrack)
//   - the turn_acct per-client counters and santa's abuse-list sizes, both via `nft -j list`
//   - aggregate rx/tx on the turnserver TUN device
//   - systemd health for the four daemons
// then resolves country/city/ASN for each client IP with a second `ssh turn` that runs mmdblookup
// against the MaxMind GeoLite2 databases geoipupdate keeps fresh in /var/lib/GeoIP (never sent to
// a third party -- ip-api.com's free tier 403s requests from the VPS itself anyway) and appends one
// JSON object to the report file.

// ---------------------------------------------------------------- output

const colour = Deno.stderr.isTerminal();
const paint = (code, s) => colour ? `\x1b[${code}m${s}\x1b[0m` : s;
function say(s) {
	if (!opts.quiet) console.error(paint('1;34', '==>'), s);
}
function warn(s) {
	console.error(paint('1;33', '!!!'), s);
}
function die(message) {
	console.error(paint('1;31', `turn-report: ${message}`));
	Deno.exit(1);
}

// ---------------------------------------------------------------- arguments

const opts = {
	out: 'reports/turn-report.jsonl',
	geoipDir: '/var/lib/GeoIP',
	since: null,
	geoip: true,
	quiet: false,
};
for (const arg of Deno.args) {
	if (!arg.startsWith('--')) die(`unexpected argument: ${arg}`);
	const [key, value] = arg.slice(2).split(/=(.*)/s);
	switch (key) {
		case 'out':
			opts.out = value;
			break;
		case 'since':
			opts.since = value;
			break;
		case 'geoip-dir':
			opts.geoipDir = value;
			break;
		case 'no-geoip':
			opts.geoip = false;
			break;
		case 'quiet':
			opts.quiet = true;
			break;
		default:
			die(`unknown option --${key}`);
	}
}

// ---------------------------------------------------------------- collection

// The client window opens where the previous snapshot left off, so a run of snapshots sees every
// allocation exactly once.  With no previous snapshot (or a fresh --out) fall back to a day.
async function previousTs(path) {
	let text;
	try {
		text = await Deno.readTextFile(path);
	} catch (e) {
		if (e instanceof Deno.errors.NotFound) return null;
		throw e;
	}
	const last = text.trimEnd().split('\n').pop();
	try {
		return last ? JSON.parse(last).ts ?? null : null;
	} catch {
		warn(`last line of ${path} isn't JSON, ignoring it for --since`);
		return null;
	}
}
const until = new Date();
let since = opts.since;
if (since === null) {
	const prev = await previousTs(opts.out);
	since = prev ? `@${Math.floor(Date.parse(prev) / 1000)}` : '-24h';
}
// Spliced into the remote shell line below.
if (!/^[-+@\w :.]+$/.test(since)) die(`--since doesn't look like a journalctl time: ${since}`);

const REMOTE_SCRIPT = `set -e
echo ===ALLOCS===
# tracing colours its output even into the journal; strip the escapes before matching.
journalctl -u turnserver --since '${since}' --until '@${Math.floor(until / 1000)}' -o cat --no-pager \\
	| sed 's/\x1b\\[[0-9;]*m//g' | grep -aE ' (allocate user|client added mapped)=' || true
echo ===SNI===
# Written when each TURNS session closes, so it can trail the allocate by days; two rotations back
# covers any window this script is normally run with.
for f in /var/log/nginx/turns-sni.log.2.gz /var/log/nginx/turns-sni.log.1 /var/log/nginx/turns-sni.log; do
	[ -e "$f" ] && zcat -f "$f"
done
echo ===SESSIONS===
ss -tunH 'sport = :3478'
echo ===ACCT===
/usr/sbin/nft -j list table inet turn_acct
echo ===ABUSE===
/usr/sbin/nft -j list table inet santa
echo ===LINK===
ip -s -j link show turnserver
echo ===HEALTH===
systemctl show turnserver dtls-proxy ice-dissolve swbrd -p ActiveState,SubState,NRestarts,MemoryCurrent,CPUUsageNSec,TasksCurrent
`;

// Pipe `script` into `sh -s` on turn; resolves to {code, stdout, stderr} as text.
async function remote(script, { sudo = false } = {}) {
	const proc = new Deno.Command('ssh', {
		args: ['turn.evan-brass.net', sudo ? 'sudo -n sh -s' : 'sh -s'],
		stdin: 'piped',
		stdout: 'piped',
		stderr: 'piped',
	}).spawn();
	const w = proc.stdin.getWriter();
	await w.write(new TextEncoder().encode(script));
	await w.close();
	const { code, stdout, stderr } = await proc.output();
	const dec = new TextDecoder();
	return { code, stdout: dec.decode(stdout), stderr: dec.decode(stderr) };
}

say('collecting from turn');
const { code, stdout, stderr } = await remote(REMOTE_SCRIPT, { sudo: true });
if (code !== 0) {
	die(
		`ssh turn failed (${code}): ${stderr.trim()}\n` +
			`(if this is "No such file or directory" on turn_acct, deploy it first: ./scripts/dev.sh nft)`,
	);
}

// Split into raw text chunks per marker, blank lines intact -- systemctl show below uses blank
// lines as its own per-unit block separator, so stripping them here would merge every unit's
// properties into one (with later units silently overwriting earlier ones' values).
const sections = {};
{
	const parts = stdout.split(/^===(\w+)===\n/m);
	for (let i = 1; i < parts.length; i += 2) {
		sections[parts[i]] = parts[i + 1] ?? '';
	}
}

// ---------------------------------------------------------------- parsing

// "1.2.3.4:5678" or "[::ffff:1.2.3.4]:5678" or "[2001:db8::1]:5678" -> {ip, port}
function parseAddrPort(token) {
	const bracketed = token.match(/^\[(.+)\]:(\d+)$/);
	const [addr, port] = bracketed ? [bracketed[1], bracketed[2]] : [
		token.slice(0, token.lastIndexOf(':')),
		token.slice(token.lastIndexOf(':') + 1),
	];
	return { ip: normalizeIp(addr), port: Number(port) };
}

// Fold IPv4-mapped IPv6 (::ffff:1.2.3.4) down to plain IPv4 so a client isn't split across two
// map entries depending on which record happened to show the mapped form.
function normalizeIp(ip) {
	const m = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
	return m ? m[1] : ip;
}

function parseSessions(text) {
	const out = [];
	for (const line of text.split('\n')) {
		if (line.trim().length === 0) continue;
		// Netid State Recv-Q Send-Q Local:Port Peer:Port [...]
		const cols = line.trim().split(/\s+/);
		if (cols.length < 6) {
			warn(`unrecognized ss line, skipping: ${line}`);
			continue;
		}
		const [proto, state, , , , peer] = cols;
		out.push({ proto, state, ...parseAddrPort(peer) });
	}
	return out;
}

function nftSets(text) {
	const doc = JSON.parse(text);
	const sets = new Map();
	for (const item of doc.nftables ?? []) {
		if (item.set) sets.set(item.set.name, item.set.elem ?? []);
	}
	return sets;
}

function counterFor(elem) {
	if (typeof elem === 'string') return { val: elem, packets: 0, bytes: 0 };
	const e = elem.elem;
	return {
		val: e.val,
		packets: e.counter?.packets ?? 0,
		bytes: e.counter?.bytes ?? 0,
	};
}

function linkStats(text) {
	const [link] = JSON.parse(text);
	const s = link?.stats64 ?? {};
	return {
		rx_bytes: s.rx?.bytes ?? 0,
		rx_packets: s.rx?.packets ?? 0,
		tx_bytes: s.tx?.bytes ?? 0,
		tx_packets: s.tx?.packets ?? 0,
	};
}

// systemctl show prints one blank-line-separated key=value block per unit, in argv order --
// it doesn't label which block belongs to which unit.
function parseHealth(text, units) {
	const blocks = text.split(/\n\s*\n/).filter((b) => b.trim());
	const health = {};
	units.forEach((unit, i) => {
		const props = {};
		for (const line of (blocks[i] ?? '').split('\n')) {
			const eq = line.indexOf('=');
			if (eq < 0) continue;
			const key = line.slice(0, eq);
			const raw = line.slice(eq + 1);
			props[key] = raw === '' || raw === '[not set]'
				? null
				: (/^\d+$/.test(raw) ? Number(raw) : raw);
		}
		health[unit] = {
			active_state: props.ActiveState ?? null,
			sub_state: props.SubState ?? null,
			n_restarts: props.NRestarts ?? null,
			memory_bytes: props.MemoryCurrent ?? null,
			cpu_ns: props.CPUUsageNSec ?? null,
			tasks: props.TasksCurrent ?? null,
		};
	});
	return health;
}

// `2026-09-29T17:30:43.577783Z  INFO turnserver: allocate user="user" mapped=[::ffff:1.2.3.4]:63025`
// `2026-09-30T18:51:23.771167Z  INFO turnserver: client added mapped=[::ffff:1.2.3.4]:36376 relayed=[...]:50421 tcp=true`
// The second kind only feeds `transports` (address:port -> 'tcp' | 'udp'), so an allocation with no
// SNI line can still be told apart as UDP rather than a TURNS session that hasn't closed yet.
function parseAllocs(text) {
	const out = [];
	const transports = new Map();
	for (const line of text.split('\n')) {
		if (line.trim().length === 0) continue;
		const added = line.match(/ client added mapped=(\S+) .*\btcp=(true|false)\b/);
		if (added) {
			const { ip, port } = parseAddrPort(added[1]);
			transports.set(`${ip} ${port}`, added[2] === 'true' ? 'tcp' : 'udp');
			continue;
		}
		const m = line.match(/^(\S+)\s.* allocate user="((?:[^"\\]|\\.)*)" mapped=(\S+)$/);
		if (!m) {
			warn(`unrecognized allocate line, skipping: ${line}`);
			continue;
		}
		out.push({ ts: m[1], user: m[2], ...parseAddrPort(m[3]) });
	}
	return { allocs: out, transports };
}

// nginx's turns_sni format: `$time_iso8601 $remote_addr $remote_port $ssl_server_name`, one line per
// closed TURNS session.  -> Map of "ip port" -> [{ts, sni}] in log order (sni '' when the client sent
// none, which nginx logs as `-`).
function parseSni(text) {
	const out = new Map();
	for (const line of text.split('\n')) {
		if (line.trim().length === 0) continue;
		const cols = line.trim().split(/\s+/);
		if (cols.length !== 4) {
			warn(`unrecognized turns-sni line, skipping: ${line}`);
			continue;
		}
		const [ts, addr, port, name] = cols;
		const key = `${normalizeIp(addr)} ${Number(port)}`;
		if (!out.has(key)) out.set(key, []);
		out.get(key).push({ ts: Date.parse(ts), sni: name === '-' ? '' : name.toLowerCase() });
	}
	return out;
}

// What an allocation came in on: the SNI of the first TURNS session from its address:port that
// closed after it allocated, else 'udp', else 'tcp?' -- TCP with no SNI line yet (still open at
// report time, or plain TURN-over-TCP straight to :3478).
function domainFor(a) {
	const key = `${a.ip} ${a.port}`;
	const at = Date.parse(a.ts);
	const hit = (sniLog.get(key) ?? []).find((s) => s.ts >= at - 1000);
	if (hit) return hit.sni || '(no sni)';
	return transports.get(key) === 'udp' ? 'udp' : 'tcp?';
}

const { allocs, transports } = parseAllocs(sections.ALLOCS ?? '');
const sniLog = parseSni(sections.SNI ?? '');
const sessions = parseSessions(sections.SESSIONS ?? '');
const acctSets = nftSets(sections.ACCT ?? '{}');
const abuseSets = nftSets(sections.ABUSE ?? '{}');
const turnserverLink = linkStats(sections.LINK ?? '[]');
const health = parseHealth(sections.HEALTH ?? '', [
	'turnserver',
	'dtls-proxy',
	'ice-dissolve',
	'swbrd',
]);

// ---------------------------------------------------------------- reconcile by client IP

// Clients are whoever allocated in the window.  ss sessions and the nft counters only annotate
// them: the counters roll on a 1h idle timeout, so a client from early in a long window may have
// aged out of turn_acct and shows zero bytes, and anything in turn_acct that never allocated
// (scanners, bare STUN binds) isn't a client at all.
const clients = new Map();
for (const a of allocs) {
	let c = clients.get(a.ip);
	if (!c) {
		c = {
			ip: a.ip,
			usernames: [],
			domains: [],
			// "user domain" pairs, for the username x domain breakdown below.
			user_domains: [],
			allocations: 0,
			first_allocate: a.ts,
			last_allocate: a.ts,
			sessions: [],
			bytes_in: 0,
			packets_in: 0,
			bytes_out: 0,
			packets_out: 0,
			geo: null,
		};
		clients.set(a.ip, c);
	}
	if (!c.usernames.includes(a.user)) c.usernames.push(a.user);
	const domain = domainFor(a);
	if (!c.domains.includes(domain)) c.domains.push(domain);
	const pair = `${a.user} ${domain}`;
	if (!c.user_domains.includes(pair)) c.user_domains.push(pair);
	c.allocations++;
	c.last_allocate = a.ts;
}

for (const s of sessions) {
	clients.get(s.ip)?.sessions.push({
		proto: s.proto,
		peer_port: s.port,
		state: s.state,
	});
}
for (const [names, bytesKey, packetsKey] of [
	[['in4', 'in6'], 'bytes_in', 'packets_in'],
	[['out4', 'out6'], 'bytes_out', 'packets_out'],
]) {
	for (const name of names) {
		for (const raw of acctSets.get(name) ?? []) {
			const { val, packets, bytes } = counterFor(raw);
			const c = clients.get(normalizeIp(val));
			if (c) Object.assign(c, { [bytesKey]: bytes, [packetsKey]: packets });
		}
	}
}

// Distinct clients per username -- the number to watch before retiring a credential.
const usernames = {};
for (const c of clients.values()) {
	for (const u of c.usernames) usernames[u] = (usernames[u] ?? 0) + 1;
}
// Distinct clients per username x domain: {guest: {'turn.evan-brass.net': 3, udp: 1}, ...}.
const userDomains = {};
for (const c of clients.values()) {
	for (const pair of c.user_domains) {
		const [u, d] = pair.split(/ (.*)/s);
		userDomains[u] ??= {};
		userDomains[u][d] = (userDomains[u][d] ?? 0) + 1;
	}
}

// ---------------------------------------------------------------- geoip (on turn, via mmdblookup)

// mmdblookup prints each value as `  "United States" <utf8_string>` or `  15169 <uint32>`; the sed
// keeps just the value, and every lookup comes back as one `ip<TAB>field<TAB>value` line (empty
// value when the IP or path isn't in the database -- private ranges, say).
const GEOIP_FIELDS = [
	['country', 'GeoLite2-Country', 'country iso_code'],
	['country_name', 'GeoLite2-Country', 'country names en'],
	['registered_country', 'GeoLite2-Country', 'registered_country iso_code'],
	[
		'registered_country_name',
		'GeoLite2-Country',
		'registered_country names en',
	],
	['city', 'GeoLite2-City', 'city names en'],
	['asn', 'GeoLite2-ASN', 'autonomous_system_number'],
	['asn_name', 'GeoLite2-ASN', 'autonomous_system_organization'],
];
function geoipScript(dir, ips) {
	const q = (s) => `'${s.replaceAll("'", `'\\''`)}'`;
	return String.raw`set -e
db=${q(dir)}
for f in GeoLite2-Country GeoLite2-City GeoLite2-ASN; do
	[ -r "$db/$f.mmdb" ] || { echo "cannot read $db/$f.mmdb" >&2; exit 3; }
done
command -v mmdblookup >/dev/null || { echo 'mmdblookup not installed' >&2; exit 3; }
q() {
	v=$(mmdblookup --file "$db/$2.mmdb" --ip "$1" $3 2>/dev/null | sed -n 's/^ *\(.*\) <[a-z0-9_]*>$/\1/p' | head -n1)
	printf '%s\t%s\t%s\n' "$1" "$4" "$v"
}
for ip in ${ips.join(' ')}; do
${
		GEOIP_FIELDS.map(([key, file, path]) =>
			`	q "$ip" ${file} ${q(path)} ${key}`
		).join('\n')
	}
done
`;
}

function parseGeoipValue(raw) {
	if (raw === '') return null;
	if (raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"')) {
		return raw.slice(1, -1);
	}
	return /^\d+$/.test(raw) ? Number(raw) : raw;
}

let geoipStatus = 'disabled';
if (opts.geoip) {
	// Addresses come from ss/nft output and get spliced into a shell command line; refuse anything
	// that isn't plainly an IP rather than trusting the parse above.
	const ips = [...clients.keys()].filter((ip) => /^[0-9A-Fa-f:.]+$/.test(ip));
	for (const ip of clients.keys()) {
		if (!ips.includes(ip)) warn(`not geo-resolving odd-looking address: ${ip}`);
	}
	if (ips.length === 0) {
		geoipStatus = 'ok';
	} else {
		say(`resolving ${ips.length} address(es) on turn`);
		const res = await remote(geoipScript(opts.geoipDir, ips));
		if (res.code !== 0) {
			warn(
				`geoip unavailable (${
					res.stderr.trim() || `ssh exited ${res.code}`
				}) -- ` +
					`check geoipupdate on turn, or pass --no-geoip to silence this`,
			);
			geoipStatus = 'unavailable';
		} else {
			const found = new Map();
			for (const line of res.stdout.split('\n')) {
				const [ip, key, raw] = line.split('\t');
				if (raw === undefined) continue;
				if (!found.has(ip)) found.set(ip, {});
				found.get(ip)[key] = parseGeoipValue(raw);
			}
			for (const [ip, g] of found) {
				const c = clients.get(ip);
				if (!c) continue;
				const [country, country_name] = g.country != null
					? [g.country, g.country_name]
					: [g.registered_country, g.registered_country_name];
				c.geo = {
					country: country ?? null,
					country_name: country_name ?? null,
					city: g.city ?? null,
					asn: g.asn ?? null,
					asn_name: g.asn_name ?? null,
				};
			}
			geoipStatus = 'ok';
		}
	}
}

// ---------------------------------------------------------------- report

const report = {
	version: 3,
	ts: until.toISOString(),
	window: { since, until: until.toISOString() },
	clients: [...clients.values()].sort((a, b) =>
		(b.bytes_in + b.bytes_out) - (a.bytes_in + a.bytes_out)
	),
	aggregate: {
		usernames,
		user_domains: userDomains,
		turnserver_link: turnserverLink,
		abuse: {
			naughty_list_size: (abuseSets.get('naughty_list') ?? []).length,
			rst_meter_size: (abuseSets.get('rst_meter') ?? []).length,
		},
	},
	health,
	meta: { geoip: geoipStatus, errors: [] },
};

await Deno.mkdir(opts.out.replace(/\/[^/]+$/, ''), { recursive: true });
await Deno.writeTextFile(opts.out, JSON.stringify(report) + '\n', {
	append: true,
	create: true,
});

say(`appended to ${opts.out}`);
if (!opts.quiet) {
	console.error(
		paint('1;32', ' ok'),
		`${report.clients.length} client(s) [${
			Object.entries(usernames).map(([u, n]) => `${u}=${n}`).join(' ') || 'no allocations'
		}], ` +
			`${
				(turnserverLink.rx_bytes + turnserverLink.tx_bytes).toLocaleString()
			} bytes on the tun link, ` +
			`geoip=${geoipStatus}`,
	);
}
